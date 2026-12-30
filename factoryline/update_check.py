"""Tell the user a newer version exists. Never install it for them.

WHY THIS IS A NOTIFIER AND NOT AN AUTO-UPDATER
----------------------------------------------
Two reasons, and the second is the real one.

First, mechanically: pip is pull-only. Nothing can push code into an already
installed Python environment. Any "auto-update" for a PyPI package means the
package silently modifying the user's environment from inside itself, which is a
self-modifying supply chain and is treated as an anti-pattern for good reason.

Second, and this decides it: this product's central claim is that nothing
consequential happens without approval. Shipping a component that rewrites a
user's installed software without asking would contradict the thing being sold,
in the one place a security-minded buyer would look hardest.

So this module reports and stops. It prints the command; a human runs it.

PRIVACY
-------
Interactive checks use one plain GET to the public PyPI JSON endpoint. The
request contains no project path, account identifier, usage data, or telemetry.
The result is cached per user so repeated runs stay offline. Failure is silent:
a version check must never break a build, and an air-gapped install must not be
nagged.
"""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import ctypes
import http.client
import importlib.util
import shutil
import sqlite3
import stat
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import platform
import re
import tempfile
import urllib.error
import urllib.request

from . import __version__, worker_budget
from importlib.machinery import PathFinder
import sys

PACKAGE = "factoryline-code-factory"
PYPI_JSON = f"https://pypi.org/pypi/{PACKAGE}/json"
CACHE_TTL_HOURS = 24
TIMEOUT_SECONDS = 5
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_VERSION_PATTERN = re.compile(r"\A[0-9]+(?:\.[0-9]+){1,3}(?:[A-Za-z][A-Za-z0-9.]*)?\Z")
_CACHE_STATUSES = {"current", "update_available", "ahead_of_index", "unavailable"}


def _cache_path(root: Path) -> Path:
    return Path(root).resolve() / ".factory" / "update-check.json"


def user_cache_path(
    *,
    environ: dict[str, str] | None = None,
    system: str | None = None,
    home: Path | None = None,
) -> Path:
    """Return a per-user cache path without consulting the current project."""
    env = os.environ if environ is None else environ
    os_name = platform.system() if system is None else system
    user_home = Path.home() if home is None else Path(home)
    if os_name == "Windows":
        base = Path(env.get("LOCALAPPDATA") or user_home / "AppData" / "Local")
        return base / "CodeFactory" / "cache" / "update-check.json"
    if os_name == "Darwin":
        return user_home / "Library" / "Caches" / "CodeFactory" / "update-check.json"
    base = Path(env.get("XDG_CACHE_HOME") or user_home / ".cache")
    return base / "code-factory" / "update-check.json"


def _parse_version(value: str) -> tuple[int, ...]:
    """Best-effort numeric tuple for comparison.

    Deliberately simple. Non-numeric suffixes are dropped rather than guessed at,
    because a wrong ordering here would tell someone to downgrade.
    """
    parts: list[int] = []
    for chunk in value.split("."):
        # Leading digits only. Stripping every digit from "3rc1" would yield 31,
        # turning a release candidate into a version 28 releases ahead and
        # telling the user to "upgrade" to it.
        digits = ""
        for char in chunk:
            if not char.isdigit():
                break
            digits += char
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def _valid_version(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) <= 64
        and bool(_VERSION_PATTERN.fullmatch(value))
    )


def _has_pip() -> bool:
    """Look on sys.path only: a pip lookup through every finder turns off setuptools' distutils shim."""

    return "pip" in sys.modules or PathFinder.find_spec("pip") is not None


def _upgrade_command(latest: str) -> str:
    """Name the interpreter running factory; a bare pip may upgrade another environment."""

    if _has_pip():
        return f'"{sys.executable}" -m pip install --upgrade {PACKAGE}=={latest}'
    return f'uv pip install --python "{sys.executable}" --upgrade {PACKAGE}=={latest}'


def _make_result(latest: str | None, checked_at: str, *, cached: bool) -> dict:
    result: dict = {
        "package": PACKAGE,
        "installed": __version__,
        "latest": latest,
        "status": "unavailable",
        "action": None,
        "checked_at": checked_at,
        "cached": cached,
        "note": "This check reports only. It never installs or sends project or usage data.",
    }
    if latest is None:
        result["note"] = (
            "Version index unreachable; skipping quietly. This is not an error."
        )
        return result

    installed_v, latest_v = _parse_version(__version__), _parse_version(latest)
    width = max(len(installed_v), len(latest_v))
    installed_order = installed_v + (0,) * (width - len(installed_v))
    latest_order = latest_v + (0,) * (width - len(latest_v))
    if latest_order > installed_order:
        result["status"] = "update_available"
        result["action"] = _upgrade_command(latest)
    elif latest_order < installed_order:
        result["status"] = "ahead_of_index"
        result["note"] = (
            f"Installed {__version__} is newer than the published {latest}. "
            "This usually means a release was tagged but never published."
        )
    else:
        result["status"] = "current"
    return result


def _read_cache(path: Path, installed_version: str = __version__) -> dict | None:
    try:
        cache_file = Path(path)
        if cache_file.stat().st_size > 16_384:
            return None
        payload = json.loads(cache_file.read_text(encoding="utf-8"))
        if (
            not isinstance(payload, dict)
            or payload.get("package") != PACKAGE
            or payload.get("installed") != installed_version
            or payload.get("status") not in _CACHE_STATUSES
            or not isinstance(payload.get("checked_at"), str)
        ):
            return None
        latest = payload.get("latest")
        if latest is not None and not _valid_version(latest):
            return None
        checked = datetime.fromisoformat(payload["checked_at"])
        if checked.tzinfo is None:
            return None
        checked = checked.astimezone(timezone.utc)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        KeyError,
        TypeError,
        ValueError,
    ):
        return None
    age = datetime.now(timezone.utc) - checked
    if age < timedelta(minutes=-5):
        return None
    if age > timedelta(hours=CACHE_TTL_HOURS):
        return None
    result = _make_result(latest, checked.isoformat(), cached=True)
    if result["status"] != payload["status"]:
        return None
    return result


def _write_cache(path: Path, result: dict) -> None:
    try:
        cache_file = Path(path)
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=cache_file.parent,
            prefix=f"{cache_file.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            json.dump(result, handle, indent=2)
        os.replace(temporary, cache_file)
    except OSError:
        try:
            temporary.unlink(missing_ok=True)
        except (OSError, UnboundLocalError):
            pass  # A read-only cache must never prevent a command from running.


def check_for_update(
    root: Path = Path("."),
    *,
    force: bool = False,
    cache_path: Path | None = None,
) -> dict:
    """Report whether a newer published release exists. Installs nothing.

    Returns a dict with ``status`` one of: ``current``, ``update_available``,
    ``ahead_of_index``, ``unavailable``. Never raises on network failure — an
    offline or air-gapped install gets ``unavailable`` and no nagging.
    """
    cache_file = Path(cache_path) if cache_path is not None else _cache_path(root)
    if not force:
        cached = _read_cache(cache_file)
        if cached:
            return cached

    checked_at = datetime.now(timezone.utc).isoformat()
    latest = None
    try:
        request = urllib.request.Request(
            PYPI_JSON, headers={"Accept": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise ValueError("version index response exceeded the size limit")
            payload = json.loads(body.decode("utf-8"))
            latest = payload["info"]["version"]
            if not _valid_version(latest):
                raise ValueError("version index returned an invalid package version")
    except (
        urllib.error.URLError,
        TimeoutError,
        KeyError,
        TypeError,
        ValueError,
        json.JSONDecodeError,
        OSError,
    ):
        latest = None

    result = _make_result(latest, checked_at, cached=False)
    _write_cache(cache_file, result)
    return result


def render(result: dict) -> str:
    """Format a check result as one short human line."""
    if result["status"] == "update_available":
        return (
            f"A newer Code Factory is available: {result['installed']} -> {result['latest']}\n"
            f"  {result['action']}\n"
            f"  Nothing was changed. Run that when you're ready."
        )
    if result["status"] == "ahead_of_index":
        return f"Installed {result['installed']}; published latest is {result['latest']}.\n  {result['note']}"
    if result["status"] == "current":
        return f"Code Factory {result['installed']} is the latest published release."
    return f"Could not reach the version index. {result['note']}"


# Offline Doctor checks never run project tools, create state or update caches.
def _probe(probe_id, status, summary, details, remediation=""):
    return dict(
        probe_id=probe_id,
        status=status,
        summary=summary,
        remediation=remediation,
        details=details,
    )


class _UnsafeState(ValueError):
    pass


class _InspectionLimit(ValueError):
    pass


class _StateTransient(TimeoutError):
    """Only fixed local diagnostics may be shown in the Doctor report."""


_MAX_STATE_ENTRIES = 10_000
_MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024


def _local_stat(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise _UnsafeState(f"symlink_or_reparse:{path.name}")
    if stat.S_ISDIR(info.st_mode):
        return info
    if not stat.S_ISREG(info.st_mode):
        raise _UnsafeState(f"special_file:{path.name}")
    if info.st_nlink != 1:
        raise _UnsafeState(f"hardlink:{path.name}")
    return info


def _local_root(root):
    path = Path(root).resolve(strict=True)
    if not stat.S_ISDIR(_local_stat(path).st_mode):
        raise _UnsafeState("not_directory")
    return path


def _writable(path, info):
    directory = stat.S_ISDIR(info.st_mode)
    mode = os.W_OK | (os.X_OK if directory else 0)
    if not info.st_mode & 0o222 or not os.access(path, mode):
        if not os.path.lexists(path):
            raise _StateTransient("State entry disappeared")
        raise _UnsafeState(f"not_writable:{path.name}")


def _database_busy(path):
    for suffix in ("-journal", "-wal"):
        try:
            if _local_stat(path.with_name(path.name + suffix)).st_size:
                if suffix == "-journal":
                    raise _StateTransient("SQLite rollback journal active")
                return True
        except FileNotFoundError:
            continue
    return False


def _file_identity(stat_result):
    return (
        stat_result.st_dev,
        stat_result.st_ino,
        stat_result.st_size,
        stat_result.st_mtime_ns,
        stat_result.st_ctime_ns,
        stat_result.st_nlink,
    )


def _wal_snapshot(path, root, deadline):
    """Keep SQLite's mutable WAL index in a private, bounded disposable copy."""
    temp = Path(tempfile.gettempdir()).resolve()
    if temp.is_relative_to(root):
        raise _StateTransient("No external snapshot directory")
    wal = path.with_name(path.name + "-wal")
    sources = (path, wal)
    before = [_local_stat(source) for source in sources]
    if sum(info.st_size for info in before) > _MAX_SNAPSHOT_BYTES:
        raise _InspectionLimit("SQLite database and WAL exceed 64 MiB combined")
    with tempfile.TemporaryDirectory(dir=temp) as folder:
        copy = Path(folder) / path.name
        for source, info in zip(sources, before):
            with (
                source.open("rb") as reader,
                (copy.parent / source.name).open("xb") as writer,
            ):
                if not os.path.samestat(info, os.fstat(reader.fileno())):
                    raise _StateTransient("SQLite file replaced")
                remaining = info.st_size
                while remaining:
                    if time.monotonic() > deadline:
                        raise _StateTransient("SQLite snapshot timed out")
                    block = reader.read(min(remaining, 256 * 1024))
                    if not block:
                        raise _StateTransient("SQLite snapshot truncated")
                    writer.write(block)
                    remaining -= len(block)
        if list(map(_file_identity, before)) != [
            _file_identity(_local_stat(source)) for source in sources
        ] or not _database_busy(path):
            raise _StateTransient("SQLite snapshot changed")
        return _sqlite_valid(copy.as_uri() + "?mode=ro", deadline)


def _sqlite_valid(uri, deadline):
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
            db.set_progress_handler(lambda: time.monotonic() > deadline, 1000)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
            valid = db.execute("PRAGMA quick_check(1)").fetchone() == ("ok",)
    except sqlite3.Error as exc:
        if getattr(exc, "sqlite_errorcode", 0) & 255 not in (
            sqlite3.SQLITE_CORRUPT,
            sqlite3.SQLITE_NOTADB,
        ):
            raise _StateTransient("SQLite check incomplete") from exc
        valid = False
    return valid


def _quick_check_sqlite(path, root, deadline):
    """Bound inspection to 64 MiB and the shared deadline without writing workspace state."""
    before = _local_stat(path)
    if before.st_size > _MAX_SNAPSHOT_BYTES:
        raise _InspectionLimit("SQLite database exceeds 64 MiB")
    if time.monotonic() > deadline:
        raise _StateTransient("SQLite inspection timed out")
    if _database_busy(path):
        valid = _wal_snapshot(path, root, deadline)
    else:
        valid = _sqlite_valid(path.as_uri() + "?mode=ro&immutable=1", deadline)
        if _file_identity(before) != _file_identity(
            _local_stat(path)
        ) or _database_busy(path):
            raise _StateTransient("SQLite changed during inspection")
    if time.monotonic() > deadline:
        raise _StateTransient("SQLite inspection timed out")
    if not valid or not before.st_size:
        raise _UnsafeState(f"sqlite_corrupt:{path.name}")


def _state_batch(entries):
    checked = []
    for entry in entries:
        path = Path(entry.path)
        try:
            # Windows DirEntry.stat may report zero links. Always use lstat.
            checked.append((path, _local_stat(path)))
        except FileNotFoundError:
            continue
    return checked


def _inventory_bound(deadline, count):
    if count > _MAX_STATE_ENTRIES:
        raise _InspectionLimit(".factory exceeds 10,000 entries")
    if time.monotonic() > deadline:
        raise _StateTransient("State inventory timed out")


def _state_entries(folder, strict, deadline):
    pending = [folder]
    count = 0
    with ThreadPoolExecutor(max_workers=4) as pool:
        while pending:
            parents, pending = pending, []
            batch = []
            for parent in parents:
                with os.scandir(parent) as entries:
                    for entry in entries:
                        count += 1
                        _inventory_bound(deadline, count)
                        batch.append(entry)
            if os.name == "nt" and len(batch) >= 8:
                groups = pool.map(_state_batch, (batch[i::4] for i in range(4)))
            else:
                groups = (_state_batch(batch),)
            for checked in groups:
                _inventory_bound(deadline, count)
                for path, info in checked:
                    if stat.S_ISDIR(info.st_mode):
                        if strict:
                            pending.append(path)
                    else:
                        yield path, info


def _inspect_state(root, strict, details):
    try:
        root = _local_root(root)
    except FileNotFoundError as exc:
        raise _UnsafeState("missing_root") from exc
    folder = root / ".factory"
    try:
        info = _local_stat(folder)
    except FileNotFoundError:
        _writable(root, root.lstat())
        return
    details["exists"] = True
    if not stat.S_ISDIR(info.st_mode):
        raise _UnsafeState("not_directory:.factory")
    _writable(folder, info)
    deadline = time.monotonic() + (1.5 if strict else 0.1)
    databases = []
    for path, info in _state_entries(folder, strict, deadline):
        if path.suffix.lower() in (".sqlite", ".sqlite3", ".db"):
            _writable(path, info)
            databases.append(path)
    details["databases"] = len(databases)
    _inventory_bound(deadline, 0)
    if strict:
        # Windows link counts require an lstat per entry. Keep that cost separate
        # from the single deadline shared by all SQLite integrity checks.
        deadline = time.monotonic() + 0.5
        for path in databases:
            _quick_check_sqlite(path, root, deadline)
            details["checked_dbs"] += 1


def probe_factory_hygiene(root, *, strict=True):
    """Inspect local state without creating files or modifying database journals."""
    details = dict(exists=False, anomalies=[], checked_dbs=0, strict=strict)
    try:
        _inspect_state(root, strict, details)
    except _InspectionLimit as exc:
        return _probe(
            "factory_hygiene",
            "fail",
            f"Inspection limit exceeded ({exc})",
            details,
            "Back up state and ask the workspace administrator to review supported "
            "retention or database maintenance. Preserve active files and journals.",
        )
    except (PermissionError, _UnsafeState) as exc:
        issue = str(exc) if isinstance(exc, _UnsafeState) else type(exc).__name__
        details["anomalies"].append(issue)
        return _probe(
            "factory_hygiene",
            "fail",
            f"Unsafe workspace state ({issue})",
            details,
            "Check the workspace and .factory permissions, links and databases.",
        )
    except OSError as exc:
        reason = str(exc) if isinstance(exc, _StateTransient) else type(exc).__name__
        return _probe(
            "factory_hygiene",
            "transient",
            f"State check incomplete ({reason})",
            details,
            "Retry when local state is stable.",
        )
    summary = (
        ".factory is ready"
        if details["exists"]
        else "Workspace ready for .factory initialization"
    )
    return _probe("factory_hygiene", "ok", summary, details)


def _read_cgroup_ram_mib():
    root = Path("/sys/fs/cgroup")
    limits = []
    for path in (root / "memory.max", root / "memory/memory.limit_in_bytes"):
        try:
            size = int(path.read_text(encoding="ascii"))
        except (OSError, ValueError):
            continue
        if 0 < size < 1 << 50:
            limits.append(max(1, size >> 20))
    return min(limits, default=None)


def _read_host_ram_mib():
    if os.name == "nt":
        state = (ctypes.c_uint64 * 8)()
        state[0] = ctypes.sizeof(state)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(state):
            return state[1] >> 20
        return None
    if sys.platform == "darwin":
        result = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "hw.memsize"],
            capture_output=True,
            timeout=0.25,
        )
        return int(result.stdout) >> 20 if result.returncode == 0 else None
    return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") >> 20


def _effective_ram_mib():
    limit = _read_cgroup_ram_mib()
    try:
        host = _read_host_ram_mib()
    except (OSError, ValueError, subprocess.SubprocessError):
        host = None
    if limit is not None and (host is None or limit < host):
        return limit, "cgroup"
    return host, "host" if host else "unknown"


def _git_output(proc, output):
    try:
        with proc.stdout:
            output.append(proc.stdout.read(4 * 1024 * 1024 + 1))
    except OSError:
        return


def _tracked_sources(root, *patterns):
    """Read only the index, bounding output and wall time even on a stalled pipe."""
    root = _local_root(root)
    if not any((folder / ".git").exists() for folder in (root, *root.parents)):
        return []
    git = shutil.which("git")
    if (
        not git
        or not Path(git).is_absolute()
        or Path(git).resolve(strict=True).is_relative_to(root)
    ):
        raise OSError("Git unavailable")
    command = [
        git,
        "--no-optional-locks",
        "-C",
        str(root),
        "ls-files",
        "-z",
        "--",
        *patterns,
    ]
    output = []
    with subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        reader = threading.Thread(target=_git_output, args=(proc, output), daemon=True)
        reader.start()
        reader.join(0.3)
        if reader.is_alive() or not output or len(output[0]) > 4 * 1024 * 1024:
            proc.kill()
            raise TimeoutError("Git inventory incomplete")
        try:
            status = proc.wait(timeout=0.1)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
        if status or output[0] and not output[0].endswith(b"\0"):
            raise OSError("Git inventory unavailable")
    return list(
        dict.fromkeys(os.fsdecode(name) for name in output[0].split(b"\0") if name)
    )


def _count_tracked_python_files(root):
    return len(_tracked_sources(root, "*.py"))


def _can_fork():
    if sys.platform != "linux" or threading.active_count() != 1:
        return False
    try:
        return len(os.listdir("/proc/self/task")) == 1
    except OSError:
        return False


def _scan_capacity(count, fork, scan_workers_fn, guide):
    if scan_workers_fn:
        return int(scan_workers_fn(count))
    if fork:
        return min(guide["process_pool"], count) if count >= 4 else 1
    if count < 64 or worker_budget.spawn_pool_failure() is not None:
        return 1
    return min(guide["process_pool"], 4)


def probe_scan_survivability(root, *, can_fork_fn=None, scan_workers_fn=None):
    """Estimate scan worker capacity and partition needs from local resources."""
    ram, source = _effective_ram_mib()
    guide = worker_budget.machine_guidance(root)
    cpus = guide["effective_cpus"]
    fork = bool((can_fork_fn or _can_fork)())
    details = dict(
        ram_mib=ram,
        ram_source=source,
        cpu_count=cpus,
        machine_guidance=guide,
        can_fork=fork,
        tracked_py_files=None,
        effective_scan_workers=None,
        recommended_partitions=1,
    )
    try:
        count = _count_tracked_python_files(root)
    except (OSError, ValueError, subprocess.SubprocessError):
        return _probe(
            "scan_survivability",
            "warn",
            "Tracked Python inventory unavailable",
            details,
            "Check Git access and retry.",
        )
    if not count:
        details.update(tracked_py_files=0, effective_scan_workers=1)
        return _probe(
            "scan_survivability", "info", "No tracked Python files available", details
        )
    workers = _scan_capacity(count, fork, scan_workers_fn, guide)
    details.update(tracked_py_files=count, effective_scan_workers=workers)
    summary = f"{count} Python files, {cpus} CPUs, {ram or 'unknown'} MiB ({source}), up to {workers} workers"
    if ram is not None and ram <= 2560 and count >= 150:
        parts = (count + 69) // 70
        details["recommended_partitions"] = parts
        return _probe(
            "scan_survivability",
            "warn",
            summary,
            details,
            f"Try factory scan --static-only --partition 1/{parts} --time-budget 180",
        )
    return _probe("scan_survivability", "ok", summary, details)


def _source_path(root, name):
    rel = Path(name)
    if not rel.parts or rel.anchor or ".." in rel.parts:
        raise _UnsafeState("invalid_source_path")
    path = root
    for part in rel.parts:
        path = path / part
        info = _local_stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise _UnsafeState("invalid_source_file")
    return path, info


def _js_sources(root):
    root = _local_root(root)
    names = _tracked_sources(
        root, "*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs", "*.mts", "*.cts"
    )
    for name in names:
        try:
            _source_path(root, name)
        except FileNotFoundError:
            continue
        return True
    return False


def _js_lane(js, node):
    if js:
        return "advisory_runtime_ok" if node else "optional_untested_no_node"
    return "unknown" if js is None else "not_present"


def probe_test_runner_and_lanes(root):
    """Report runner availability and advisory language coverage without running tests."""
    try:
        pytest = importlib.util.find_spec("pytest") is not None
    except (ImportError, ValueError):
        pytest = False
    node = shutil.which("node") is not None
    try:
        js = _js_sources(root)
    except (OSError, ValueError, subprocess.SubprocessError):
        js = None
    lane = _js_lane(js, node)
    lanes = dict(python="pytest_available" if pytest else "pytest_missing", js_ts=lane)
    details = dict(python=sys.executable, pytest=pytest, node=node, lanes=lanes)
    summary = f"Python {sys.executable}, pytest {'available' if pytest else 'missing'}, JS/TS {lane}"
    if not pytest:
        return _probe(
            "runner_and_lanes",
            "warn",
            summary,
            details,
            "Install pytest or use factory first-proof --python <path-to-venv-python>",
        )
    if js and not node:
        return _probe(
            "runner_and_lanes",
            "warn",
            summary,
            details,
            "Make Node available for JS/TS checks.",
        )
    return _probe(
        "runner_and_lanes", "ok" if js is not None else "info", summary, details
    )


def _smoke_candidates(root):
    candidates = []
    for name in _tracked_sources(root, "*.py"):
        _, info = _source_path(root, name)
        if 0 < info.st_size <= 128 * 1024:
            candidates.append((info.st_size, name))
    return [name for _, name in sorted(candidates)[:3]]


def _ast_sample(root, names):
    for name in names:
        path, info = _source_path(root, name)
        with path.open("rb") as stream:
            raw = stream.read(128 * 1024 + 1)
        if len(raw) != info.st_size or len(raw) > 128 * 1024:
            raise ValueError("Source changed")
        ast.parse(raw, filename=name)
    return dict(files=len(names), mode="ast_smoke")


def _sample_metrics(root, names, callback):
    result = dict((callback or _ast_sample)(root, list(names)))
    if type(result.get("files")) is not int or result["files"] != len(names):
        raise ValueError("Incomplete smoke scan")
    if result.get("complete", True) is not True or result.get("ok", True) is not True:
        raise ValueError("Incomplete smoke scan")
    for key in ("state", "status"):
        if str(result.get(key, "ok")).lower() not in (
            "ok",
            "pass",
            "complete",
            "clean",
        ):
            raise ValueError("Unsuccessful smoke scan")
    return dict(files=len(names), mode=str(result.get("mode", "worker"))[:64])


def probe_bounded_scan_smoke(root, scan_sample_fn=None):
    """Parse up to three tracked Python files or check an injected worker sample."""
    start = time.perf_counter()
    try:
        root = _local_root(root)
        names = _smoke_candidates(root)
        if not names:
            return _probe(
                "probe_scan",
                "info",
                "No small tracked Python files available",
                {"files": 0},
            )
        details = _sample_metrics(root, names, scan_sample_fn)
    except Exception as exc:
        return _probe(
            "probe_scan",
            "fail",
            f"Smoke scan failed ({type(exc).__name__})",
            {"files": 0},
            "Check source access and worker startup.",
        )
    details["selection"] = "smallest nonempty tracked Python files, then path"
    details["elapsed_s"] = round(time.perf_counter() - start, 3)
    return _probe(
        "probe_scan", "ok", f"{details['mode']} passed for {len(names)} files", details
    )


class _NoRegistryRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _registry_payload():
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRegistryRedirect()
    )
    request = urllib.request.Request(PYPI_JSON, headers={"Accept": "application/json"})
    with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
        if response.status != 200 or response.geturl() != PYPI_JSON:
            raise ValueError("Unexpected registry response")
        data = response.read(MAX_RESPONSE_BYTES + 1)
    if len(data) > MAX_RESPONSE_BYTES:
        raise ValueError("Registry response too large")
    info = json.loads(data)["info"]
    if info["name"] != PACKAGE or not _valid_version(info["version"]):
        raise ValueError("Invalid release metadata")
    return info["version"]


def _registry_fetch(result):
    try:
        result.append(("ok", _registry_payload()))
    except urllib.error.HTTPError as exc:
        exc.close()
        status = "transient" if exc.code == 429 or 500 <= exc.code < 600 else "warn"
        result.append((status, None))
    except (OSError, EOFError, http.client.IncompleteRead):
        result.append(("transient", None))
    except (ValueError, TypeError, KeyError, RecursionError, http.client.HTTPException):
        result.append(("warn", None))


def probe_online_registry_drift(core_version):
    """Compare the installed core version with fixed PyPI metadata when opted in."""
    if not _valid_version(core_version):
        return _probe("registry", "warn", "Invalid local core version", {})
    result = []
    reader = threading.Thread(target=_registry_fetch, args=(result,), daemon=True)
    reader.start()
    reader.join(TIMEOUT_SECONDS)
    status, latest = (
        result[0] if result and not reader.is_alive() else ("transient", None)
    )
    if status == "transient":
        return _probe("registry", status, "PyPI temporarily unavailable", {})
    if status != "ok":
        return _probe("registry", status, "Unexpected PyPI metadata", {})
    details = {"local": core_version, "pypi": latest}
    if latest != core_version:
        return _probe("registry", "warn", "Local version differs from PyPI", details)
    return _probe("registry", "ok", "Local version matches PyPI", details)


_SAMPLE_WORKER = """
from pathlib import Path
import sys

source = Path(sys.argv[1])
sys.path.insert(0, str(source.parent.parent))
import factoryline
if Path(factoryline.__file__).resolve() != source:
    raise SystemExit(1)
from factoryline.review_audits import security_scan

count = int(sys.argv[2])
report = security_scan(Path.cwd(), cache_enabled=False, max_files=count)
coverage = report["audit_coverage"]
if report["state"] not in {"CLEAN", "FINDINGS", "BLOCKED"}:
    raise SystemExit(1)
if coverage["complete"] is not True or coverage["inventory_complete"] is not True:
    raise SystemExit(1)
if coverage["measurement_state"] != "complete":
    raise SystemExit(1)
if any(coverage[key] != count for key in ("files_discovered", "files_attempted", "files_audited")):
    raise SystemExit(1)
if any(report[key] for key in ("parse_errors", "unreadable_sources", "oversized_sources")):
    raise SystemExit(1)
"""


def _copy_sample(root, names, destination):
    for index, name in enumerate(names):
        path, info = _source_path(root, name)
        if path.suffix != ".py" or info.st_size > 128 * 1024:
            raise ValueError("Invalid smoke source")
        with path.open("rb") as stream:
            raw = stream.read(128 * 1024 + 1)
            opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened) or len(raw) != info.st_size:
            raise ValueError("Smoke source changed")
        (destination / f"sample_{index}.py").write_bytes(raw)


def _worker_sample(root, names):
    """Run the static scanner on isolated copies, returning only verified counts."""
    root = _local_root(root)
    if not 1 <= len(names) <= 3 or len(set(names)) != len(names):
        raise ValueError("Expected one to three distinct Python files")
    if Path(tempfile.gettempdir()).resolve().is_relative_to(root):
        raise ValueError("Smoke workspace must be external")
    source = Path(__file__).resolve().with_name("__init__.py")
    with tempfile.TemporaryDirectory() as directory:
        sandbox = Path(directory)
        _copy_sample(root, names, sandbox)
        env = {
            key: os.environ[key]
            for key in ("SYSTEMROOT", "WINDIR")
            if key in os.environ
        }
        env.update(
            HOME=directory,
            USERPROFILE=directory,
            TEMP=directory,
            TMP=directory,
            TMPDIR=directory,
        )
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                _SAMPLE_WORKER,
                str(source),
                str(len(names)),
            ],
            cwd=sandbox,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=25,
        )
        if result.returncode:
            raise ValueError("Incomplete static scan sample")
    return {"files": len(names), "mode": "worker", "complete": True}


def codeql_location(root):
    """Report discovery only, rejecting workspace tools without invoking binaries."""
    path = shutil.which("codeql")
    if not path:
        return "absent"
    try:
        binary = Path(path)
        if not binary.is_absolute() or binary.resolve(strict=True).is_relative_to(root):
            return "workspace_or_relative"
        if not binary.is_file():
            return "unavailable"
    except (OSError, RuntimeError):
        return "unavailable"
    return "on_path"


def _sample_bytes(root, name, limit=16384):
    path, info = _source_path(root, name)
    if info.st_size > limit:
        return b""
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        data = stream.read(limit + 1)
    if (
        not os.path.samestat(info, opened)
        or len(data) != info.st_size
        or _file_identity(info) != _file_identity(_local_stat(path))
    ):
        raise ValueError("Sample changed")
    return data
