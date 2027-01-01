"""Privacy-safe lifecycle telemetry for FactoryLine CLI operations.

The recorder is local. It captures command family, status, timing, exit code and
package provenance, but never prompts, paths, arguments, source, or logs.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
import uuid
from collections import OrderedDict
from contextlib import closing, contextmanager
from contextvars import ContextVar
from functools import lru_cache, wraps
from threading import RLock
from typing import Any, Iterable, Sequence

from . import GOVERNOR_OUTPUTS, __version__


LIFECYCLE_SCHEMA = "factory.ops-lifecycle.v1"
LIFECYCLE_DIR = Path(".factory") / "ops" / "lifecycle"
_LIFECYCLE_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_LIFECYCLE_CACHE_LOCK = RLock()
_LIFECYCLE_CACHE_LIMIT = 256
_LIFECYCLE_CACHE_MAX_BYTES = 65_536
_LIFECYCLE_RECEIPT_MAX_BYTES = 1_048_576
_LIFECYCLE_READ_WORKERS = 8
_PHASE_RECORD_LIMIT = 12
_PROVENANCE_CACHE_ENTRIES = 64  # installs and worktrees share one cache folder
_PHASE_NAMES = frozenset(
    "entrypoint_startup cli_parse cli_dispatch source_inventory source_audit proof_evaluation proof_verification child_execution child_launch child_wait child_cleanup receipt_payload source_read source_hash source_parse source_index".split()
)
_SOURCE_PHASE_NAMES = frozenset(
    {"source_read", "source_hash", "source_parse", "source_index"}
)
_ACTIVE_PHASE_TELEMETRY: ContextVar["_PhaseTelemetry | None"] = ContextVar(
    "factory_lifecycle_phase_telemetry", default=None
)


class _PhaseTelemetry:
    """One bounded, invocation-local phase summary for a lifecycle receipt."""

    def __init__(self, started_monotonic: float) -> None:
        self.started_monotonic = started_monotonic
        self._phases: dict[str, dict[str, Any]] = {}
        self._dropped_calls = 0
        self._dropped_phase_names: set[str] = set()

    def record(self, name: str, elapsed_ns: int, *, completed: bool) -> None:
        """Accumulate one recognized phase without retaining operation inputs."""
        if name not in _PHASE_NAMES or elapsed_ns < 0:
            return
        phase = self._phases.get(name)
        if phase is None:
            if len(self._phases) >= _PHASE_RECORD_LIMIT:
                self._dropped_calls = min(self._dropped_calls + 1, 2**31 - 1)
                self._dropped_phase_names.add(name)
                return
            phase = {
                "phase": name,
                "elapsed_ns": 0,
                "calls": 0,
                "completed": 0,
                "incomplete": 0,
            }
            self._phases[name] = phase
        phase["elapsed_ns"] += elapsed_ns
        phase["calls"] += 1
        phase["completed" if completed else "incomplete"] += 1

    def snapshot(self) -> dict[str, Any]:
        """Copy observed phase totals and report whether any measured call failed."""
        phases = []
        for name in sorted(self._phases):
            phase = self._phases[name].copy()
            phase["elapsed_ms"] = round(phase.pop("elapsed_ns") / 1_000_000)
            phases.append(phase)
        observed = {item["phase"] for item in phases}
        source_observed = observed & _SOURCE_PHASE_NAMES
        missing = sorted(_SOURCE_PHASE_NAMES - source_observed)
        source_failed = any(
            item["phase"] in _SOURCE_PHASE_NAMES and item["incomplete"]
            for item in phases
        )
        if source_failed or self._dropped_calls:
            source_status = "incomplete"
        elif not source_observed:
            source_status = "not_observed"
        elif missing:
            source_status = "incomplete"
        else:
            source_status = "complete"
        return {
            "phases": phases,
            "status": "incomplete"
            if self._dropped_calls or any(item["incomplete"] for item in phases)
            else "complete",
            "dropped_calls": self._dropped_calls,
            "dropped_phase_names": sorted(self._dropped_phase_names),
            "source_attribution": {
                "status": source_status,
                "coverage_scope": "selected_static_scan_operations",
                "covered_operations": [
                    "review_audits Python source byte reads",
                    "review_audits SHA-256 bindings and freshness rechecks",
                    "review_audits oracle and per-file AST parsing",
                    "implementation_audit stable import-index construction",
                ],
                "excluded_operations": [
                    "configuration and runtime-input reads, parsing, and hashing",
                    "AST parsing outside the selected static-scan boundaries",
                    "BoundSourceBytes fallback byte-identity hashing",
                ],
                "expected_phases": sorted(_SOURCE_PHASE_NAMES),
                "observed_phases": sorted(source_observed),
                "missing_phases": missing,
            },
        }


def _measure_call(name: str, operation, *args, **kwargs):
    with _measure_phase(name):
        return operation(*args, **kwargs)


def _measure_hash(name: str, hasher, data: bytes) -> str:
    return _measure_call(name, lambda: hasher(data).hexdigest())


def _measure_parse(parser, data: bytes, root: Path, path: Path):
    filename = path.relative_to(root).as_posix()
    try:
        with _measure_phase("source_parse"):
            tree = parser(data, filename=filename)
            # A fresh filename or warning policy can change compilation for identical bytes.
            compile(tree, filename, "exec", dont_inherit=True)
            return tree
    except ValueError as exc:
        if type(exc) is not ValueError or b"\x00" not in data:
            raise
        raise SyntaxError(str(exc), (filename, None, None, None)) from exc


def _measured_phase(name: str):
    def decorate(operation):
        @wraps(operation)
        def measured(*args, **kwargs):
            return _measure_call(name, operation, *args, **kwargs)

        return measured

    return decorate


def _measured_source_read(operation):
    @wraps(operation)
    def measured(workspace, relative, *args, **kwargs):
        if not str(relative).casefold().endswith(".py"):
            return operation(workspace, relative, *args, **kwargs)
        return _measure_call(
            "source_read", operation, workspace, relative, *args, **kwargs
        )

    return measured


@contextmanager
def _phase_telemetry(started_monotonic: float):
    telemetry = _PhaseTelemetry(started_monotonic)
    token = _ACTIVE_PHASE_TELEMETRY.set(telemetry)
    try:
        yield telemetry
    finally:
        _ACTIVE_PHASE_TELEMETRY.reset(token)


@contextmanager
def _measure_phase(name: str, *, enabled: bool = True):
    telemetry = _ACTIVE_PHASE_TELEMETRY.get()
    if not enabled or telemetry is None or name not in _PHASE_NAMES:
        yield
        return
    started = time.monotonic_ns()
    try:
        yield
    except BaseException:
        telemetry.record(name, time.monotonic_ns() - started, completed=False)
        raise
    else:
        telemetry.record(name, time.monotonic_ns() - started, completed=True)


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    from .telemetry import _atomic_json as write

    write(path, payload)


def _command_family(argv: Iterable[str]) -> str:
    """Return a bounded command label without retaining user arguments."""
    values = [str(item) for item in argv]
    if not values:
        return "home"
    # Only the top-level command is retained.  A second positional token may
    # be a free-form prompt, path, feature name, or user-supplied identifier;
    # retaining it would leak arguments and defeat the privacy boundary.
    return next((item for item in values if not item.startswith("-")), "unknown")


def _digest(payload: dict[str, Any]) -> str:
    body = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def _scan_machine_option(argv: Iterable[str], names: Iterable[str]) -> bool:
    """Recognize argparse's accepted long-option prefixes without loading parsers."""
    values = tuple(argv)
    return values[:1] == ("scan",) and any(
        value.startswith("--") and any(name.startswith(value) for name in names)
        for value in values[1:]
    )


def is_read_only_command(argv: Iterable[str]) -> bool:
    """Identify commands whose existing contract guarantees zero workspace writes."""
    argv = tuple(argv)
    if not argv:
        return True
    if argv[:2] == ("intake", "plan"):
        return not any(arg.startswith("--approv") for arg in argv[2:])
    if argv[:2] in {("appforge", "prove"), ("revenue", "appforge-prove")}:
        flags = {value.partition("=")[0] for value in argv[2:]}
        return (
            bool(flags.intersection({"--verify", "--org"})) and "--brief" not in flags
        )
    if _scan_machine_option(argv, ("--output-contract", "--pre-commit-config")):
        return True
    prefix: list[str] = []
    for item in argv[:2]:
        value = str(item)
        if value.startswith("-"):
            break
        prefix.append(value)
    return tuple(prefix) in {
        ("home",),
        ("status",),
        ("memory", "brief"),
        ("github", "overview"),
        ("graph", "ops"),
        ("graph", "portfolio"),
        ("intent", "inspect"),
        ("judgment", "safety-case"),
        ("mcp", "request"),
        ("mcp", "status"),
        ("mcp", "config"),
        ("mcp", "serve"),
        ("mcp", "serve-http"),
        ("agent", "control"),
        ("agent", "contract"),
        ("agent", "attestation"),
        ("agent", "route"),
        ("agent", "route-audit"),
        ("workspace", "inspect"),
        ("runtime-audit", "mutation-diff"),
        ("revenue", "appforge-status"),
        ("revenue", "appforge-next"),
        ("revenue", "memory-query"),
        ("appforge", "status"),
        ("appforge", "next"),
        ("appforge", "physical-release-matrix"),
        ("revenue", "appforge-physical-release-matrix"),
    }


def _python_file_stats(directory: Path) -> list[tuple[Path, os.stat_result]]:
    """One directory listing per folder; Windows returns size and mtime with each entry."""
    found: list[tuple[Path, os.stat_result]] = []
    pending = [directory]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                if entry.is_dir() and entry.name != "__pycache__":  # caches hold no .py
                    pending.append(Path(entry.path))
                elif entry.name.endswith(".py") and entry.is_file():
                    found.append((Path(entry.path), entry.stat()))
    return found


def provenance_cache_key(package_dir: Path) -> str:
    """Stat-only identity of the installed build: every .py file's size and mtime, plus git HEAD/index times."""
    rows = [__version__, str(package_dir)]
    for path, info in sorted(_python_file_stats(package_dir), key=lambda row: row[0]):
        rows.append(
            f"{path.relative_to(package_dir).as_posix()}:{info.st_size}:{info.st_mtime_ns}"
        )
    for marker in (
        package_dir.parent / ".git" / "HEAD",
        package_dir.parent / ".git" / "index",
    ):
        rows.append(
            f"{marker.name}:{marker.stat().st_mtime_ns}"
            if marker.exists()
            else f"{marker.name}:-"
        )
    return hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()


def _provenance_cache_dir() -> Path:
    if configured := os.environ.get("FACTORYLINE_CACHE_DIR"):
        return Path(configured)
    return (
        Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "factoryline"
    )


@lru_cache(maxsize=1)
def _cached_provenance() -> dict[str, Any]:
    """X-SPD-2: reuse the build hash across processes while no source file or git state changed."""
    package_dir = Path(__file__).resolve().parent
    cache: Path | None = None
    try:
        cache = (
            _provenance_cache_dir()
            / f"provenance-{provenance_cache_key(package_dir)}.json"
        )
        cached = json.loads(cache.read_text(encoding="utf-8"))
        if (
            isinstance(cached, dict)
            and cached.get("schema") == "factoryline.provenance.v1"
        ):
            return cached
    except (OSError, ValueError):
        pass
    from .protocol import provenance

    value = provenance()
    if cache is not None:
        _write_provenance_cache(cache, value)
    return value


def _write_provenance_cache(cache: Path, value: dict[str, Any]) -> None:
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        # Avoid mkstemp's Windows PermissionError retries in this optional cache.
        temporary = cache.with_name(f".provenance-{uuid.uuid4().hex}.tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(value, stream, sort_keys=True)
            os.replace(temporary, cache)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
        entries = sorted(
            cache.parent.glob("provenance-*.json"), key=lambda p: p.stat().st_mtime_ns
        )
        for stale in entries[:-_PROVENANCE_CACHE_ENTRIES]:  # oldest builds first
            stale.unlink(missing_ok=True)
    except OSError:
        pass


LEGACY_LIVE_IGNORE = (
    b"/.gitignore\n/viewer.json\n/viewer-builds.json\n/viewer.lock\n"
    b"/recheck.lock\n/telemetry.sqlite3*\n/panel.json\n/popup-[0-9]*.once\n/fleet-counts.json\n/bridge-report.json\n"
    b"/operation-*.json\n/operation-*.daily\n/context/\n/checks/operation-????????????????????-*.json\n"
)
LIVE_IGNORE = LEGACY_LIVE_IGNORE + b"/recheck-" + b"[0-9a-f]" * 64 + b".json\n"
_LIFECYCLE_PATTERNS = (
    "/lifecycle/" + "[0-9a-f]" * 32 + ".json\n/lifecycle/.*.json.*.tmp\n"
)
_PRE_GOVERNOR_STATE = (
    "/.gitignore\n"
    + _LIFECYCLE_PATTERNS.replace("/lifecycle/", "/ops/lifecycle/")
    + "/cache/security-sensors.v1.json\n"
    "/adoption/events/*.json\n"
    "/adoption/first-proof/first-proof-*/\n"
    "/live*/operation-*.json\n"
    "/live*/operation-*.daily\n/live*/recheck.lock\n/live/telemetry.sqlite3*\n"
).encode("ascii")
_LOCAL_STATE = (
    _PRE_GOVERNOR_STATE + "".join(f"/{p}\n" for p in GOVERNOR_OUTPUTS).encode()
)
_LOCAL_POLICIES = {
    ".factory/.gitignore": _LOCAL_STATE,
    ".factory/ops/.gitignore": ("/.gitignore\n" + _LIFECYCLE_PATTERNS).encode("ascii"),
}


def install_governor_ignore(root: Path) -> None:
    """A hook can run before the first lifecycle event in a new workspace."""
    if (root / ".git").exists():
        from .repo_coordination import install_local_ignore

        install_local_ignore(root / ".factory/.gitignore", _LOCAL_STATE)


def _lifecycle_directory(root: Path) -> Path:
    """Never follow links or replace a project-owned ignore policy."""
    folder = root
    for name in LIFECYCLE_DIR.parts:
        folder = folder / name
        folder.mkdir(exist_ok=True)
        info = folder.lstat()
        if folder.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Linked telemetry directory")
    if (root / ".git").exists():
        from .repo_coordination import install_local_ignore

        for name, contents in _LOCAL_POLICIES.items():
            install_local_ignore(root / name, contents)
    return folder


def record_lifecycle(
    root: Path,
    argv: list[str],
    *,
    started_monotonic: float,
    exit_code: int,
    status: str,
    error_code: str | None = None,
) -> Path:
    """Write one immutable, privacy-safe CLI lifecycle receipt."""
    if not Path(root).is_dir():
        # A mistyped --root is never created just to hold a receipt.
        raise FileNotFoundError(f"lifecycle root is not a folder: {root}")
    phase_telemetry = _ACTIVE_PHASE_TELEMETRY.get()
    if phase_telemetry is not None:
        started_monotonic = phase_telemetry.started_monotonic
    payload_started = time.monotonic_ns()
    workspace = Path(root).resolve()
    started_at = datetime.now(timezone.utc)
    identity = _cached_provenance()
    payload: dict[str, Any] = {
        "schema": LIFECYCLE_SCHEMA,
        "run_id": uuid.uuid4().hex,
        "command_family": _command_family(argv),
        "status": status,
        "exit_code": int(exit_code),
        "elapsed_ms": max(0, round((time.monotonic() - started_monotonic) * 1000)),
        "started_at": started_at.isoformat(),
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "provenance": {
            "package": "factoryline-code-factory",
            "version": __version__,
            "build_hash": identity.get("build_hash"),
            "source_commit": identity.get("source_commit"),
            "install_origin": identity.get("install_origin"),
            "identity_complete": bool(identity.get("identity_complete")),
        },
        "scope_limits": [
            "local CLI lifecycle only",
            "command arguments, prompts, paths, source, and logs are excluded",
            "does not measure provider usage or prove productivity savings",
        ],
    }
    if error_code:
        payload["error_code"] = str(error_code)[:120]
    if phase_telemetry is not None:
        phase_telemetry.record(
            "receipt_payload",
            time.monotonic_ns() - payload_started,
            completed=True,
        )
        payload["phase_telemetry"] = phase_telemetry.snapshot()
    payload["receipt_sha256"] = _digest(payload)
    destination = _lifecycle_directory(workspace) / f"{payload['run_id']}.json"
    _atomic_json(destination, payload)
    return destination


def _cached_lifecycle_payload(raw: bytes, digest: str) -> dict[str, Any] | None:
    with _LIFECYCLE_CACHE_LOCK:
        value = _LIFECYCLE_CACHE.get(digest)
        if value is not None:
            _LIFECYCLE_CACHE.move_to_end(digest)
    if value is None:
        parsed = json.loads(raw.decode("utf-8-sig"))
        value = parsed if isinstance(parsed, dict) else None
        if value is not None and len(raw) <= _LIFECYCLE_CACHE_MAX_BYTES:
            with _LIFECYCLE_CACHE_LOCK:
                _LIFECYCLE_CACHE[digest] = value
                _LIFECYCLE_CACHE.move_to_end(digest)
                while len(_LIFECYCLE_CACHE) > _LIFECYCLE_CACHE_LIMIT:
                    _LIFECYCLE_CACHE.popitem(last=False)
    return value


def _lifecycle_receipt_schema_error(value: object) -> str | None:
    if not isinstance(value, dict) or value.get("schema") != LIFECYCLE_SCHEMA:
        return "schema_mismatch"
    return None


def _lifecycle_receipt_digest_error(value: dict[str, Any]) -> str | None:
    receipt_digest = value.get("receipt_sha256")
    core = {key: item for key, item in value.items() if key != "receipt_sha256"}
    if not isinstance(receipt_digest, str) or receipt_digest != _digest(core):
        return "receipt_digest_mismatch"
    return None


def _lifecycle_receipt_elapsed_error(value: dict[str, Any]) -> str | None:
    elapsed = value.get("elapsed_ms")
    if isinstance(elapsed, bool) or not isinstance(elapsed, int) or elapsed < 0:
        return "invalid_elapsed_ms"
    return None


def _read_lifecycle_receipt(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Read, content-cache, and validate one bounded immutable receipt."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(_LIFECYCLE_RECEIPT_MAX_BYTES + 1)
        if len(raw) > _LIFECYCLE_RECEIPT_MAX_BYTES:
            return None, "receipt_too_large"
        digest = hashlib.sha256(raw).hexdigest()
        value = _cached_lifecycle_payload(raw, digest)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, "unreadable_or_invalid_json"
    error = _lifecycle_receipt_schema_error(value)
    if error:
        return None, error
    error = _lifecycle_receipt_digest_error(value)
    if error:
        return None, error
    error = _lifecycle_receipt_elapsed_error(value)
    if error:
        return None, error
    return value, None


def _read_lifecycle_inventory(
    workspace: Path,
) -> tuple[list[dict[str, Any]], int, dict[str, int], bool]:
    from .receipt_index import indexed_receipt_paths

    rows: list[dict[str, Any]] = []
    invalid = 0
    invalid_reasons: dict[str, int] = {}
    paths = indexed_receipt_paths(
        workspace,
        max_files=10_000,
        max_scan_files=100_000,
        suffixes={".json"},
        under=LIFECYCLE_DIR,
        # Every file is read and SHA-256 checked below; we need fresh directory
        # membership, not filesystem-mtime ordering, for this aggregate.
        validate_file_metadata=False,
    )
    from .worker_budget import optimal_worker_count, ordered_work

    scan_bounded = len(paths) >= 10_000
    workers = optimal_worker_count(
        "io_bound", items=len(paths), cap=max(16, _LIFECYCLE_READ_WORKERS)
    )
    # Amortize executor overhead on large inventories without queueing all paths.
    batch_size = min(16, max(1, len(paths) // max(1, workers * 4)))
    for value, reason in ordered_work(
        _read_lifecycle_receipt, paths, workers, batch_size=batch_size
    ):
        if reason is not None:
            invalid += 1
            invalid_reasons[reason] = invalid_reasons.get(reason, 0) + 1
        elif value is not None:
            rows.append(value)
    return rows, invalid, invalid_reasons, scan_bounded


def _lifecycle_counts(
    rows: list[dict[str, Any]],
) -> tuple[dict[str, int], dict[str, int]]:
    statuses: dict[str, int] = {}
    commands: dict[str, int] = {}
    for row in rows:
        statuses[str(row.get("status", "unknown"))] = (
            statuses.get(str(row.get("status", "unknown")), 0) + 1
        )
        commands[str(row.get("command_family", "unknown"))] = (
            commands.get(str(row.get("command_family", "unknown")), 0) + 1
        )

    return statuses, commands


def _percentile(values: list[int], percentile_value: int) -> int | None:
    if not values:
        return None
    # Nearest-rank percentile is deterministic and avoids interpolation
    # that could imply precision beyond integer-millisecond observations.
    position = max(0, (len(values) * percentile_value + 99) // 100 - 1)
    return values[min(position, len(values) - 1)]


def _latency_by_command(
    rows: list[dict[str, Any]], commands: dict[str, int]
) -> dict[str, dict[str, int | None]]:
    latency_by_command: dict[str, dict[str, int | None]] = {}
    for command in sorted(commands):
        values = sorted(
            int(row["elapsed_ms"])
            for row in rows
            if str(row.get("command_family", "unknown")) == command
        )
        latency_by_command[command] = {
            "count": len(values),
            "p50_ms": _percentile(values, 50),
            "p95_ms": _percentile(values, 95),
            "max_ms": values[-1] if values else None,
        }
    return latency_by_command


def _lifecycle_inventory_result(
    rows: list[dict[str, Any]],
    invalid: int,
    invalid_reasons: dict[str, int],
    scan_bounded: bool,
    statuses: dict[str, int],
    commands: dict[str, int],
) -> dict[str, Any]:
    elapsed_values = sorted(int(row["elapsed_ms"]) for row in rows)
    elapsed = sum(elapsed_values)
    latency_by_command = _latency_by_command(rows, commands)
    return {
        "schema": LIFECYCLE_SCHEMA,
        "receipt_count": len(rows),
        "invalid_count": invalid,
        "coverage": {
            "status": "partial" if scan_bounded or invalid else "complete_within_bound",
            "file_limit": 10_000,
        },
        "statuses": dict(sorted(statuses.items())),
        "commands": dict(sorted(commands.items())),
        "total_elapsed_ms": elapsed,
        "average_elapsed_ms": round(elapsed / len(rows), 1) if rows else None,
        "latency_ms": {
            "p50": _percentile(elapsed_values, 50),
            "p95": _percentile(elapsed_values, 95),
            "max": elapsed_values[-1] if elapsed_values else None,
        },
        "latency_by_command": latency_by_command,
        "invalid_reasons": dict(sorted(invalid_reasons.items())),
        "provenance_complete": sum(
            bool(
                isinstance(row.get("provenance"), dict)
                and row["provenance"].get("identity_complete") is True
            )
            for row in rows
        ),
        "claim_boundary": "Local lifecycle observations only; no provider, token, cost, or productivity claim.",
    }


def lifecycle_inventory(root: Path) -> dict[str, Any]:
    """Aggregate lifecycle receipts without exposing command arguments."""
    workspace = Path(root).resolve()
    rows, invalid, invalid_reasons, scan_bounded = _read_lifecycle_inventory(workspace)
    statuses, commands = _lifecycle_counts(rows)
    return _lifecycle_inventory_result(
        rows, invalid, invalid_reasons, scan_bounded, statuses, commands
    )


WAL_SCHEMA_VERSION = "factory.wal-telemetry.v1"
LEASE_SCHEMA = "factory.workspace-lease.v1"
MAX_LEASE_TTL_SECONDS = 1800
DEFAULT_LEASE_TTL_SECONDS = 300
_SAFE_AGENT_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,80}$")


def _telemetry_db_path(root: Path, *, create: bool = True) -> Path:
    folder = Path(root).resolve(strict=True)
    for name in (".factory", "live"):
        folder /= name
        if create:
            folder.mkdir(exist_ok=True)
        info = folder.lstat()
        if folder.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Linked telemetry directory")
    db = folder / "telemetry.sqlite3"
    for suffix in ("", "-shm", "-wal", "-journal"):
        path = db.with_name(db.name + suffix)
        try:
            info = path.lstat()
            # SQLite can unlink a sidecar while macOS is collecting its metadata.
            if suffix and info.st_nlink == 0 and stat.S_ISREG(info.st_mode):
                info = path.lstat()
        except FileNotFoundError:
            continue
        reparse = getattr(info, "st_file_attributes", 0) & 0x400
        if info.st_nlink != 1 or stat.S_ISLNK(info.st_mode) or reparse:
            raise ValueError("Linked telemetry file")
    return db


_PROCESS_TOKEN = uuid.uuid4().hex


def _reset_lease_owner():
    global _PROCESS_TOKEN
    _PROCESS_TOKEN = uuid.uuid4().hex


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_lease_owner)


def _schema_version(conn):
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version not in (0, 1):
        raise ValueError("Unsupported telemetry schema")
    return version


@contextmanager
def _telemetry_reader(root: Path):
    path = _telemetry_db_path(root, create=False)
    if not path.is_file():
        raise FileNotFoundError
    uri = path.as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=0.1)) as conn:
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA query_only=ON")
        if hasattr(conn, "setlimit"):
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 131072)
        _schema_version(conn)
        yield conn


def _journal_mode(conn):
    # A cold WAL upgrade may return SQLITE_BUSY without invoking the busy handler.
    for attempt in range(7):
        try:
            mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            break
        except sqlite3.OperationalError as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 255
            if code not in (5, 6) and "locked" not in str(exc).lower():
                mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
                break
            if attempt == 6:
                raise
            time.sleep(0.005 * 2**attempt)
    if mode not in ("wal", "delete"):
        raise sqlite3.OperationalError("No safe telemetry journal available")
    return mode


@contextmanager
def _open_telemetry_db(root: Path):
    with closing(sqlite3.connect(str(_telemetry_db_path(root)))) as conn, conn:
        conn.execute("PRAGMA busy_timeout=3000")
        conn.execute("PRAGMA trusted_schema=OFF")
        _schema_version(conn)
        mode = _journal_mode(conn)
        if mode == "wal":
            conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("BEGIN IMMEDIATE")
        if _schema_version(conn) == 0:
            conn.execute("""CREATE TABLE IF NOT EXISTS ops_policy (
                key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS agent_leases (
                lease_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, host TEXT NOT NULL,
                paths_json TEXT NOT NULL, acquired_at REAL NOT NULL, expires_at REAL NOT NULL)""")
            conn.execute("ALTER TABLE agent_leases ADD COLUMN owner_token TEXT")
            conn.execute("""CREATE TABLE IF NOT EXISTS ops_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, recorded_at TEXT NOT NULL, brick TEXT NOT NULL,
                action TEXT NOT NULL, status TEXT NOT NULL, elapsed_ms INTEGER, receipt_sha256 TEXT)""")
            conn.execute("PRAGMA user_version=1")
        yield conn, mode


def save_ops_policy(root: Path, policy: dict[str, Any]) -> dict[str, Any]:
    """Persist LiveAssistant ops policy atomically in SQLite."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    encoded = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    with _open_telemetry_db(root) as (conn, mode):
        conn.execute(
            "INSERT INTO ops_policy(key, value_json, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
            ("live_ops_policy", encoded, now),
        )
    return dict(
        schema=WAL_SCHEMA_VERSION, saved=True, updated_at=now, journal_mode=mode
    )


def load_ops_policy(root: Path) -> dict[str, Any] | None:
    """Load persisted LiveAssistant ops policy from SQLite if present."""
    try:
        with _telemetry_reader(root) as conn:
            row = conn.execute(
                "SELECT value_json FROM ops_policy WHERE key = ?",
                ("live_ops_policy",),
            ).fetchone()
        if not row:
            return None
        parsed = json.loads(row[0])
        return parsed if isinstance(parsed, dict) else None
    except (OSError, ValueError, sqlite3.Error):
        return None


def record_wal_event(
    root: Path,
    *,
    brick: str,
    action: str,
    status: str,
    elapsed_ms: int | None = None,
    receipt_sha256: str | None = None,
) -> None:
    """Append a bounded lifecycle event into SQLite (non-fatal on I/O errors)."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        with _open_telemetry_db(root) as (conn, mode):
            row = now, str(brick), str(action), str(status), elapsed_ms, receipt_sha256
            conn.execute(
                "INSERT INTO ops_events(recorded_at, brick, action, status, elapsed_ms, receipt_sha256) VALUES (?, ?, ?, ?, ?, ?)",
                row,
            )
            conn.execute(
                "DELETE FROM ops_events WHERE id NOT IN "
                "(SELECT id FROM ops_events ORDER BY id DESC LIMIT 1000)"
            )
    except (OSError, ValueError, sqlite3.Error):
        return


def _strip_dot_slash(value: Any) -> str:
    clean = str(value or "").replace("\\", "/").strip()
    while clean.startswith("./"):
        clean = clean[2:]
    return clean


def _normalize_lease_paths(paths: Sequence[str]) -> list[str]:
    if not isinstance(paths, (list, tuple)) or not 1 <= len(paths) <= 64:
        raise ValueError("expected between 1 and 64 lease paths")
    clean: list[str] = []
    for raw in paths:
        if not isinstance(raw, str):
            raise ValueError("lease paths must be strings")
        norm = _strip_dot_slash(raw)
        if (
            len(norm) > 512
            or ":" in norm
            or any(part in ("", ".", "..") for part in norm.split("/"))
        ):
            raise ValueError(f"invalid workspace-relative lease path: {raw!r}")
        norm = os.path.normcase(norm).replace("\\", "/")
        if norm not in clean:
            clean.append(norm)
    return clean


def _paths_overlap(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _find_lease_conflicts(
    existing_rows: sqlite3.Cursor, paths: Sequence[str], now: float
) -> list[dict[str, Any]]:
    conflicts: list[dict[str, Any]] = []
    for lease_id, owner, host, paths_json, exp in existing_rows:
        owner_paths = _normalize_lease_paths(json.loads(paths_json))
        overlap = [p for p in paths if any(_paths_overlap(p, op) for op in owner_paths)]
        if overlap:
            conflicts.append(
                {
                    "lease_id": lease_id,
                    "held_by": owner,
                    "host": host,
                    "conflicting_paths": overlap,
                    "expires_in_seconds": max(0, round(exp - now)),
                }
            )
    return conflicts


def acquire_workspace_lease(
    root: Path,
    agent_id: str,
    paths: Sequence[str],
    *,
    host: str = "mcp",
    ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Acquire a cooperative TTL-bounded path lease in SQLite; report conflicts fail-closed."""
    if not isinstance(agent_id, str) or not _SAFE_AGENT_RE.fullmatch(agent_id):
        raise ValueError("agent_id must match ^[A-Za-z0-9._:@/-]{1,80}$")
    clean_paths = _normalize_lease_paths(paths)
    ttl = max(10, min(int(ttl_seconds), MAX_LEASE_TTL_SECONDS))
    with _open_telemetry_db(root) as (conn, mode):
        now = float(time.time() if now_ts is None else now_ts)
        conn.execute("DELETE FROM agent_leases WHERE expires_at <= ?", (now,))
        rows = conn.execute(
            "SELECT lease_id, agent_id, host, paths_json, expires_at FROM agent_leases "
            "WHERE agent_id != ? OR owner_token IS NOT ?",
            (agent_id, _PROCESS_TOKEN),
        )
        conflicts = _find_lease_conflicts(rows, clean_paths, now)
        result = dict(
            schema=LEASE_SCHEMA,
            agent_id=agent_id,
            paths=clean_paths,
            acquired=not conflicts,
            conflicts=conflicts,
            journal_mode=mode,
        )
        if conflicts:
            return result
        lease_id = f"lease-{uuid.uuid4().hex[:12]}"
        host, encoded = str(host)[:40], json.dumps(clean_paths)
        conn.execute(
            "INSERT INTO agent_leases (lease_id, agent_id, host, paths_json, acquired_at, "
            "expires_at, owner_token) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (lease_id, agent_id, host, encoded, now, now + ttl, _PROCESS_TOKEN),
        )
    return dict(result, lease_id=lease_id, host=host, ttl_seconds=ttl)


def release_workspace_lease(
    root: Path, agent_id: str, *, lease_id: str | None = None
) -> dict[str, Any]:
    """Release only this process's leases. Other processes must wait for expiry."""
    if not isinstance(agent_id, str) or not _SAFE_AGENT_RE.fullmatch(agent_id):
        raise ValueError("agent_id must match ^[A-Za-z0-9._:@/-]{1,80}$")
    with _open_telemetry_db(root) as (conn, mode):
        cur = conn.execute(
            "DELETE FROM agent_leases WHERE agent_id = ? AND owner_token = ? "
            "AND (? IS NULL OR lease_id = ?)",
            (agent_id, _PROCESS_TOKEN, lease_id, lease_id),
        )
        return dict(
            schema=LEASE_SCHEMA,
            agent_id=agent_id,
            journal_mode=mode,
            released_count=cur.rowcount,
        )


def active_workspace_leases(
    root: Path, *, now_ts: float | None = None
) -> dict[str, Any]:
    """Return all currently unexpired cooperative multi-agent workspace leases."""
    now = float(time.time() if now_ts is None else now_ts)
    empty = {"schema": LEASE_SCHEMA, "active_count": 0, "leases": []}
    try:
        with _telemetry_reader(root) as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            rows = conn.execute(
                "SELECT lease_id, agent_id, host, paths_json, expires_at FROM agent_leases "
                "WHERE expires_at > ? ORDER BY expires_at DESC LIMIT 65",
                (now,),
            ).fetchall()
        leases = [
            {
                "lease_id": lid,
                "agent_id": owner,
                "host": host,
                "paths": _normalize_lease_paths(json.loads(paths)),
                "expires_in_seconds": max(0, round(exp - now)),
            }
            for lid, owner, host, paths, exp in rows[:64]
        ]
    except FileNotFoundError:
        return empty
    except (
        OSError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
        sqlite3.Error,
    ):
        return {**empty, "state": "UNAVAILABLE", "active_count": None}
    return {
        **empty,
        "journal_mode": mode,
        "active_count": len(leases),
        "leases": leases,
        "truncated": len(rows) > 64,
    }
