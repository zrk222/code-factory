"""Privacy-safe lifecycle telemetry for FactoryLine CLI operations.

The recorder is deliberately local and aggregate-friendly.  It captures command
family, lifecycle status, timing, exit code, and immutable package provenance,
but never prompts, paths, arguments, source, or logs.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time
import uuid
from collections import OrderedDict
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache, wraps
from threading import RLock
from typing import Any, Iterable, Sequence

from . import __version__


LIFECYCLE_SCHEMA = "factory.ops-lifecycle.v1"
LIFECYCLE_DIR = Path(".factory") / "ops" / "lifecycle"
_LIFECYCLE_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_LIFECYCLE_CACHE_LOCK = RLock()
_LIFECYCLE_CACHE_LIMIT = 256
_LIFECYCLE_CACHE_MAX_BYTES = 65_536
_LIFECYCLE_RECEIPT_MAX_BYTES = 1_048_576
_LIFECYCLE_READ_WORKERS = 8
_PHASE_RECORD_LIMIT = 12
_PHASE_NAMES = frozenset(
    {
        "entrypoint_startup",
        "cli_parse",
        "cli_dispatch",
        "source_inventory",
        "source_audit",
        "proof_evaluation",
        "proof_verification",
        "child_execution",
        "child_launch",
        "child_wait",
        "child_cleanup",
        "receipt_payload",
        "source_read",
        "source_hash",
        "source_parse",
        "source_index",
    }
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
            compile(tree, filename, "exec", dont_inherit=True)
            return tree
    except ValueError as exc:
        if type(exc) is not ValueError or b"\x00" not in data:
            raise
        # Python 3.10 reports null-byte source as ValueError, later versions
        # as SyntaxError. Normalize only the parser's malformed-source case.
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
    if _scan_machine_option(argv, ("--output-contract", "--pre-commit-config")):
        return True
    prefix: list[str] = []
    for item in argv:
        value = str(item)
        if value.startswith("-"):
            break
        prefix.append(value)
        if len(prefix) == 2:
            break
    return tuple(prefix) in {
        ("home",),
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


def provenance_cache_key(package_dir: Path) -> str:
    """Stat-only identity of the installed build: every .py file's size and mtime, plus git HEAD/index times."""
    rows = [__version__, str(package_dir)]
    for path in sorted(package_dir.rglob("*.py")):
        info = path.stat()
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
    configured = os.environ.get("FACTORYLINE_CACHE_DIR") or os.environ.get(
        "XDG_CACHE_HOME"
    )
    base = Path(configured) if configured else Path.home() / ".cache"
    return base if os.environ.get("FACTORYLINE_CACHE_DIR") else base / "factoryline"


@lru_cache(maxsize=1)
def _cached_provenance() -> dict[str, Any]:
    """X-SPD-2: reuse the build hash across processes while no source file or git state changed."""
    package_dir = Path(__file__).resolve().parent
    try:
        cache: Path | None = (
            _provenance_cache_dir()
            / f"provenance-{provenance_cache_key(package_dir)}.json"
        )
    except OSError:
        cache = None
    try:
        cached = (
            json.loads(cache.read_text(encoding="utf-8")) if cache is not None else None
        )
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
    import tempfile

    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(dir=cache.parent, prefix=".provenance-")
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True)
        os.replace(temporary, cache)
        for stale in cache.parent.glob(
            "provenance-*.json"
        ):  # keep only the current build's entry
            if stale != cache:
                stale.unlink(missing_ok=True)
    except OSError:
        pass


_LIFECYCLE_PATTERNS = (
    "/lifecycle/" + "[0-9a-f]" * 32 + ".json\n/lifecycle/.*.json.*.tmp\n"
)
_LOCAL_STATE = (
    "/.gitignore\n"
    + _LIFECYCLE_PATTERNS.replace("/lifecycle/", "/ops/lifecycle/")
    + "/cache/security-sensors.v1.json\n"
    "/adoption/events/*.json\n"
    "/adoption/first-proof/first-proof-*/\n"
    "/live*/operation-*.json\n"
    "/live*/operation-*.daily\n"
).encode("ascii")
_LOCAL_POLICIES = {
    ".factory/.gitignore": _LOCAL_STATE,
    ".factory/ops/.gitignore": ("/.gitignore\n" + _LIFECYCLE_PATTERNS).encode("ascii"),
}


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
RECEIPT_VERIFY_SCHEMA = "factory.receipt-verify.v1"
MAX_LEASE_TTL_SECONDS = 1800
DEFAULT_LEASE_TTL_SECONDS = 300
_SAFE_AGENT_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,80}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


def _telemetry_db_path(root: Path) -> Path:
    workspace = Path(root).resolve()
    live_dir = workspace / ".factory" / "live"
    if live_dir.is_symlink():
        raise ValueError("refusing symlinked .factory/live directory")
    live_dir.mkdir(parents=True, exist_ok=True)
    db_path = live_dir / "telemetry.sqlite3"
    if db_path.is_symlink():
        raise ValueError("refusing symlinked telemetry.sqlite3")
    return db_path


def _open_telemetry_db(root: Path) -> sqlite3.Connection:
    db_path = _telemetry_db_path(root)
    conn = sqlite3.connect(str(db_path), timeout=3.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=3000")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS ops_policy (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agent_leases (
            lease_id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            host TEXT NOT NULL,
            paths_json TEXT NOT NULL,
            acquired_at REAL NOT NULL,
            expires_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ops_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recorded_at TEXT NOT NULL,
            brick TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL,
            elapsed_ms INTEGER,
            receipt_sha256 TEXT
        );
        """
    )
    return conn


def save_ops_policy(root: Path, policy: dict[str, Any]) -> dict[str, Any]:
    """Persist LiveAssistant ops policy atomically in SQLite WAL."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    encoded = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    with _open_telemetry_db(root) as conn:
        conn.execute(
            "INSERT INTO ops_policy(key, value_json, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
            ("live_ops_policy", encoded, now),
        )
    return {"schema": WAL_SCHEMA_VERSION, "saved": True, "updated_at": now}


def load_ops_policy(root: Path) -> dict[str, Any] | None:
    """Load persisted LiveAssistant ops policy from SQLite WAL if present."""
    try:
        db_path = Path(root).resolve() / ".factory" / "live" / "telemetry.sqlite3"
        if not db_path.is_file() or db_path.is_symlink():
            return None
        with _open_telemetry_db(root) as conn:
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
    """Append a bounded lifecycle event into SQLite WAL (non-fatal on I/O errors)."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        with _open_telemetry_db(root) as conn:
            conn.execute(
                "INSERT INTO ops_events(recorded_at, brick, action, status, elapsed_ms, receipt_sha256) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (now, str(brick), str(action), str(status), elapsed_ms, receipt_sha256),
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
    clean: list[str] = []
    for raw in paths:
        if not isinstance(raw, str):
            raise ValueError("lease paths must be strings")
        norm = _strip_dot_slash(raw)
        if not norm or norm.startswith("/") or ".." in norm.split("/"):
            raise ValueError(f"invalid workspace-relative lease path: {raw!r}")
        if norm not in clean:
            clean.append(norm)
    if not clean or len(clean) > 64:
        raise ValueError("paths must contain between 1 and 64 relative paths")
    return clean


def _paths_overlap(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _find_lease_conflicts(
    existing_rows: Sequence[tuple[Any, ...]], agent_id: str, paths: Sequence[str]
) -> list[dict[str, Any]]:
    conflicts: list[dict[str, Any]] = []
    for lease_id, owner, host, paths_json, _acq, exp in existing_rows:
        if owner == agent_id:
            continue
        owner_paths = json.loads(paths_json)
        overlap = [p for p in paths if any(_paths_overlap(p, op) for op in owner_paths)]
        if overlap:
            conflicts.append(
                {
                    "lease_id": lease_id,
                    "held_by": owner,
                    "host": host,
                    "conflicting_paths": overlap,
                    "expires_in_seconds": max(0, round(exp - time.time())),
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
    """Acquire a cooperative TTL-bounded path lease in SQLite WAL; report conflicts fail-closed."""
    if not isinstance(agent_id, str) or not _SAFE_AGENT_RE.fullmatch(agent_id):
        raise ValueError("agent_id must match ^[A-Za-z0-9._:@/-]{1,80}$")
    clean_paths = _normalize_lease_paths(paths)
    ttl = max(10, min(int(ttl_seconds), MAX_LEASE_TTL_SECONDS))
    now = float(time.time() if now_ts is None else now_ts)
    with _open_telemetry_db(root) as conn:
        conn.execute("DELETE FROM agent_leases WHERE expires_at <= ?", (now,))
        rows = conn.execute(
            "SELECT lease_id, agent_id, host, paths_json, acquired_at, expires_at FROM agent_leases"
        ).fetchall()
        conflicts = _find_lease_conflicts(rows, agent_id, clean_paths)
        if conflicts:
            return {
                "schema": LEASE_SCHEMA,
                "acquired": False,
                "agent_id": agent_id,
                "paths": clean_paths,
                "conflicts": conflicts,
            }
        lease_id = f"lease-{uuid.uuid4().hex[:12]}"
        conn.execute(
            "INSERT INTO agent_leases(lease_id, agent_id, host, paths_json, acquired_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                lease_id,
                agent_id,
                str(host)[:40],
                json.dumps(clean_paths),
                now,
                now + ttl,
            ),
        )
    return {
        "schema": LEASE_SCHEMA,
        "acquired": True,
        "lease_id": lease_id,
        "agent_id": agent_id,
        "host": str(host)[:40],
        "paths": clean_paths,
        "ttl_seconds": ttl,
        "conflicts": [],
    }


def release_workspace_lease(
    root: Path, agent_id: str, *, lease_id: str | None = None
) -> dict[str, Any]:
    """Release an agent's cooperative workspace lease(s) cleanly."""
    if not isinstance(agent_id, str) or not _SAFE_AGENT_RE.fullmatch(agent_id):
        raise ValueError("agent_id must match ^[A-Za-z0-9._:@/-]{1,80}$")
    with _open_telemetry_db(root) as conn:
        if lease_id:
            cur = conn.execute(
                "DELETE FROM agent_leases WHERE lease_id = ? AND agent_id = ?",
                (str(lease_id), agent_id),
            )
        else:
            cur = conn.execute(
                "DELETE FROM agent_leases WHERE agent_id = ?", (agent_id,)
            )
        released = cur.rowcount
    return {
        "schema": LEASE_SCHEMA,
        "agent_id": agent_id,
        "released_count": max(0, int(released)),
    }


def active_workspace_leases(
    root: Path, *, now_ts: float | None = None
) -> dict[str, Any]:
    """Return all currently unexpired cooperative multi-agent workspace leases."""
    now = float(time.time() if now_ts is None else now_ts)
    try:
        db_path = Path(root).resolve() / ".factory" / "live" / "telemetry.sqlite3"
        if not db_path.is_file() or db_path.is_symlink():
            return {"schema": LEASE_SCHEMA, "active_count": 0, "leases": []}
        with _open_telemetry_db(root) as conn:
            conn.execute("DELETE FROM agent_leases WHERE expires_at <= ?", (now,))
            rows = conn.execute(
                "SELECT lease_id, agent_id, host, paths_json, acquired_at, expires_at "
                "FROM agent_leases ORDER BY acquired_at DESC"
            ).fetchall()
    except (OSError, ValueError, sqlite3.Error):
        return {"schema": LEASE_SCHEMA, "active_count": 0, "leases": []}
    leases = [
        {
            "lease_id": lid,
            "agent_id": owner,
            "host": host,
            "paths": json.loads(paths_json),
            "expires_in_seconds": max(0, round(exp - now)),
        }
        for lid, owner, host, paths_json, _acq, exp in rows
    ]
    return {"schema": LEASE_SCHEMA, "active_count": len(leases), "leases": leases}


def _read_bounded_receipt(
    root: Path, rel_path: str
) -> tuple[str, bytes | None, str | None]:
    workspace = Path(root).resolve()
    clean = _strip_dot_slash(rel_path)
    if not clean or clean.startswith("/") or ".." in clean.split("/"):
        raise ValueError("receipt path must stay inside the workspace")
    target = (workspace / clean).resolve()
    try:
        target.relative_to(workspace)
    except ValueError as exc:
        raise ValueError("receipt path escapes workspace") from exc
    if not target.is_file() or target.is_symlink():
        return clean, None, "receipt file missing or symlinked"
    raw = target.read_bytes()
    if len(raw) > 2_000_000:
        return clean, None, "receipt exceeds 2MB verification bound"
    return clean, raw, None


def verify_workspace_receipt(
    root: Path, rel_path: str, *, expected_sha256: str | None = None
) -> dict[str, Any]:
    """Verify a workspace JSON receipt's file hash and embedded self-digest fail-closed."""
    clean, raw, err = _read_bounded_receipt(root, rel_path)
    if err is not None or raw is None:
        return {
            "schema": RECEIPT_VERIFY_SCHEMA,
            "path": clean,
            "verified": False,
            "reason": err,
        }
    file_sha = hashlib.sha256(raw).hexdigest()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {
            "schema": RECEIPT_VERIFY_SCHEMA,
            "path": clean,
            "file_sha256": file_sha,
            "verified": False,
            "reason": "receipt is not valid UTF-8 JSON",
        }
    if not isinstance(doc, dict):
        return {
            "schema": RECEIPT_VERIFY_SCHEMA,
            "path": clean,
            "file_sha256": file_sha,
            "verified": False,
            "reason": "receipt root must be a JSON object",
        }
    reasons: list[str] = []
    if expected_sha256 is not None:
        exp = str(expected_sha256).strip().lower()
        if not _SHA256_RE.fullmatch(exp) or file_sha != exp:
            reasons.append("file SHA-256 does not match expected_sha256")
    embedded_field, embedded_match = _verify_embedded_receipt_digest(doc)
    if embedded_match is False:
        reasons.append(
            f"embedded {embedded_field} failed canonical digest verification"
        )
    return {
        "schema": RECEIPT_VERIFY_SCHEMA,
        "path": clean,
        "file_sha256": file_sha,
        "embedded_digest_field": embedded_field,
        "embedded_digest_verified": embedded_match,
        "verified": not reasons,
        "reasons": reasons,
        "authority": {"grants_release_approval": False},
    }


def _verify_embedded_receipt_digest(
    doc: dict[str, Any],
) -> tuple[str | None, bool | None]:
    for field in ("evaluation_sha256", "manifest_sha256", "receipt_sha256"):
        val = doc.get(field)
        if not isinstance(val, str):
            continue
        if not _SHA256_RE.fullmatch(val):
            return field, False
        exclude = {field} | ({"source_path"} if field == "manifest_sha256" else set())
        body = {k: v for k, v in doc.items() if k not in exclude}
        canonical = json.dumps(
            body, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return field, hashlib.sha256(canonical).hexdigest() == val
    return None, None


def render_pr_cockpit_markdown(
    report: dict[str, Any],
    *,
    brick_router: dict[str, Any] | None = None,
    waiver_evaluation: dict[str, Any] | None = None,
    roi: dict[str, Any] | None = None,
) -> str:
    """Render an idempotent Sticky PR Cockpit Markdown comment from verified local facts."""
    verdict = str(report.get("verdict") or "UNKNOWN")
    audit_sha = str(report.get("audit_sha256") or "unsealed")[:16]
    findings = report.get("findings") or []
    lines = [
        "<!-- code-factory-cockpit -->",
        f"## Code Factory PR Cockpit — `{verdict}`",
        "",
        f"- **Receipt digest:** `{audit_sha}` | **Static findings:** `{len(findings)}`",
    ]
    if waiver_evaluation:
        lines.append(
            f"- **Time-bounded waivers:** `{waiver_evaluation.get('waived_count', 0)}` active, "
            f"`{len(waiver_evaluation.get('expired_waivers', []))}` expired (fail-closed), "
            f"`{len(waiver_evaluation.get('invalid_waivers', []))}` invalid"
        )
    if roi and roi.get("measured_pairs"):
        lines.append(
            f"- **Measured paired ROI:** `{roi.get('measured_pairs')}` pair(s), "
            f"tokens delta `{roi.get('token_delta', 'n/a')}`, wall delta `{roi.get('elapsed_delta_ms', 'n/a')} ms`"
        )
    if brick_router and isinstance(brick_router.get("bricks"), list):
        lines.extend(
            [
                "",
                "| Brick | Status | Matched Files | Reason |",
                "| --- | --- | ---: | --- |",
            ]
        )
        for b in brick_router["bricks"]:
            lines.append(
                f"| **{b.get('label', b.get('brick'))}** | `{b.get('status', 'skipped')}` "
                f"| {b.get('matched_count', 0)} | {b.get('reason', '')} |"
            )
    lines.extend(
        [
            "",
            "_Local deterministic evidence only — human review required before merge._",
        ]
    )
    return "\n".join(lines) + "\n"
