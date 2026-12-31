"""Bounded, local-only activity state for Factory Studio live views.

Live activity is ephemeral. Only completed stages enter the meter.
Keep host and stage counters separate from paired savings.
"""

from __future__ import annotations

import copy
from contextlib import contextmanager
from contextvars import ContextVar
from hashlib import sha256
from datetime import datetime, timezone
from collections import Counter, deque
import os
import re
from . import _editor_host, _shell_host, worker_budget
from .ops_telemetry import LIVE_IGNORE
from .proof_delta_telemetry import (
    _daily_milestone,
    _failure_to_keep,
    _failure_fields,
    _last_gates,
    _parse_time,
    _snapshot_key,
    _challenge_alias,
    _repair_alias,
    _display_alias_key,
    _retry_applicable,
    protected_repair_pin as protected_repair_pin,
    _external_record,  # noqa: F401 - used by the external check recorder
    _not_run_view,
    _nothing_checked,
    _NOT_RUN_NOTES,
    _not_run,
    _clean_rerun,
    _supersede_flags,
    _supersede_summary,
    _rechecked_scope,
    _recheck_key as _recheck_key,
    _superseded_by_commit,
    activation_binding,
    build_explain_help_recheck,
)
from .telemetry import _language_summary, project_usage
from .meter import _audit_history, _daily_policy_counts, live_deadline
from .telemetry import reviewed_finding_count, live_ram_percent as live_ram_percent
from .first_lap import _static_findings, _utc_today
import stat
from functools import lru_cache
from heapq import nlargest
import json
from pathlib import Path
from statistics import median
import tempfile
from threading import Condition, Event, Lock, Thread
import time
from time import monotonic as _real_monotonic
from typing import Any
from . import __version__, check_exit_code, compat_sha, utc_iso as _now
from decimal import Decimal


ACTIVITY_SCHEMA = "factory.live-activity.v1"
ACTIVITY_RELATIVE_PATH = Path(".factory") / "live-activity.json"
STALE_AFTER_SECONDS = 8.0


_APP = ContextVar("factory_live_app", default=None)


def live_app() -> str:
    """Return a short, user-selected label, never a workspace path."""
    name = _APP.get() or os.environ.get("FACTORY_LIVE_APP", "")
    if name and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}", name):
        raise ValueError(
            "Use 1–40 letters, digits, underscores or hyphens for the app name"
        )
    return name


@contextmanager
def app_scope(name):
    """Keep CLI selection local to this invocation."""
    token = _APP.set(name)
    try:
        yield
    finally:
        _APP.reset(token)


_DIRECT = ContextVar("live_direct", default=None)
_DIRECT_SCAN = ContextVar("live_direct_scan", default=False)


def client_app(host: str, session: str = "") -> str:
    """Use only host-supplied identifiers, projecting an opaque short label."""
    if live_app() or os.environ.get("T3CODE_THREAD_ID"):
        return live_app()
    ids = {
        "claude": os.environ.get("CLAUDE_CODE_SESSION_ID"),
        "codex": os.environ.get("CODEX_THREAD_ID"),
    }
    if host == "terminal":
        host = _recording_host(ids)
    if host in ids and (value := session or ids[host]):
        return host + "-" + sha256(value.encode()).hexdigest()[:12]
    return host if host in HOSTS and host != "terminal" else ""


def _recording_host(ids):
    selected = os.environ.get("FACTORY_LIVE_HOST")
    if selected in HOSTS and selected != "terminal":
        return selected
    agent = next((name for name, value in ids.items() if value), None)
    return agent or _shell_host(os.environ, _editor_host) or "terminal"


def _scope() -> tuple[str, str]:
    from .factory_core.contracts import audit_scope

    return audit_scope(live_app())


def _assembly_path(root: Path) -> Path:
    suffix, _ = _scope()
    return root / (
        f".factory/live-activity{suffix}.json" if suffix else ACTIVITY_RELATIVE_PATH
    )


class LiveActivity:
    """Write one local assembly's activity state atomically.

    The file is deliberately overwriteable because it represents current
    operation state, not historical evidence.  Finished measurements and
    receipts remain append-only in their own ledgers.
    """

    def __init__(self, root: Path, run_id: str, feature: str, planned_stages: int):
        self.root = Path(root).resolve()
        self.path = _assembly_path(self.root)
        self.run_id = run_id
        self.feature = feature
        self.planned_stages = planned_stages
        self._state: dict[str, Any] = {}

    def _write(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = dict(self._state)
        disk = live_record(self.path)
        if (
            disk.get("run_id") == self.run_id
            and disk.get("cancel_requested_at")
            and not payload.get("cancel_requested_at")
        ):
            payload["cancel_requested_at"] = disk["cancel_requested_at"]
        write_live_record(self.path, payload)

    def start(self) -> None:
        """Initialize and persist the active local Assembly projection.

        The new projection contains no inferred metering values and is replaced
        atomically so a reader cannot observe a partially written activity file.
        """
        now = _now()
        prior_build = _retained_build(live_record(self.path))
        self._state = {
            **({"last_clean_build": prior_build} if prior_build else {}),
            "schema": ACTIVITY_SCHEMA,
            "status": "active",
            "operation": "assemble",
            "run_id": self.run_id,
            "feature": self.feature,
            "started_at": now,
            "heartbeat_at": now,
            "updated_at": now,
            "current_stage": None,
            "planned_stages": self.planned_stages,
            "completed_stages": 0,
            "failed_stages": 0,
            "skipped_stages": 0,
            "recent_stages": [],
            "recent_handoffs": [],
            "markers": [
                "LIVE_ACTIVITY_LOCAL_ONLY",
                "TOKENS_COSTS_WITHHELD_UNTIL_REPORTED",
            ],
        }
        self._write()

    def heartbeat(self) -> bool:
        """Refresh liveness unless a supervised cooperative stop was requested.

        A false result tells the Assembly loop to stop before launching another
        child stage; it never terminates a process or changes a receipt itself.
        """
        if self._state.get("status") != "active":
            return False
        if self.cancel_requested():
            return False
        now = _now()
        self._state["heartbeat_at"] = now
        self._state["updated_at"] = now
        self._write()
        return True

    def stage_started(self, module: str, stage: str) -> None:
        """Project the named stage as active for a local observer.

        This ephemeral state supports Studio refresh only and does not make the
        stage a completed measurement, verified proof, or durable receipt.
        """
        if self._state.get("status") != "active":
            return
        now = _now()
        self._state["current_stage"] = {
            "module": module,
            "stage": stage,
            "started_at": now,
        }
        previous = next(
            (
                row
                for row in reversed(self._state["recent_stages"])
                if row["status"] not in {"skipped", "would-run"}
            ),
            None,
        )
        if previous and previous["status"] == "ok" and previous["module"] != module:
            handoffs = self._state.get("recent_handoffs", [])[-5:]
            self._state["recent_handoffs"] = [
                *handoffs,
                {
                    "from_module": previous["module"],
                    "from_stage": previous["stage"],
                    "to_module": module,
                    "to_stage": stage,
                    "started_at": now,
                },
            ]
        self._state["heartbeat_at"] = now
        self._state["updated_at"] = now
        self._write()

    def stage_finished(
        self,
        module: str,
        stage: str,
        status: str,
        *,
        wall_ms: int | None = None,
        outcome: dict | None = None,
        meter: Any = None,
    ) -> None:
        """Record a bounded finished-stage summary in the live projection.

        Completed rows remain informational until their normal meter and proof
        paths write evidence; absent time, token, and cost fields stay absent.
        """
        if not self._state:
            return
        row: dict[str, Any] = {
            "module": module,
            "stage": stage,
            "status": status,
            "finished_at": _now(),
        }
        if wall_ms is not None:
            row["wall_ms"] = wall_ms
        if (
            outcome
            and outcome.get("sequence_run_id") == self.run_id
            and outcome.get("stage") == f"{module}:{stage}"
        ):
            row.update(_stage_pins(outcome))
        if meter is not None:
            row.update(_stage_usage(vars(meter)))
        recent = list(self._state.get("recent_stages", []))[-11:]
        recent.append(row)
        self._state["recent_stages"] = recent
        if status == "ok":
            self._state["completed_stages"] = (
                int(self._state.get("completed_stages", 0)) + 1
            )
        elif status == "failed":
            self._state["failed_stages"] = int(self._state.get("failed_stages", 0)) + 1
        elif status in {"skipped", "would-run"}:
            self._state["skipped_stages"] = (
                int(self._state.get("skipped_stages", 0)) + 1
            )
        self._state["current_stage"] = None
        self.heartbeat()

    def finish(
        self,
        terminal: str,
        *,
        halted_at: str | None = None,
        paused_at: str | None = None,
    ) -> None:
        """Retire the live projection without altering receipts or continuation state."""
        if not self._state:
            return
        now = _now()
        self._state.update(
            status=terminal,
            current_stage=None,
            finished_at=now,
            heartbeat_at=now,
            updated_at=now,
            halted_at=halted_at,
            paused_at=paused_at,
        )
        self._write()

    def cancel_requested(self) -> bool:
        """Read a current cancellation request without overwriting it."""
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return False
        return (
            isinstance(value, dict)
            and value.get("run_id") == self.run_id
            and bool(value.get("cancel_requested_at"))
        )


def activity_snapshot(
    root: Path, *, stale_after_seconds: float = STALE_AFTER_SECONDS
) -> dict[str, Any]:
    """Return one safe, current local activity projection for Studio surfaces."""
    path = _assembly_path(Path(root).resolve())
    brief = _bridge_report(root)
    unavailable = {
        "redteam_brief": brief,
        "schema": ACTIVITY_SCHEMA,
        "status": "idle",
        "available": False,
        "current_stage": None,
        "elapsed_ms": None,
        "markers": ["LIVE_ACTIVITY_UNAVAILABLE"],
    }
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return unavailable
    if not isinstance(value, dict) or value.get("schema") != ACTIVITY_SCHEMA:
        return unavailable
    return {**_project_activity(value, stale_after_seconds), "redteam_brief": brief}


def linked_first_proof(directory: Path):
    """Read both records once so the exporter and Live verify identical bytes."""
    from .journey_proof import E2EProofError, validate_e2e_proof_receipt

    try:
        activation = live_record(_local_directory(directory) / "activation.json")
        when = _parse_time(activation.get("observed_at"))
        pin, marker = activation_binding(activation)
        if not when:
            return None
        evidence = _local_directory(directory / "evidence")
        proof = validate_e2e_proof_receipt(
            live_record(evidence / f"e2e-proof-{pin[:12]}.json")
        )
        if proof["receipt_sha256"] != pin or proof["marker"] != marker:
            return None
        return when.astimezone(timezone.utc), activation, proof
    except (OSError, ValueError, TypeError, KeyError, E2EProofError):
        return None


def _proof_outcome(directory: Path) -> tuple[datetime, str, bool, list[int]] | None:
    if not (pair := linked_first_proof(directory)):
        return None
    when, _, proof = pair
    durations = [
        row["duration_ms"]
        for side in ("positive", "negative")
        if (row := proof["commands"][side]).get("status") == "completed"
        and type(row.get("duration_ms")) is int
        and row["duration_ms"] >= 0
    ]
    return when, proof["receipt_sha256"], proof["marker"] == "E2E_PROOF_PASS", durations


@lru_cache(maxsize=16)
def _live_proof_outcomes(root: Path, refresh_window: int) -> dict[str, Any]:
    return recent_project_proofs(root)


def recent_project_proofs(root: Path) -> dict[str, Any]:
    """Project recent linked outcomes, with no receipt names or free text."""
    try:
        path = root
        for part in (".factory", "adoption", "first-proof"):
            path = _local_directory(path / part)
        paths = nlargest(24, path.glob("first-proof-*"))
    except (OSError, ValueError):
        paths = []
    outcomes = {}
    for directory in paths:
        if (pair := _proof_outcome(directory)) is not None:
            outcomes.setdefault(pair[1], pair)
    timeline = sorted(outcomes.values())
    days, timings = {}, []
    for when, _, caught, durations in timeline:
        day = when.date().isoformat()
        counts = days.setdefault(day, {"day": day, "caught": 0, "attempted": 0})
        counts["attempted"] += 1
        counts["caught"] += caught
        timings.extend(durations)
    return {
        "attempted": len(timeline),
        "repeat_proof": len(timeline) >= 2,
        "active_days": len(days),
        "time_to_second_seconds": (
            int((timeline[1][0] - timeline[0][0]).total_seconds())
            if len(timeline) >= 2
            else None
        ),
        "caught": sum(row[2] for row in timeline),
        "trend": list(days.values())[-6:],
        "timed_commands": len(timings),
        "median_command_ms": median(timings) if timings else None,
        "latest_caught": timeline[-1][2] if timeline else None,
    }


def _project_activity(value: dict, stale_after_seconds: float) -> dict[str, Any]:
    result = dict(value)
    result["available"] = True
    now = datetime.now(timezone.utc)
    started = _parse_time(value.get("started_at"))
    heartbeat = _parse_time(value.get("heartbeat_at"))
    result["elapsed_ms"] = (
        max(0, int((now - started).total_seconds() * 1000)) if started else None
    )
    if value.get("status") == "active" and (
        heartbeat is None or (now - heartbeat).total_seconds() > stale_after_seconds
    ):
        result["status"] = "stale"
        result["stale_reason"] = (
            "No heartbeat was observed within the local activity freshness window."
        )
        result["markers"] = list(value.get("markers", [])) + ["LIVE_ACTIVITY_STALE"]
    else:
        result["markers"] = list(value.get("markers", [])) + ["LIVE_ACTIVITY_FRESH"]
    return result


def request_stop(root: Path) -> dict[str, Any]:
    """Request a cooperative stop for the one active local assembly."""
    path = _assembly_path(Path(root).resolve())
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("No readable active Factory activity exists.") from exc
    if (
        not isinstance(value, dict)
        or value.get("schema") != ACTIVITY_SCHEMA
        or value.get("status") != "active"
    ):
        raise ValueError("No active Factory assembly can be stopped.")
    value["cancel_requested_at"] = value["updated_at"] = _now()
    path.parent.mkdir(parents=True, exist_ok=True)
    write_live_record(path, value)
    return {
        "schema": ACTIVITY_SCHEMA,
        "marker": "LIVE_ACTIVITY_STOP_REQUESTED",
        "run_id": value.get("run_id"),
        "feature": value.get("feature"),
        "authority": {
            "stops_active_local_assembly": True,
            "publish": False,
            "deploy": False,
            "sign": False,
            "credentials": False,
        },
    }


BRICKS = ("factory", "specline", "forge", "hsf", "prestige", "appforge")
# Contract module ids and package names that name a brick executable.
MODULE_ALIASES = {
    "spec": "specline",
    "forgeline": "forge",
    "harness-factory": "hsf",
    "prestige-design": "prestige",
    "factoryline": "factory",
    "red-team": "redteam",
}


def _brick_name(name):
    """Map a contract module id to its brick executable name; others pass through."""
    key = str(name).lower()
    return MODULE_ALIASES.get(key, key)


HOSTS = tuple(
    "codex claude junie jetbrains muse opencode deepseek cursor vscode terminal".split()
)
OPERATION_SCHEMA = "factory.live-operation.v1"
OPERATION_LIMIT = 128
STALE_RETENTION_SECONDS = 86400
BRIDGE_ACTIONS = frozenset(
    f"redteam-{name}"
    for name in "wire status doctor submit jobs report call drop-zone".split()
)
OPERATIONS = {
    *BRIDGE_ACTIONS,
    "adopt",
    "verify-workers",
    "assemble",
    "check",
    "controls",
    "render-audit",
    "build",
    "architecture",
    "efficiency",
    "guard",
    "help",
    "version",
    "continue",
    "scan",
    "deep-audit",
    "first-proof",
    "doctor",
    "init",
    "new",
    "next",
    "strict",
    "validate",
    "gate",
    "challenge",
    "handoff",
    "qa",
    "review",
    "advance",
    "fill",
    "architect",
    "compile",
    "replay",
    "smoke",
    "verify",
    "audit",
    "critique",
    "verify-tokens",
    "evidence",
    "status",
    "demo",
    "dossier",
    "submission-assurance",
    "verify-test-mutations",
}


def _local_directory(path: Path, *, create: bool = False) -> Path:
    if create:
        path.mkdir(exist_ok=True)
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Live activity directory must not be linked")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("Live activity requires a workspace directory")
    return path


def live_directory(root: Path, *, create: bool = False) -> Path:
    """Keep ephemeral state in its workspace, including on Windows junctions."""
    return _live_directory_at(root.resolve(strict=True), create=create)


def _live_directory_at(workspace: Path, *, create: bool = False) -> Path:
    """Share only a frame's resolved root. Recheck links on every directory access."""
    state = _local_directory(workspace / ".factory", create=create)
    directory = _local_directory(state / ("live" + _scope()[0]), create=create)
    if create and (workspace / ".git").exists():
        from .repo_coordination import install_local_ignore

        install_local_ignore(directory / ".gitignore", LIVE_IGNORE)
    return directory


def _distinct_fields(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("Duplicate field in live evidence")
    return row


def live_record(path: Path, *, receipt=False) -> dict[str, Any]:
    """Use the receipt contract only for explicitly supplied recheck artifacts."""
    limit = 65536
    if receipt:
        from .contract import MAX_RECEIPT_BYTES

        limit = MAX_RECEIPT_BYTES
    try:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            return {}
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return {}
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
            value = (
                json.loads(raw, object_pairs_hook=_distinct_fields)
                if len(raw) <= limit
                else None
            )
    except (OSError, ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


_LIVE_EVENT_COND = Condition()
_LIVE_WRITE_GEN = 0


def live_generation() -> int:
    """Monotonic in-process telemetry write generation for instant SSE push notifications."""
    return _LIVE_WRITE_GEN


def _notify_live_change() -> int:
    global _LIVE_WRITE_GEN
    with _LIVE_EVENT_COND:
        _LIVE_WRITE_GEN += 1
        _LIVE_EVENT_COND.notify_all()
        return _LIVE_WRITE_GEN


def wait_for_live_change(since_gen: int, timeout: float = 15.0) -> int:
    """Block until telemetry generation advances or timeout expires."""
    with _LIVE_EVENT_COND:
        if _LIVE_WRITE_GEN == since_gen:
            _LIVE_EVENT_COND.wait(timeout=timeout)
        return _LIVE_WRITE_GEN


def write_live_record(path: Path, payload: dict) -> None:
    """Replace a telemetry record atomically so readers never see partial JSON."""
    data = json.dumps(payload, separators=(",", ":")).encode()
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".cf-live-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        # A viewer can hold the destination open during a terminal update.
        # A dropped heartbeat heals on the next tick. A dropped exit never does.
        final = payload.get("schema") == ACTIVITY_SCHEMA or payload.get("status") in (
            "finished",
            "interrupted",
        )
        delays = (0.003, 0.012, 0.035, 0.075, 0.125, 0) if final else (0.003, 0.012, 0)
        for delay in delays:
            try:
                os.replace(name, path)
                break
            except OSError as exc:
                if not delay or getattr(exc, "winerror", None) not in (5, 32, 33):
                    raise
                time.sleep(delay)
        _notify_live_change()
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


_OPERATION_FILE = re.compile(
    r"operation-[0-9]{20}-(?:[0-9a-f]{16}-)?[0-9a-f]{32}\.json"
)


def _directory_mtime(directory):
    try:
        return directory.stat().st_mtime_ns
    except OSError:
        return None


def bind_legacy_explain_sidecars(root, directory, operation, stdout_text):
    """Bind legacy scan help records to matching captured output in the same workspace."""
    rerun = live_record(operation.path)
    for pattern in ("operation-*.json", "attention-*.json"):
        for path in sorted(directory.glob(pattern)):
            if path == operation.path:
                continue
            sidecar = build_explain_help_recheck(
                root, live_record(path), operation.path.name, rerun, stdout_text
            )
            if sidecar:
                write_live_record(
                    directory / f"recheck-{sidecar['original']}.json", sidecar
                )


def _operation_paths(directory: Path) -> list[Path]:
    with os.scandir(directory) as entries:
        names = (
            e.name
            for e in entries
            if e.name.startswith("operation-") and e.name.endswith(".json")
        )
        return [directory / name for name in nlargest(OPERATION_LIMIT * 2, names)]


def _display_file(value: object) -> str | None:
    """Project plain basenames only, never directory names, control text or key files."""
    if not isinstance(value, str) or not 1 <= len(value) <= 255:
        return None
    if (
        not value.isprintable()
        or value.startswith(".")
        or any(c in value for c in "/\\:")
    ):
        return None
    if value.lower().endswith((".key", ".pem", ".p12", ".env", ".pfx")):
        return None
    return value


def _live_sampling_active(record):
    state = live_record(record)
    if not state:
        raise OSError("Live record temporarily unavailable")
    return state.get("status") == "running"


def _sample_files(record: Path, active: dict) -> None:
    """Coalesce fast file switches without writes on the scan's critical path."""
    target = record.with_suffix(".current")
    previous, refresh, retries = None, 0.0, 0
    try:
        while True:
            time.sleep(0.15)
            current = next(reversed(active.copy().values()), None)
            if current == previous and time.monotonic() < refresh:
                continue
            try:
                _local_directory(record.parent.parent)
                _local_directory(record.parent)
                if not _live_sampling_active(record):
                    return
                if current:
                    if live_record(record).get("status") != "running":
                        return
                    write_live_record(target, {"name": current, "at": _now()})
                elif previous:
                    target.unlink(missing_ok=True)
                previous, refresh, retries = current, time.monotonic() + 1, 0
            except OSError:
                retries += 1
                if retries >= 8:
                    return
            except ValueError:
                return
    finally:
        target.unlink(missing_ok=True)


@lru_cache(maxsize=1)
def _file_channel(operation: str, pid: int, directory=None) -> dict | None:
    """Each wrapped process, including forked workers, owns its sampling thread."""
    if not _OPERATION_FILE.fullmatch(operation):
        return None
    try:
        record = (directory or live_directory(Path.cwd())) / operation
        if live_record(record).get("status") != "running":
            return None
        active = {}
        Thread(target=_sample_files, args=(record, active), daemon=True).start()
        return active
    except (OSError, ValueError, RuntimeError):
        return None


@contextmanager
def processing_file(path):
    """Report a file only during its actual work, independently of proof state."""
    direct = _DIRECT.get()
    operation = direct.name if direct else os.environ.get("FACTORY_LIVE_OPERATION")
    if not operation:
        yield
        return
    active = _file_channel(operation, os.getpid(), direct.parent if direct else None)
    key = object()
    if active is not None:
        active[key] = _display_file(Path(path).name)
    try:
        yield
    finally:
        if active is not None:
            active.pop(key, None)


def _current_file(path, row, status, now):
    if status != "running":
        return None
    item = live_record(path.with_suffix(".current"))
    stamp = _parse_time(item.get("at"))
    if stamp and 0 <= (now - stamp).total_seconds() < 2:
        return _display_file(item.get("name"))
    return _display_file(row.get("input_file"))


_INPUT_BRICKS = frozenset(BRICKS) - {"factory"}


def live_input_file(root, brick, args):
    """Recognize only explicit, single-file companion inputs in the workspace."""
    if _brick_name(brick) not in _INPUT_BRICKS:
        return None
    if len(args) < 2 or args[0] not in _PRESTIGE_INPUTS | {
        "strict",
        "compile",
        "verify",
    }:
        return None
    name = args[1]
    if name.startswith("-") or name.startswith(("\\", "//")) or ":" in name:
        return None
    try:
        path = (root / name).resolve(strict=True)
        if path.is_relative_to(root.resolve()) and path.is_file():
            return _display_file(path.name)
    except (ValueError, OSError, RuntimeError):
        pass
    return None


_PRESTIGE_INPUTS = {"audit", "critique", "challenge", "render-audit", "verify-tokens"}
# One action name covers different work, so a retry must match the recorded scope.
_SCOPED_ACTIONS = ("scan", "check", "command", "continue", "assemble")


def retry_target(root, brick, action, arguments):
    """Keep coverage options in the retry hash. A longer timeout changes no checks."""
    if brick == "prestige" and action in _PRESTIGE_INPUTS and len(arguments) > 1:
        return (str(root.resolve()), tuple(arguments))
    if brick != "factory" and action != "command":
        return None
    if action == "verify-workers":
        return (str(root.resolve()), _worker_scope(arguments))
    if action not in _SCOPED_ACTIONS and tuple(arguments[:1]) != ("audit",):
        return None
    args = list(arguments)
    if action in ("check", "scan"):
        worker_budget.strip_retry_budget(args, action)
    return (str(root.resolve()), tuple(arg for arg in args if arg != "--json"))


def _worker_scope(arguments):
    """Bind verification to both operator inputs. Never persist paths in Live."""
    args = list(arguments[1:])
    scope = {"--root": ".", "--verify-workers": ".factory/native-worker-config.json"}
    for i, arg in enumerate(args):
        name, equals, value = arg.partition("=")
        if name in scope:
            following = args[i + 1] if i + 1 < len(args) else ""
            if equals or (following and not following.startswith("-")):
                scope[name] = value if equals else following
    return ("verify-workers", scope["--root"], scope["--verify-workers"])


def _retry_key(row):
    pin = row.get("assembly_scope_sha256") or row.get("target_sha256")
    return row.get("brick"), row.get("action"), pin


def _matchable(row):
    pin = row.get("target_sha256")
    return row.get("action") not in _SCOPED_ACTIONS or _weekly_digest(pin)


_STATIC_VERDICTS = ("STATIC_CLEAN", "STATIC_REVIEWED")


def _successful_retry(row):
    return (
        row.get("status") == "finished"
        and row.get("exit_code") == 0
        and _matchable(row)
        and (
            row.get("action") not in ("check", "scan")
            or row.get("verdict") == "PASS"
            or (row.get("action") == "scan" and row.get("verdict") in _STATIC_VERDICTS)
            or (row.get("action") == "check" and _clean_rerun(row))
        )
    )


_SUPERSEDE_FLAGS = "no_findings clean_commit clean_rerun timeout_snapshot clean_snapshot watch_timeout watch_pass".split()


def _staged_attempt(row, daily):
    """Distinguish a zero-lane scan timeout from a completed review or a real block."""
    if (
        not daily
        or row.get("exit_code") != 0
        or daily.get("scope") != "staged"
        or not _matchable(row)
    ):
        return None
    if daily["verdict"] == "WARN" and daily["lanes"] > 0:
        return "review"
    if (
        daily["verdict"] == "INCOMPLETE"
        and not daily["lanes"]
        and daily["review"].get("repair") == "staged_latency"
    ):
        return "scan_timeout"
    return None


def _bind_display_check(row, summary):
    row["verdict"] = summary["verdict"]
    row["receipt_sha256"] = summary["receipt_sha256"]
    row.update({k: summary[k] for k in _SUPERSEDE_FLAGS if summary.get(k)})
    if link := summary.get("proposal_sha256"):
        row["target_sha256"] = link
    if attempt := _staged_attempt(row, summary):
        row["staged_attempt"] = attempt


def _retire_operation(old, row):
    """Carry the last unresolved exit per target past the rolling history limit."""
    if row.get("action") == "check" and (summary := _daily_summary(old, row)):
        _bind_display_check(row, summary)
    marker = old.with_name("attention-" + compat_sha(_retry_key(row)) + ".json")
    if row.get("clean_commit") or row.get("watch_pass"):
        _drop_superseded(old.parent, row)
    if not _answered(old.parent, row):
        _rotate_attention(old, row, marker)
    if alias := _alternate_retry(row):
        previous = old.with_name("attention-" + compat_sha(alias) + ".json")
        if _retry_applicable(live_record(previous), row):
            _rotate_attention(old, row, previous)
    old.unlink(missing_ok=True)
    old.with_suffix(".current").unlink(missing_ok=True)
    old.with_suffix(".daily").unlink(missing_ok=True)


def _answered(directory, row):
    """A timeout needs no lasting marker once its own rerun finished cleanly."""
    pin = _snapshot_key(row, "timeout_snapshot")
    ended = _parse_time(row.get("heartbeat_at"))
    for path in _operation_paths(directory) if pin and ended else ():
        rerun = live_record(path)
        if rerun.get("action") != "check" or rerun.get("status") != "finished":
            continue
        summary = _daily_summary(path, rerun) or {}
        clean = {**rerun, **summary}
        start = _parse_time(rerun.get("started_at"))
        watched = row.get("watch_timeout") and row["watch_timeout"] == summary.get(
            "watch_pass"
        )
        if (
            (watched or _snapshot_key(clean, "clean_snapshot") == pin)
            and start
            and start >= ended
        ):
            return True
    return False


def _drop_superseded(directory, clean):
    """A retired clean check must not turn the failures it superseded red again."""
    start = _parse_time(clean.get("started_at"))
    for marker in directory.glob("attention-*.json"):
        prior = live_record(marker)
        if not clean.get("clean_commit") and prior.get("watch_timeout") != clean.get(
            "watch_pass"
        ):
            continue
        ended = _parse_time(prior.get("heartbeat_at"))
        if prior.get("no_findings") is True and start and ended and start >= ended:
            marker.unlink(missing_ok=True)


def _merged_timeouts(prior, row):
    """One command marker covering different snapshots cannot accept a single watch pass."""
    if (
        prior.get("no_findings") is True
        and row.get("no_findings") is True
        and prior.get("watch_timeout") != row.get("watch_timeout")
    ):
        latest = max((prior, row), key=lambda r: str(r.get("heartbeat_at", "")))
        return {k: v for k, v in latest.items() if k != "watch_timeout"}
    return None


def _rotate_attention(old, row, marker):
    if row.get("status") == "finished" and _needs_review(row):
        prior_row = live_record(marker)
        if merged := _merged_timeouts(prior_row, row):
            write_live_record(marker, merged)
            return
        existing = _failure_to_keep(prior_row, row)
        if existing is None:
            return
        if (
            existing
            and _notice(row)
            and (not _notice(existing) or existing.get("observations"))
        ):
            return  # A coverage note cannot overwrite an earlier error or finding.
        if (
            row.get("action") == "check"
            and row.get("verdict") == "INCOMPLETE"
            and existing
        ):
            return  # A later timeout must never replace a real failure.
        if str(existing.get("heartbeat_at", "")) < str(row.get("heartbeat_at", "")):
            write_live_record(marker, row)
    elif _successful_retry(row) or row.get("staged_attempt") == "review":
        prior_row = live_record(marker)
        if (
            row.get("staged_attempt") == "review"
            and prior_row.get("staged_attempt") != "scan_timeout"
        ):
            return
        prior = _parse_time(prior_row.get("heartbeat_at"))
        start = _parse_time(row.get("started_at"))
        if prior and start and start >= prior:
            marker.unlink(missing_ok=True)


def _retire_if_finished(old):
    previous = live_record(old)
    if previous.get("schema") != OPERATION_SCHEMA:
        return True
    heartbeat = _parse_time(previous.get("heartbeat_at"))
    expired = (
        heartbeat and time.time() - heartbeat.timestamp() > STALE_RETENTION_SECONDS
    )
    if not expired and previous.get("status") not in {"finished", "interrupted"}:
        return False
    try:
        _retire_operation(old, previous)
    except FileNotFoundError:
        pass
    except OSError as exc:
        if getattr(exc, "winerror", None) not in (5, 32, 33):
            raise
        return False
    return True


_ROTATE_RING_LOCK = Lock()
_LIVE_OP_RINGS: dict[str, deque[Path]] = {}
_LIVE_OP_MTIMES: dict[str, int] = {}
_LIVE_OP_RINGS_MAX = 64


class LiveOperation:
    """Measure an actual local subprocess without retaining arguments or output."""

    def __init__(
        self,
        directory: Path,
        brick: str,
        action: str,
        host: str,
        *,
        input_file=None,
        target=None,
        scan_scope=None,
    ):
        import uuid

        order = f"{time.time_ns():020d}-{time.perf_counter_ns():016x}"
        self.path = directory / f"operation-{order}-{uuid.uuid4().hex}.json"
        self.started = time.monotonic()
        self.state = {
            "schema": OPERATION_SCHEMA,
            "brick": brick,
            "action": action,
            "host": host,
            "status": "running",
            "started_at": _now(),
        }
        if name := _display_file(input_file):
            self.state["input_file"] = name
        if target:
            self._bind_target(target, scan_scope)
        pre_mtime = _directory_mtime(directory)
        self.record()
        self._rotate_history_fast(directory, self.path, pre_mtime=pre_mtime)

    @classmethod
    def _rotate_history_fast(
        cls, directory: Path, new_path: Path, *, pre_mtime: int | None = None
    ) -> None:
        """O(1) amortized ring rotation preserving exact OPERATION_LIMIT retention on disk."""
        dir_key = str(directory)
        to_retire: list[Path] = []
        with _ROTATE_RING_LOCK:
            ring = _LIVE_OP_RINGS.get(dir_key)
            stale_mtime = pre_mtime is None or _LIVE_OP_MTIMES.get(dir_key) != pre_mtime
            if ring is None or stale_mtime or len(ring) > OPERATION_LIMIT * 2:
                ring = deque(reversed(_operation_paths(directory)))
                if not ring or ring[-1] != new_path:
                    ring.append(new_path)
                _LIVE_OP_RINGS[dir_key] = ring
                while len(_LIVE_OP_RINGS) > _LIVE_OP_RINGS_MAX:
                    evicted = next(iter(_LIVE_OP_RINGS))
                    _LIVE_OP_RINGS.pop(evicted, None)
                    _LIVE_OP_MTIMES.pop(evicted, None)
            else:
                ring.append(new_path)
            limit = max(0, int(OPERATION_LIMIT))
            while len(ring) > limit:
                to_retire.append(ring.popleft())
        keep_back = (
            [old for old in to_retire if not _retire_if_finished(old)]
            if to_retire
            else []
        )
        post_mtime = _directory_mtime(directory)
        with _ROTATE_RING_LOCK:
            ring = _LIVE_OP_RINGS.get(dir_key)
            if ring is not None:
                ring.extendleft(reversed(keep_back))
                if post_mtime is not None:
                    _LIVE_OP_MTIMES[dir_key] = post_mtime

    def _bind_target(self, target, scan_scope):
        self.state["target_sha256"] = compat_sha(target)
        action = self.state["action"]
        if self.state["brick"] == "factory" and action == "continue":
            from .receipt_index import assembly_scope

            if scope := assembly_scope(target):
                self.state["assembly_scope_sha256"] = scope
        if alias := _challenge_alias(self.state["brick"], action, target):
            self.state["format_target_sha256"] = alias
        if self.state["brick"] == "factory" and action == "command":
            if rejected := _repair_alias(target):
                self.state["rejected_repair_sha256"] = rejected
        if action == "scan" and scan_scope and (pin := scan_scope(target)):
            self.state["static_scope_sha256"] = pin
            root, flags = target
            if "--recheck-review" in flags:
                original = tuple(a for a in flags if a != "--recheck-review")
                self.state["review_target_sha256"] = compat_sha((root, original))

    @staticmethod
    def _rotate_history(directory):
        for old in reversed(_operation_paths(directory)[OPERATION_LIMIT:]):
            _retire_if_finished(old)

    def record(self, *, status: str = "running", exit_code: int | None = None) -> None:
        """Refresh the heartbeat or record the final subprocess status."""
        self.state.update(
            status=status,
            heartbeat_at=_now(),
            elapsed_ms=round((time.monotonic() - self.started) * 1000),
            exit_code=exit_code,
        )
        if status != "running":
            note = live_record(self.path.with_suffix(".current")).get("not_run")
            checked = self.path.with_suffix(".daily").exists()
            self.state.update(_not_run_view(note, checked, exit_code))
            self.state.pop("input_file", None)
            if self.state["action"] == "scan":
                view = _scan_summary(live_record(self.path.with_suffix(".daily")))
                if not view and self.state.get("target_sha256") and exit_code == 0:
                    view = {"verdict": "INCOMPLETE"}
                self.state.update(view)
        write_live_record(self.path, self.state)
        if status == "finished" and self.state["action"] == "check":
            _keep_weekly_check(self.path, self.state)
        if status != "running":
            self.path.with_suffix(".current").unlink(missing_ok=True)


def _refresh_direct(operation, done):
    while not done.wait(1):
        try:
            operation.record()
        except OSError:
            return


def observe_client(
    host,
    brick,
    action,
    run,
    *,
    arguments=(),
    scan_scope=None,
    panel=None,
    workspace=None,
):
    """Start recording before first paint. A viewer failure must never replay work."""
    try:
        root = Path.cwd()
        if workspace:
            root = workspace(arguments, root)
        directory = live_directory(root, create=bool(panel))
        if not panel and not live_record(directory / "viewer.json").get("port"):
            directory = None
    except (OSError, ValueError):
        directory = None
    if directory is None:
        return run()
    try:
        target = retry_target(Path.cwd(), brick, action, arguments)
        operation = LiveOperation(
            directory, brick, action, host, target=target, scan_scope=scan_scope
        )
        done = Event()
        worker = Thread(target=_refresh_direct, args=(operation, done), daemon=True)
        worker.start()
    except (OSError, RuntimeError):
        return run()
    if panel:
        panel(root, directory)
    token = _DIRECT.set(operation.path)
    scan_token = _DIRECT_SCAN.set(False)
    result = None
    try:
        result = run()
        return result
    finally:
        scanned = _DIRECT_SCAN.get()
        _DIRECT_SCAN.reset(scan_token)
        _DIRECT.reset(token)
        done.set()
        worker.join()
        _finish_direct(operation, result, scanned)


def _finish_direct(operation, result, scanned):
    # Argument errors also exit two, but have no scan result.
    if scanned and result == 2 and operation.state["action"] == "scan":
        operation.state["verdict"] = "INCOMPLETE"
    status = "interrupted" if result is None else "finished"
    try:
        operation.record(status=status, exit_code=result)
    except OSError:
        pass


def _legacy_handoffs(activity: dict) -> list[dict]:
    """Recover the current transition from older Assembly writers."""
    following = activity.get("current_stage")
    if activity.get("status") != "active" or not following:
        return []
    stages = reversed(activity.get("recent_stages", []))
    skipped = {"skipped", "would-run"}
    previous = next((s for s in stages if s.get("status") not in skipped), None)
    if not previous or previous.get("status") != "ok":
        return []
    if previous["module"] == following["module"]:
        return []
    return [
        {
            "from_module": previous["module"],
            "from_stage": previous["stage"],
            "to_module": following["module"],
            "to_stage": following["stage"],
            "started_at": following["started_at"],
        }
    ]


def _live_file_identity(entry):
    """Resolve missing Windows directory IDs before caching an operation or sidecar."""
    try:
        info = entry.stat(follow_symlinks=False)
        if not info.st_ino:
            info = os.stat(entry.path, follow_symlinks=False)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        return None
    # If the filesystem has no file IDs, don't reuse an old verdict.
    return (
        info.st_mtime_ns,
        info.st_ctime_ns,
        info.st_size,
        info.st_dev,
        info.st_ino or -time.monotonic_ns(),
    )


def _display_inputs_with_meta(directory, strict=False):
    """Keep inventory and operation cache keys on the same file identity."""
    operations, failures = [], []
    daily_stems: set[str] = set()
    sig_parts: list[tuple] = []
    with os.scandir(directory) as entries:
        for entry in entries:
            name = entry.name
            daily = name.startswith("operation-") and name.endswith(".daily")
            if not daily and not (
                name.startswith(("operation-", "attention-")) and name.endswith(".json")
            ):
                continue
            identity = _live_file_identity(entry)
            if identity is None:
                if strict:
                    raise ValueError("Unreadable Live entry")
                continue
            sig_parts.append((name, *identity))
            if daily:
                daily_stems.add(name[:-6])
                continue
            archived = name.startswith("attention-")
            (failures if archived else operations).append(
                (entry.path, identity, archived)
            )
    sig_parts.sort()
    # A display limit must not drop an older unresolved delivery failure.
    paths = nlargest(len(operations) if strict else OPERATION_LIMIT * 2, operations)
    paths += nlargest(
        len(failures) if strict else OPERATION_LIMIT, failures, key=lambda pair: pair[1]
    )
    return paths, daily_stems, tuple(sig_parts)


def _display_inputs(directory):
    """Bound the two inventories independently, newest retained failures first."""
    paths, _, _ = _display_inputs_with_meta(directory)
    return paths


@lru_cache(maxsize=512)
def _display_operation(filename, identity, window):
    """Cache only allowlisted display fields. Never cache an unreadable record."""
    row = live_record(Path(filename))
    if not row:
        raise ValueError("Missing or unreadable operation")
    if row.get("action") == "check" and row.get("exit_code") == 2:
        if daily := _daily_summary(Path(filename), row):
            _bind_display_check(row, daily)
    view = _operation_fields(row)
    if view:
        op = Path(filename)
        ws = op.parent.parent.parent if op.parent.parent.name == ".factory" else None
        view.update(
            _rechecked_scope(
                row,
                lambda k: live_record(op.with_name(f"recheck-{k}.json")),
                root=ws,
                load_operation=lambda n: live_record(op.with_name(n)),
            )
        )
    return view


def _scan_summary(row):
    verdict = row.get("verdict")
    if verdict not in ("PASS", "INCOMPLETE", "BLOCK", *_STATIC_VERDICTS):
        return {}
    pin = row.get("receipt_sha256")
    count = row.get("observations")
    if not isinstance(pin, str) or not re.fullmatch("[a-f0-9]{64}", pin):
        return {"verdict": "BLOCK" if verdict == "BLOCK" else "INCOMPLETE"}
    view = dict(
        verdict=verdict,
        receipt_sha256=pin,
        observations=count if type(count) is int and 0 <= count < 2**31 else None,
        **live_deadline(row),
    )
    _language_summary(view, row.get("worker_coverage"), row.get("polyglot_progress"))
    _policy_gap_summary(view, row.get("policy_gaps"))
    if verdict in _STATIC_VERDICTS:
        view.update(_static_summary(row, view))
    return view


def _static_summary(row, view):
    """Recheck the recorded counts. An unchecked file or finding voids the verdict."""
    count, accepted = view["observations"], row.get("accepted")
    unchecked = view.get("policy_gaps", {}).keys() - {"tool_cache"}
    if row["verdict"] == "STATIC_CLEAN":
        if count != 0 or unchecked:
            return {"verdict": "INCOMPLETE"}
        return {"full_scan_verdict": "INCOMPLETE"}
    if not count or type(accepted) is not int or accepted != count or unchecked:
        return {"verdict": "BLOCK"}
    return {"full_scan_verdict": "INCOMPLETE", "accepted": accepted}


def _operation_fields(row):
    if (
        row.get("schema") != OPERATION_SCHEMA
        or not isinstance(row.get("brick"), str)
        or row["brick"] not in BRICKS
    ):
        return None
    action = row.get("action")
    host = row.get("host")
    heartbeat = _parse_time(row.get("heartbeat_at"))
    status = row.get("status")
    if status not in ("running", "finished", "interrupted"):
        return None
    elapsed, exit_code = row.get("elapsed_ms"), row.get("exit_code")
    filename = _display_file(row.get("input_file")) if status == "running" else None
    fields = _scan_summary(row) if action == "scan" else {}
    if action == "check":
        fields.update(_failure_fields(row))
    for key in (
        "target_sha256",
        "format_target_sha256",
        "review_target_sha256",
        "rejected_repair_sha256",
    ):
        if _weekly_digest(row.get(key)):
            fields[key] = row[key]
    if action == "continue" and _weekly_digest(row.get("assembly_scope_sha256")):
        fields["assembly_scope_sha256"] = row["assembly_scope_sha256"]
    return {
        **fields,
        **({"current_file": filename} if filename else {}),
        **({"not_run": n} if (n := row.get("not_run")) in _NOT_RUN_NOTES else {}),
        "brick": row["brick"],
        "action": action
        if isinstance(action, str) and action in OPERATIONS
        else "command",
        "host": host if isinstance(host, str) and host in HOSTS else "terminal",
        "status": status,
        "started_at": _live_timestamp(row.get("started_at")),
        "heartbeat_at": heartbeat.isoformat() if heartbeat else None,
        "elapsed_ms": elapsed if type(elapsed) is int else None,
        "exit_code": exit_code if type(exit_code) is int else None,
    }


def _operation_view(filename, identity, window, now):
    try:
        fields = _display_operation(filename, identity, window)
    except ValueError:
        return None
    if not fields:
        return None
    row = fields.copy()
    _expand_policy_gaps(row)
    if row["status"] == "running":
        stamp = _parse_time(row["heartbeat_at"])
        if stamp is None or (now - stamp).total_seconds() > STALE_AFTER_SECONDS:
            row["status"] = "stale"
            row.pop("current_file", None)
        elif current := _current_file(Path(filename), row, "running", now):
            row["current_file"] = current
    return row


def _live_timestamp(value: object) -> str | None:
    parsed = _parse_time(value)
    return parsed.isoformat() if parsed else None


def _activity_labels(record: object, fields: tuple[str, ...]) -> dict:
    """Keep only the bounded fields rendered by the activity pane."""
    if not isinstance(record, dict):
        return {}
    return {
        key: value
        for key in fields
        if isinstance((value := record.get(key)), str)
        and len(value) <= 120
        or type(value) is int
    }


def _stage_pins(row):
    """A display reference to an already recorded decision, never a fresh verification."""
    position = row.get("sequence_position")
    if type(position) is not int or not 0 < position <= 2**31:
        return {}
    if not all(_weekly_digest(row.get(k)) for k in ("receipt_sha256", "intent_sha256")):
        return {}
    return {k: row[k] for k in ("sequence_position", "intent_sha256", "receipt_sha256")}


def _stage_usage(row):
    fields = ("model_calls", "tokens_in", "tokens_out")
    if not all(type(row.get(k)) is int and 0 <= row[k] <= 2**53 - 1 for k in fields):
        return {}
    return {k: row[k] for k in fields}


def _stage_view(row):
    view = _activity_labels(
        row, ("module", "stage", "status", "finished_at", "wall_ms")
    )
    if view.get("status") in ("ok", "failed"):
        view.update(_stage_pins(row))
        view.update(_stage_usage(row))
    return view


def _recent_stages(current):
    for entry in current.get("recent_stages", [])[-12:]:
        row = _stage_view(entry)
        if "receipt_sha256" in row:
            row["evidence_id"] = compat_sha([current.get("run_id"), row])
        yield row


def _same_live_stage(state, latest, evidence_id):
    return (
        state.get("feature") == latest.get("feature")
        and latest.get("schema") == ACTIVITY_SCHEMA
        and any(row.get("evidence_id") == evidence_id for row in _recent_stages(latest))
    )


def check_live_stage(root, evidence_id):
    """The client selects a displayed entry, never a path, command or feature."""
    from .verification import stage_record_matches

    try:
        if _weekly_digest(evidence_id):
            _local_directory(root / ".factory")
            state = live_record(_assembly_path(root))
            if state.get("schema") == ACTIVITY_SCHEMA:
                for row in _recent_stages(state):
                    if row.get("evidence_id") == evidence_id:
                        match = stage_record_matches(
                            root, state["feature"], state["run_id"], row
                        )
                        latest = live_record(_assembly_path(root))
                        return {
                            "matches": match
                            and _same_live_stage(state, latest, evidence_id)
                        }
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        RecursionError,
    ):
        pass
    return {"matches": False}


def _stage_outcomes(current: dict) -> dict:
    """Recover only failed attempts followed by success in the same assembly."""
    stages = list(_recent_stages(current))
    passed = {}
    for stage in reversed(stages):
        key = stage.get("module"), stage.get("stage")
        if not all(key):
            continue
        if stage.get("status") == "ok":
            passed[key] = stage.get("receipt_sha256")
        elif stage.get("status") == "failed":
            stage["resolved"] = key in passed
            if retry := passed.get(key):
                stage["retry_receipt_sha256"] = retry
    return {
        "recent_stages": stages,
        "resolved_stages": sum(row.get("resolved", False) for row in stages),
    }


def _retained_build(state):
    """A recent milestone is history only and never changes the current verdict."""
    if state.get("schema") != ACTIVITY_SCHEMA:
        return None
    stamp = state.get("last_clean_build")
    total = state.get("planned_stages")
    if (
        state.get("status") == "completed"
        and type(total) is int
        and total > 0
        and state.get("completed_stages") == total
        and not state.get("current_stage")
        and state.get("failed_stages") == state.get("skipped_stages") == 0
    ):
        stamp = state.get("finished_at")
    when = _parse_time(stamp)
    if when and 0 <= (datetime.now(timezone.utc) - when).total_seconds() < 7 * 86400:
        return when.isoformat()
    return None


def _run_elapsed(current):
    """Freeze elapsed time at the last observation on stopped or paused runs."""
    if current.get("status") == "active":
        return current.get("elapsed_ms")
    started = _parse_time(current.get("started_at"))
    ended = _parse_time(current.get("finished_at") or current.get("heartbeat_at"))
    if started and ended and ended >= started:
        return int((ended - started).total_seconds() * 1000)
    return None


def _assembly_view(root: Path) -> dict | None:
    try:
        _local_directory(root / ACTIVITY_RELATIVE_PATH.parent)
        state = live_record(_assembly_path(root))
        if state.get("schema") != ACTIVITY_SCHEMA:
            return None
        current = _project_activity(state, STALE_AFTER_SECONDS)
        if "recent_handoffs" not in current:
            current["recent_handoffs"] = _legacy_handoffs(current)
        pause = current.get("paused_at")
        return {
            **(
                {"paused_at": pause}
                if current.get("status") == "waiting_for_human"
                and pause
                in (
                    "author_spec",
                    "scrutiny_floor",
                    "architecture_contract",
                    "architecture_approval",
                    "implementation_fill",
                    "decision_goldens",
                    "nfr_conflict",
                )
                else {}
            ),
            **_activity_labels(
                current,
                (
                    "status",
                    "feature",
                    "planned_stages",
                    "completed_stages",
                    "failed_stages",
                    "skipped_stages",
                ),
            ),
            "available": True,
            "run_sha256": compat_sha(current.get("run_id")),
            "recent_clean_build": bool(_retained_build(current)),
            "run_elapsed_ms": _run_elapsed(current),
            "current_stage": _activity_labels(
                current.get("current_stage"), ("module", "stage", "started_at")
            )
            or None,
            **_stage_outcomes(current),
            "recent_handoffs": [
                _activity_labels(
                    row,
                    (
                        "from_module",
                        "from_stage",
                        "to_module",
                        "to_stage",
                        "started_at",
                    ),
                )
                for row in current.get("recent_handoffs", [])[-12:]
            ],
        }
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _live_token_savings(root: Path, refresh_window: int) -> dict[str, Any]:
    return _live_savings(
        root, datetime.now(timezone.utc).date(), refresh_window, live_app()
    )[0]


@lru_cache(maxsize=16)
def _live_savings(root, today, refresh_window, app):
    """Read bounded local pair receipts once per activity refresh window."""
    from . import savings

    totals = savings.LivePairs(savings.live_meter(root, app).started)
    recorded = pairs = saved = 0
    try:
        directory = _local_directory(_local_directory(root / ".factory") / "savings")
        paths = sorted(directory.glob("*.json"))[: savings.MAX_PAIRS]
    except (OSError, ValueError):
        paths = []
    for path in paths:
        row = live_record(path)
        if row.get("schema") != savings.PAIR_SCHEMA or row.get("pair_id") != path.stem:
            continue
        recorded += 1
        counts = savings.equivalent_token_counts(row)
        if counts is not None:
            totals.add(counts, row.get("created_at"))
        delta = savings.weekly_delta(row, _weekly_day(row.get("created_at"), today))
        if delta is not None:
            pairs += 1
            saved += delta
    return (
        dict(totals.all_pairs(), recorded_pairs=recorded),
        dict(pairs=pairs, saved_ms=saved if pairs else None),
        totals.session_pairs(),
    )


def _live_run_usage(root: Path, refresh_window: int) -> dict[str, Any]:
    """Invalidate immediately when an atomic run receipt arrives."""
    try:
        runs = _local_directory(_local_directory(root / ".factory") / "runs")
        return _run_totals(runs, runs.stat().st_mtime_ns, refresh_window)
    except (OSError, ValueError):
        return dict(runs=0, measured=0, tokens_in=None, tokens_out=None)


@lru_cache(maxsize=16)
def _run_totals(runs, stamp, refresh_window):
    from .run_metrics import RUN_SCHEMA, _normalize_usage
    from .savings import _check_total

    paths = nlargest(
        OPERATION_LIMIT, runs.glob("*.json"), key=lambda p: p.lstat().st_mtime_ns
    )
    recorded = measured = incoming = outgoing = 0
    for path in paths:
        row = live_record(path)
        if row.get("schema") != RUN_SCHEMA or row.get("run_id") != path.stem:
            continue
        try:
            recorded += 1
            usage = _normalize_usage(row.get("usage"))
            if usage["quality"] != "exact":
                continue
            _check_total(usage, usage["tokens_in"] + usage["tokens_out"])
        except ValueError:
            continue
        incoming += usage["tokens_in"]
        outgoing += usage["tokens_out"]
        measured += 1
    return {
        "runs": recorded,
        "measured": measured,
        "tokens_in": str(incoming) if measured else None,
        "tokens_out": str(outgoing) if measured else None,
    }


def _host_record(path):
    from .savings import _counter_detail, _usage_count

    row = live_record(path)
    when = _parse_time(row.get("updated_at"))
    if (
        not when
        or row.get("session_sha256") != path.stem
        or when > datetime.now(timezone.utc)
    ):
        raise ValueError("Invalid host counter")
    incoming, outgoing = _usage_count(row, "tokens_in"), _usage_count(row, "tokens_out")
    return (
        incoming,
        outgoing,
        when,
        _counter_detail(row, incoming, outgoing),
        row.get("thread_sha256"),
    )


def _usage_thread():
    thread = os.getenv("T3CODE_THREAD_ID", "")
    valid = thread and thread == thread.strip() and len(thread) <= 512
    return sha256(thread.encode()).hexdigest() if valid else None


def record_host_usage(root, host, raw):
    """Upsert one host snapshot per workspace session, shared across Live tabs."""
    from .enterprise_ops import _acquire_file_lock, _release_file_lock, _thread_lock_for

    from .savings import _host_counts, _host_detail, _counter_detail

    if len(raw) > 65536:
        raise ValueError("Oversized counter")
    event = json.loads(raw)
    session, incoming, outgoing = _host_counts(host, event)
    detail = _counter_detail(_host_detail(host, event), incoming, outgoing)
    if not isinstance(session, str) or not session.strip() or len(session) > 512:
        raise ValueError("Missing host session")
    key = sha256(f"{host}:{session}".encode()).hexdigest()
    state = _local_directory(root / ".factory", create=True)
    store = _local_directory(state / "live-usage", create=True)
    path = store / f"{key}.json"
    marker = store / ".lock"
    if marker.is_symlink() or path.is_symlink():
        raise ValueError("Linked counter")
    with _thread_lock_for(marker), marker.open("a+b") as stream:
        backend = _acquire_file_lock(stream)
        try:
            _update_host_record(path, incoming, outgoing, detail)
        finally:
            _release_file_lock(stream, backend)


def _update_host_record(path, incoming, outgoing, detail):
    reported = None
    from .savings import _counter_detail

    thread = _usage_thread()
    if path.exists():
        before_in, before_out, previous, old, bound = _host_record(path)
        # Cumulative totals cannot be split across threads or legacy sessions.
        if thread != bound:
            thread = None
        if incoming < before_in or outgoing < before_out:
            raise ValueError("Out-of-order host totals")
        if any(detail[k] < old[k] for k in detail.keys() & old.keys()):
            raise ValueError("Out-of-order host detail")
        if (incoming, outgoing) == (before_in, before_out):
            detail = _counter_detail(old | detail, incoming, outgoing)
            if detail == old and thread == bound:
                return
            reported = previous.isoformat()
    write_live_record(
        path,
        dict(
            session_sha256=path.stem,
            thread_sha256=thread,
            updated_at=reported or _now(),
            tokens_in=incoming,
            tokens_out=outgoing,
            **detail,
        ),
    )


@lru_cache(maxsize=4096)
def _display_counter(path: str, identity: tuple):
    """Cache only parsed display counters. Writers always validate from disk."""
    return _host_record(Path(path))


def _host_rows(store):
    host, _, suffix = live_app().partition("-")
    if host in {"claude", "codex"}:
        variable = "CLAUDE_CODE_SESSION_ID" if host == "claude" else "CODEX_THREAD_ID"
        session = os.getenv(variable, "")
        if not session or sha256(session.encode()).hexdigest()[:12] != suffix:
            return []
        path = store / (sha256(f"{host}:{session}".encode()).hexdigest() + ".json")
        return [_host_record(path)] if path.exists() else []
    inputs = []
    with os.scandir(store) as entries:
        for entry in entries:
            if not entry.name.lower().endswith(".json"):
                continue
            if not re.fullmatch(r"[a-f0-9]{64}\.json", entry.name):
                raise ValueError("Invalid counter name")
            identity = _live_file_identity(entry)
            if len(inputs) >= 4096 or identity is None:
                raise ValueError("Invalid host counter inventory")
            inputs.append((entry.path, identity))
    counters = _project_counters(
        inputs, lambda pair: _display_counter(*pair), _display_counter, batch_size=8
    )
    return list(counters)


def _detail_totals(rows):
    from .savings import _MODEL_COUNTERS

    keys = set.intersection(*(set(row[3]) for row in rows)).difference(_MODEL_COUNTERS)
    return {
        key: str(sum(Decimal(str(row[3][key])) for row in rows)) for key in sorted(keys)
    }


def _recent_models(recent):
    from .savings import _MODEL_COUNTERS

    totals = {}
    for key in _MODEL_COUNTERS:
        if count := sum(row[3].get(key, 0) for row in recent):
            totals[key.removeprefix("model_")] = count
    if not totals:
        return {}
    remainder = sum(r[0] + r[1] for r in recent) - sum(totals.values())
    if remainder:
        totals["unknown"] = remainder
    return {"model_tokens": {k: str(v) for k, v in totals.items()}}


def _session_peaks(rows, now):
    """Independent highs across recent sessions, without exposing session identities."""
    recent = [r for r in rows if 0 <= (now - r[2]).total_seconds() <= 300]
    if not recent:
        return None
    costs = [r[3]["usd"] for r in recent if "usd" in r[3]]
    return dict(
        sessions=len(recent),
        peak_tokens=str(max(r[0] + r[1] for r in recent)),
        priced_sessions=len(costs),
        peak_usd=str(max(costs)) if costs else None,
        **_recent_models(recent),
    )


def _live_host_usage(root):
    return _usage_views(root)["host_usage"]


def _usage_views(root):
    from .savings import live_meter, native_usage, context_comparison

    action = "connect"
    try:
        store = _local_directory(_local_directory(root / ".factory") / "live-usage")
        rows = _host_rows(store)
    except FileNotFoundError:
        rows = []
    except (OSError, ValueError, TypeError):
        rows, action = [], "invalid"
    views = {"host_usage": _usage_totals(rows, action)}
    if action != "invalid" and views["host_usage"]["action"] != "reported":
        views["native_usage"] = native_usage(root, live_app())
    meter = live_meter(root, live_app())
    views["session_tokens"] = meter.usage(views)
    directory = root / ".factory" / ("live" + _scope()[0])
    views["context_comparison"] = context_comparison(
        directory, meter.started, live_record, int(time.monotonic()) // 5
    )
    project_usage(live_app(), views)
    if thread := _usage_thread():
        views["thread_usage"] = _usage_totals(
            [r for r in rows if r[4] == thread], action
        )
    return views


def _usage_totals(rows, action):
    if not rows:
        return dict(
            sessions=0, tokens_in=None, tokens_out=None, updated_at=None, action=action
        )
    latest = max(r[2] for r in rows)
    recent = _session_peaks(rows, datetime.now(timezone.utc))
    return dict(
        sessions=len(rows),
        tokens_in=str(sum(r[0] for r in rows)),
        tokens_out=str(sum(r[1] for r in rows)),
        updated_at=latest.isoformat(),
        detail=_detail_totals(rows),
        recent=recent,
        action="reported" if recent else "stale",
    )


def _recent_meter_lines(root):
    """Read complete rows from the bounded tail of the append-only stage meter."""
    try:
        path = _local_directory(root / ".factory") / "meter.jsonl"
        info = path.lstat()
        if (
            path.is_symlink()
            or getattr(info, "st_file_attributes", 0) & 0x400
            or not path.is_file()
        ):
            return []
        offset = max(0, info.st_size - 262144)
        with path.open("rb") as stream:
            stream.seek(offset)
            lines = stream.read(262144).split(b"\n")
        return lines[int(bool(offset)) : -1][-OPERATION_LIMIT:]
    except (OSError, ValueError):
        return []


def _live_local_usage(root):
    """Show explicitly reported local counters even before a comparison exists."""
    measured = model_free = unknown = incoming = outgoing = 0
    lines = _recent_meter_lines(root)
    if lines:
        from .run_metrics import _validate_usage_counts
    for line in lines:
        try:
            row = json.loads(line)
            _validate_usage_counts(row)
            if (
                row.get("usage_reported") is not True
                or row.get("token_quality") != "exact"
            ):
                unknown += 1
                continue
        except (ValueError, AttributeError, RecursionError):
            unknown += 1
            continue
        measured += 1
        model_free += int(
            row["model_calls"] == row["tokens_in"] == row["tokens_out"] == 0
        )
        incoming += row["tokens_in"]
        outgoing += row["tokens_out"]
    return dict(
        measured=measured,
        model_free=model_free,
        unknown=unknown,
        tokens_in=str(incoming) if measured else None,
        tokens_out=str(outgoing) if measured else None,
    )


def _brief_fields(data: dict) -> dict:
    """Project counts and a display tier only, including on untrusted disk reads."""
    tier = data.get("tier")
    count = data.get("items")
    return {
        "tier": tier if tier in ("free", "free-trial", "pro") else None,
        "items": count if type(count) is int and 0 <= count <= 1_000_000 else None,
    }


def observe_bridge_report(root: Path, result: dict) -> None:
    """Store only the latest returned brief in an existing Live workspace."""
    payload = result.get("result")
    if result.get("state") != "OK" or not isinstance(payload, dict):
        return
    findings = payload.get("findings")
    if (
        not isinstance(findings, list)
        or str(payload.get("status", "DONE")).upper() != "DONE"
    ):
        return
    tier = payload.get("tier")
    if isinstance(tier, str) and tier.startswith("free-trial ("):
        tier = "free-trial"
    fields = _brief_fields({"tier": tier, "items": len(findings)})
    write_live_record(
        live_directory(root) / "bridge-report.json",
        {"schema": "factory.live-brief.v1", "received_at": _now(), **fields},
    )


def _bridge_report(root: Path, *, locate=live_directory) -> dict | None:
    try:
        row = live_record(locate(root) / "bridge-report.json")
    except (OSError, ValueError):
        return None
    when = _live_timestamp(row.get("received_at"))
    fields = _brief_fields(row)
    if (
        row.get("schema") != "factory.live-brief.v1"
        or not when
        or fields["items"] is None
    ):
        return None
    return {"received_at": when, **fields}


def _monitor_key(root):
    """Never fall back to a user-global key, configured proxy or arbitrary URL."""
    record = live_record(_local_directory(root / ".factory") / "mcp.json")
    entry = record.get("mcpServers", {}).get("red-team")
    if not isinstance(entry, dict):
        return None
    from .redteam_bridge import DEFAULT_URL

    if entry.get("url") != DEFAULT_URL:
        raise ValueError("Non-default reporting endpoint")
    auth = entry.get("headers", {}).get("authorization")
    if not isinstance(auth, str) or not auth.startswith("Bearer "):
        return None
    key = auth[7:]
    return (
        key
        if key.isascii()
        and key.isprintable()
        and 0 < len(key) <= 4096
        and not any(c.isspace() for c in key)
        else None
    )


@lru_cache(maxsize=16)
def _wired_reports(root: Path, refresh_window: int) -> bool:
    """Expose only the presence of an explicitly wired local reporting key."""
    try:
        return bool(_monitor_key(root))
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return False


REVIEW_ACTIONS = {
    "security": "Review scan and dependency evidence before retrying.",
    "correctness": "Strengthen the changed behavior test and rerun First Proof.",
    "ux": "Resolve the missing or failed Prestige checks and recheck this mission.",
    "reliability": "Restore the missing mission evidence and retry the blocked stage.",
    "performance": "Check exceeded its budget. Inspect lane timings before retrying the same scope.",
    "inspect": "Review the check diagnostics in the terminal before retrying.",
    "continue": "Recheck after changes. This result covers only the measured scope.",
}


REPAIR_ACTIONS = {
    "red_team_missing": "Supply the imported RED-TEAM receipt, independent digest, project, test and environment. Recheck this revision.",
    "red_team": "Check the RED-TEAM receipt and scope. For a failed audit, fix the issue and verify a retest.",
    "snapshot_changed": "Git changed during the check. Review the new diff and rerun the same check before committing.",
    "staged_latency": "Check which step took longest. Retry with the same coverage flags. For repeated staged checks use factory check --staged --watch --json.",
    "specline": "Refresh the SpecLine intent and acceptance evidence before Assembly.",
    "forgeline": "Resolve the failed ForgeLine checks and rerun the mission tests.",
    "hsf": "Check the HSF decision goldens and harness against the current spec.",
    "prestige": "Rerun the required Prestige screen and interaction checks for this mission.",
    "appforge": "Supply the AppForge physical device matrix for the current commit.",
    "janitor": "Verify the signed Janitor guard against the trusted base.",
    "agent_policy": "Restore the reviewed agent policy and sealed harness before retrying.",
    "workers": "Check the signed worker configuration and rerun with --worker-config PATH.",
    "worker_review": "Obtain independent review of the signed worker analysis.",
    "polyglot": "Verify the signed language plan with factory adopt --verify-workers. On a clean revision, run factory check --since BASE --deep.",
    "dependency_scope": "Review changed manifests. Verify unsupported formats separately and recheck the current pinned files with --check-deps.",
    "dependencies": "Resolve unpinned packages or missing advisory results and rerun with --check-deps.",
    "static": "Review Python findings and omitted files in factory scan --static-only.",
    "database_dialect": "Database reference detected. Check for actual database use. Confirm the dialect (postgres or sqlite) in factory.database.json within the scanned snapshot. For unchanged config, run factory scan --static-only.",
    "file_policy": "Inspect the file policy leads and coverage gaps in the receipt. Recheck affected files.",
    "mixed_scope": "Review text integrity and run the matching checks for non-Python files. Python analysis alone cannot cover them.",
    "patterns": "Check omitted files and the offline pattern results in factory scan.",
    "journey": "Verify the Journey repair receipt against the approved patch.",
    "assembly": "Run factory verify FEATURE --strict-release on the current Assembly sequence.",
}


def _review_summary(review):
    """Never relay user text, paths, model advice or source data to a Live client."""
    if not isinstance(review, dict) or not isinstance(review.get("lenses"), dict):
        return {}
    priority = review.get("priority")
    if not isinstance(priority, str) or priority not in REVIEW_ACTIONS:
        return {}
    labels = {}
    for name in ("correctness", "security", "performance", "ux", "reliability"):
        item = review["lenses"].get(name)
        if not isinstance(item, dict) or item.get("state") not in (
            "checked",
            "attention",
            "unmeasured",
            "limited",
        ):
            return {}
        labels[name] = {"state": item["state"]}
    repair = review.get("repair")
    if not isinstance(repair, str) or repair not in REPAIR_ACTIONS:
        repair = None
    return dict(
        priority=priority,
        lenses=labels,
        repair=repair,
        next_action=REPAIR_ACTIONS.get(repair, REVIEW_ACTIONS[priority]),
    )


def _result_path(root: Path, action: str, operation: Path | None = None) -> Path | None:
    """Bind a readback to the running command. Nested scans never own a check."""
    direct = _DIRECT.get() if operation is None else None
    operation = operation or direct
    name = operation.name if operation else os.environ.get("FACTORY_LIVE_OPERATION", "")
    if not _OPERATION_FILE.fullmatch(name):
        return None
    path = direct if direct and action == "scan" else live_directory(root) / name
    if operation is not None and operation != path:
        return None
    record = live_record(path)
    if (
        record.get("schema") == OPERATION_SCHEMA
        and record.get("action") == action
        and record.get("status") == "running"
    ):
        return path.with_suffix(".daily")
    return None


def _static_scope_clean(result):
    """A completed local source check has no authority over deep verification."""
    audit = result.get("static_security", {})
    return (
        result.get("state") == "INCOMPLETE"
        and audit.get("state") == "CLEAN"
        and audit.get("findings") == []
        and _static_scope_complete(result)
    )


def _static_scope_complete(result):
    """Every selected file was checked. The findings are judged separately."""
    audit = result.get("static_security", {})
    coverage = audit.get("audit_coverage", {})
    policy = result.get("file_policy", {})
    return (
        result.get("schema") == "factory.repo-scan.v1"
        and result.get("state") == result.get("verdict")
        and result.get("deep_audit") is None
        and not result.get("source_partition")
        and not result.get("static_security_error")
        and not audit.get("regressions")
        and coverage.get("complete") is True
        and coverage.get("inventory_complete") is True
        and 0 < coverage.get("files_audited", 0) == coverage.get("files_discovered")
        and policy.get("state") == "OBSERVED"
        and policy.get("gaps") == 0
        and not policy.get("leads")
        and _static_receipt_current(result)
    )


def _static_receipt_current(result):
    core = dict(result)
    if "staged_scope" not in core:
        core.pop("gate", None)  # only staged scans reseal the gate
        core.pop("fast_checks", None)
    pin = core.pop("run_receipt_sha256", None)
    fast = result.get("fast_checks")
    if fast is not None and (
        fast.get("findings") != []
        or fast.get("patterns", {}).get("state") != "OK"
        or fast.get("dependencies", {}).get("state") not in ("SKIPPED", "NO_MANIFESTS")
        or fast.get("launch", {}).get("state") in ("INCOMPLETE", "ERROR")
        or fast.get("launch", {}).get("omitted_count")
    ):
        return False
    return pin == compat_sha(core)


def _scan_scope_verdict(path, result, static_only, valid, staged=None):
    state = result.get("state")
    if valid and state == result.get("verdict") == "PASS":
        return "PASS"
    if static_only and valid and "staged_scope" in result:
        return "STATIC_CLEAN" if staged and staged(path, result) else "INCOMPLETE"
    scope = static_only and valid and result.get("static_scope_sha256")
    pinned = scope and live_record(path.with_suffix(".json")).get("static_scope_sha256")
    if scope and scope == pinned and _static_scope_clean(result):
        return "STATIC_CLEAN"
    if scope and scope == pinned and _static_scope_complete(result):
        if reviewed_finding_count(result, _static_findings(result), _utc_today()):
            return "STATIC_REVIEWED"
    return "BLOCK" if state == "BLOCKED" else "INCOMPLETE"


def record_scan_result(result: dict, *, static_only=False, staged=None) -> None:
    """Project only a normalized verdict, receipt digest and counts from the CLI."""
    try:
        if _DIRECT.get():
            _DIRECT_SCAN.set(result.get("verdict") == "INCOMPLETE")
        path = _result_path(Path.cwd(), "scan")
        if path is None:
            return
        pin = result.get("run_receipt_sha256")
        valid = re.fullmatch("[0-9a-f]{64}", str(pin))
        verdict = _scan_scope_verdict(path, result, static_only, valid, staged)
        findings = result.get("static_security", {}).get("findings", [])
        view = dict(
            verdict=verdict,
            receipt_sha256=pin if valid else None,
            **live_deadline(
                result, result.get("static_security", {}).get("audit_coverage", {})
            ),
            observations=len(findings)
            + len((result.get("fast_checks") or {}).get("findings", []))
            + len((result.get("text_integrity") or {}).get("findings", []))
            + len((result.get("file_policy") or {}).get("leads", [])),
        )
        if verdict == "STATIC_REVIEWED":
            view["accepted"] = reviewed_finding_count(
                result, _static_findings(result), _utc_today()
            )
        _language_summary(
            view, result.get("worker_coverage"), result.get("polyglot_progress")
        )
        _policy_gap_summary(view, _daily_policy_counts([result]))
        write_live_record(path, view)
        from .savings import record_context

        if valid:
            record_context(path.parent, result, view)
    except (OSError, ValueError, TypeError, AttributeError):
        return


def _policy_gap_summary(view, counts):
    """Allow only local reason codes and counts. Never relay filenames or raw errors."""
    if not isinstance(counts, dict) or not counts:
        return
    from .security_sensors.fast_checks import _POLICY_REASONS

    safe = {
        code: n
        for code in _POLICY_REASONS
        if type(n := counts.get(code)) is int
        and 0 < n <= 100_000
        and code != "python_lane"
    }
    if safe:
        view["policy_gaps"] = safe


def _expand_policy_gaps(view):
    if reasons := view.pop("policy_gaps", None):
        from .security_sensors.fast_checks import _POLICY_REASONS

        view["file_limits"] = [
            {"count": n, "reason": _POLICY_REASONS[code]} for code, n in reasons.items()
        ]


def _daily_lanes(view, lanes):
    for lane in lanes:
        if lane.get("lane") == "scan":
            from .webmcp import compact_review

            _language_summary(view, lane.get("worker_coverage"))
            if index := compact_review(lane):
                view["review_index"] = index
        if lane.get("lane") == "red_team":
            view["audit_at_check"] = _audit_history(lane)
    _policy_gap_summary(view, _daily_policy_counts(lanes))
    from .webmcp import verified_bricks

    view["verified_bricks"] = verified_bricks(lanes, _weekly_digest, _audit_history)


def _checkpoint_key(root, checkpoint):
    if not checkpoint.get("generation") or os.getenv(
        "T3CODE_THREAD_ID"
    ) != checkpoint.get("thread_id"):
        return None
    return compat_sha(
        [
            _workspace_hash(root),
            _scope()[0],
            checkpoint["generation"],
            checkpoint["candidate_commit"],
        ]
    )


def record_live_checkpoint(root, checkpoint):
    """Pin a wrapped T3 observation without storing the thread, paths or prompt."""
    if not os.getenv("T3CODE_THREAD_ID"):
        return
    try:
        if operation := _result_path(root, "first-proof"):
            write_live_record(
                operation.with_suffix(".checkpoint"),
                {"key": _checkpoint_key(root, checkpoint)},
            )
    except (OSError, ValueError):
        return


def _completed_checkpoint(name, row):
    if row.get("status") != "finished" or row.get("exit_code") != 0:
        return {}
    key = live_record(Path(name).with_suffix(".checkpoint")).get("key")
    return {"key": key} if _weekly_digest(key) else {}


def _latest_checkpoint(directory):
    for name, _, archived in _display_inputs(directory):
        if (
            not archived
            and (row := live_record(Path(name))).get("action") == "first-proof"
        ):
            return _completed_checkpoint(name, row).get("key")
    return None


def record_daily_check(
    root: Path, report: dict, *, operation: Path | None = None
) -> None:
    """Bind the display summary to this wrapper's operation, never to arbitrary paths."""
    try:
        path = _result_path(root, "check", operation)
        if path is None:
            return
        if _nothing_checked(report) and not path.exists():
            write_live_record(path.with_suffix(".current"), {"not_run": "empty"})
            return
        view = {
            key: report[key]
            for key in ("scope", "task", "verdict", "elapsed_ms", "receipt_sha256")
        }
        if os.environ.get("T3CODE_THREAD_ID") and (snapshot := report.get("snapshot")):
            view["thread_checkpoint"] = _latest_checkpoint(path.parent)
            view["snapshot_sha256"] = compat_sha(snapshot)
            view["base_commit"] = snapshot["base"]
            view["view_sha256"] = _workspace_hash(root)
        view["lanes"] = len(report["lanes"])
        view["milestone"] = _daily_milestone(report)
        view["review"] = _review_summary(report.get("review"))
        view.update(_supersede_flags(report))
        _daily_lanes(view, report["lanes"])
        if weekly := _weekly_check_evidence(report, view):
            view["weekly"] = weekly
            if weekly["snapshot"] and not report.get("snapshot_changed"):
                view["dependency_check"] = next(
                    (
                        lane.get("state")
                        for lane in report["lanes"]
                        if lane.get("lane") == "dependencies"
                    ),
                    None,
                )
                view["view_sha256"] = _workspace_hash(root)
                view["snapshot_sha256"] = weekly["snapshot"]
                view["base_commit"] = report["snapshot"].get("base")
                view["summary_sha256"] = compat_sha(view)
        _write_check_brief(path, report, view)
    except (OSError, ValueError, TypeError, KeyError):
        return


def _write_check_brief(path, report, view):
    from .savings import record_context

    write_live_record(path, view)
    if path.suffix == ".daily" and not _nothing_checked(report):
        record_context(path.parent, report, view)


def _valid_daily_record(data):
    verdicts = {"NO_CHANGES", "PASS", "WARN", "INCOMPLETE", "BLOCK"}
    tasks = (None, "feature", "fix", "refactor", "debug", "dependency")
    return (
        data.get("scope") in ("pr", "staged")
        and isinstance(data.get("verdict"), str)
        and data["verdict"] in verdicts
        and data.get("task") in tasks
        and all(
            type(data.get(k)) is int and 0 <= data[k] <= 2**31
            for k in ("lanes", "elapsed_ms")
        )
        and _weekly_digest(data.get("receipt_sha256"))
    )


def _watch_recovery(path, row, view, data):
    """A completed staged watch check can answer a timeout on the exact same snapshot."""
    if (
        view["scope"] != "staged"
        or not view.get("receipt_bound")
        or not row.get("host")
    ):
        return
    root = str(path.parent.parent.parent)
    target = row.get("target_sha256")
    key = compat_sha(
        ("staged-watch", root, row["host"], view["binding"]["snapshot_sha256"])
    )
    if (
        view.get("timeout_snapshot")
        and data.get("no_findings") is True
        and view["review"].get("repair") == "staged_latency"
        and target == compat_sha((root, ("check", "--staged")))
    ):
        view["watch_timeout"] = key
    elif (
        view.get("clean_snapshot")
        and view["verdict"] == "PASS"
        and target
        in (
            compat_sha((root, ("check", "--staged", "--watch"))),
            compat_sha((root, ("check", "--watch", "--staged"))),
        )
    ):
        view["watch_pass"] = key


def _daily_summary(path: Path, row: dict, *, details=False) -> dict | None:
    """Project bounded enums and counts only. This is history, never a current pass."""
    if row["status"] != "finished":
        return None
    data = live_record(path.with_suffix(".daily"))
    if not _valid_daily_record(data):
        return None
    view = {
        k: data.get(k)
        for k in ("scope", "task", "verdict", "elapsed_ms", "lanes", "receipt_sha256")
    }
    if data.get("external") is True:
        clean = data.get("clean_rerun") is True
        return dict(view, external=True, review={}, clean_rerun=clean)
    if data["verdict"] == "PASS" and row.get("exit_code") == 0:
        view["milestone"] = "repair" if data.get("milestone") == "repair" else "passed"
    elif data["verdict"] == "BLOCK" and data.get("milestone") == "checkpoint":
        view["milestone"] = "checkpoint"
    view["review"] = _review_summary(data.get("review"))
    _language_summary(view, data.get("worker_coverage"))
    _policy_gap_summary(view, data.get("policy_gaps"))
    _expand_policy_gaps(view)
    _daily_binding(view, data, row)
    _supersede_summary(view, data)
    _watch_recovery(path, row, view, data)
    if details and view.get("receipt_bound") and data.get("review_index"):
        from .security_sensors.fast_checks import _POLICY_REASONS
        from .webmcp import read_review

        if index := read_review(data["review_index"], _POLICY_REASONS):
            view["evidence"] = index
    return view


def _daily_binding(view, data, row):
    seal = data.pop("summary_sha256", None)
    if not seal and os.environ.get("T3CODE_THREAD_ID"):
        _copy_check_binding(view, data, row)
    if not seal or seal != compat_sha(data) or not isinstance(data.get("weekly"), dict):
        return
    _copy_check_binding(view, data, row)
    if "binding" in view:
        view["receipt_bound"] = True
        modules = data.get("verified_bricks")
        if isinstance(modules, list):
            view["verified_bricks"] = [
                k
                for k in ("specline", "forge", "hsf", "prestige", "appforge", "redteam")
                if k in modules
            ]
        if "review_index" in data:
            view["evidence_revision"] = seal
        if _weekly_digest(data.get("thread_checkpoint")):
            view["thread_checkpoint"] = data["thread_checkpoint"]
        if _weekly_digest(link := data["weekly"].get("proposal")):
            view["proposal_sha256"] = compat_sha([data["view_sha256"], link])
        if audit := _audit_history(data.get("audit_at_check")):
            view["audit_at_check"] = audit
        view["reused_scan"] = data["weekly"].get("reused") is True
        state = data.get("dependency_check")
        view["dependency_check"] = state if state in ("PASS", "BLOCK") else "not_run"


def _copy_check_binding(view, data, row):
    if row.get("exit_code") != check_exit_code(view["verdict"]):
        return
    for key, pattern in (
        ("base_commit", r"[a-f0-9]{40}(?:[a-f0-9]{24})?"),
        ("view_sha256", r"[a-f0-9]{64}"),
        ("snapshot_sha256", r"[a-f0-9]{64}"),
    ):
        if not isinstance(data.get(key), str) or not re.fullmatch(pattern, data[key]):
            return
    view["binding"] = {
        k: data[k] for k in ("base_commit", "view_sha256", "snapshot_sha256")
    }


_DEPENDENCY_NAMES = frozenset(
    "pyproject.toml package.json go.mod go.sum cargo.toml pnpm-lock.yaml "
    "pom.xml build.gradle build.gradle.kts packages.config packages.lock.json "
    "directory.packages.props composer.json gemfile pipfile npm-shrinkwrap.json".split()
)


def _dependency_input(key):
    return (
        key in _DEPENDENCY_NAMES
        or key.endswith((".lock", "-lock.json", ".csproj", ".fsproj"))
        or (key.startswith("requirements") and key.endswith(".txt"))
    )


def _change_impact(paths):
    """Aggregate review surfaces. Neither path names nor source leave the worktree."""
    groups = Counter()
    for path in paths:
        key = Path(path).name.lower()
        if _dependency_input(key):
            groups["dependencies"] += 1
        elif path.startswith(".github/workflows/"):
            groups["automation"] += 1
        elif (
            {"tests", "test"}.intersection(Path(path).parts)
            or key.startswith("test_")
            or ".test." in key
        ):
            groups["tests"] += 1
        elif key.endswith((".md", ".rst", ".txt")):
            groups["docs"] += 1
        else:
            groups["other"] += 1
    return dict(groups)


def _scope_verdict(root, check, snapshot):
    pin = check.get("binding") or {}
    if not snapshot["paths"]:
        return "empty"
    if not check.get("receipt_bound") or pin.get("view_sha256") != _workspace_hash(
        root
    ):
        return "unverified"
    return "match" if pin["snapshot_sha256"] == compat_sha(snapshot) else "changed"


def _branch_label(raw):
    """Arbitrary branch names may contain customer identifiers."""
    if raw in (b"main", b"master", b"develop", b"HEAD"):
        return "detached" if raw == b"HEAD" else raw.decode()
    return "branch " + sha256(raw).hexdigest()[:7]


def live_review_context(root: Path) -> dict:
    """Re-read Git on demand, outside the frame loop. Never confer release authority."""
    _, daily = _workspace_operations(root)
    return _review_context(root, daily or {})


def _review_context(root, check, *, initial_head=None, routed_paths=None):
    from .repo_coordination import _check_git, _check_snapshot, _staged_snapshot

    scope = check.get("scope", "staged")
    context = dict(
        scope=scope,
        state="unavailable",
        receipt=check.get("receipt_sha256"),
        workspace=_workspace_hash(root)[:10],
    )
    pin = check.get("binding") or {}
    base = pin.get("base_commit") if scope == "pr" else None
    if scope == "pr" and not base:
        return context
    # PR routing checks ancestry and worktree cleanliness within the 6s drawer budget.
    deadline = time.monotonic() + (4.0 if base and routed_paths is not None else 1.6)
    try:
        snapshot = (
            _staged_snapshot(root, deadline, initial_head)
            if scope == "staged" and initial_head
            else _check_snapshot(root, deadline, base, False)
        )
        # Re-read HEAD after the diff. Get its display label in the same Git process.
        raw_head, ref = _check_git(
            root, deadline, "rev-parse", "HEAD", "--abbrev-ref", "HEAD"
        ).splitlines()
        head = raw_head.decode("ascii")
        branch = _branch_label(ref)
        if snapshot["head"] != head or not re.fullmatch(
            "[a-f0-9]{40}(?:[a-f0-9]{24})?", head
        ):
            return context
    except (OSError, ValueError, TimeoutError):
        return context
    if routed_paths is not None:
        routed_paths.extend(snapshot["paths"][:257])
    return dict(
        context,
        state=_scope_verdict(root, check, snapshot),
        head=head[:12],
        branch=branch,
        count=len(snapshot["paths"]),
        impact=_change_impact(snapshot["paths"]),
        snapshot=compat_sha(snapshot)[:12],
    )


def _proposal_link(report, view):
    """A verified recheck changes both the command and the Git snapshot."""
    if view["milestone"] == "repair":
        item = report["regression"]
        pin = item.get("prior_receipt_sha256")
        rehearsal = item.get("rehearsal_sha256")
    else:
        item = report.get("repair")
        if (
            view["verdict"] != "BLOCK"
            or not isinstance(item, dict)
            or item.get("state") != "ACCEPTED_CANDIDATE"
        ):
            return None
        pin = view["receipt_sha256"]
        control = item.get("negative_control")
        rehearsal = control.get("receipt_sha256") if isinstance(control, dict) else None
    pins = [pin, item.get("contract_sha256"), item.get("patch_sha256"), rehearsal]
    snapshot = report.get("snapshot")
    base = snapshot.get("base") if isinstance(snapshot, dict) else None
    if all(map(_weekly_digest, pins)) and re.fullmatch(
        "[a-f0-9]{40}(?:[a-f0-9]{24})?", str(base)
    ):
        return compat_sha([view["scope"], base, *pins])
    return None


def _weekly_check_evidence(report, view):
    if report.get("schema") != "factory.check.v1":
        return None
    if view["receipt_sha256"] != compat_sha(
        {key: value for key, value in report.items() if key != "receipt_sha256"}
    ):
        return None
    snapshot = report.get("snapshot")
    review = view["review"]
    return dict(
        snapshot=compat_sha(snapshot)
        if isinstance(snapshot, dict)
        and re.fullmatch("[a-f0-9]{64}", str(snapshot.get("change_sha256", "")))
        else None,
        proof=report["regression"]["contract_sha256"]
        if view["milestone"] == "repair"
        else None,
        proposal=_proposal_link(report, view),
        reused=report.get("reused_scan") is True,
        priority=review.get("priority"),
        repair=review.get("repair"),
    )


def _keep_weekly_check(path, operation):
    """Retain a validated, normalized check independently of operation rotation."""
    try:
        data = live_record(path.with_suffix(".daily"))
        evidence = data.get("weekly")
        summary = (
            _daily_summary(path, operation) if isinstance(evidence, dict) else None
        )
        if not summary or summary["verdict"] == "NO_CHANGES":
            return
        if operation.get("exit_code") != check_exit_code(summary["verdict"]):
            return
        # Both sides of a recovery need an intact summary for the same snapshot.
        if (summary["verdict"] == "PASS" or evidence.get("snapshot")) and (
            not evidence.get("snapshot")
            or data.pop("summary_sha256", None) != compat_sha(data)
        ):
            return
        directory = _local_directory(path.parent / "checks", create=True)
        row = {
            **evidence,
            **{k: summary[k] for k in ("verdict", "elapsed_ms", "receipt_sha256")},
            "started_at": operation["started_at"],
            "view": data.get("view_sha256"),
            "finished_at": operation["heartbeat_at"],
            "target": operation.get("target_sha256"),
        }
        write_live_record(directory / path.name, dict(row=row, sha256=compat_sha(row)))
        for old in _weekly_paths(directory, OPERATION_LIMIT * 2)[OPERATION_LIMIT:]:
            old.unlink(missing_ok=True)
    except (OSError, ValueError):
        return


def _weekly_paths(directory, limit):
    with os.scandir(directory) as entries:
        names = nlargest(
            limit,
            (entry.name for entry in entries if _OPERATION_FILE.fullmatch(entry.name)),
        )
    return [directory / name for name in names]


def _weekly_day(stamp, today):
    parsed = _parse_time(stamp)
    try:
        if parsed:
            return 6 - (today - parsed.astimezone(timezone.utc).date()).days
    except OverflowError:
        pass
    return -1


def _weekly_digest(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value) is not None


def _valid_weekly_row(row):
    verdict = row.get("verdict")
    elapsed = row.get("elapsed_ms")
    return (
        verdict in ("PASS", "WARN", "INCOMPLETE", "BLOCK")
        and type(elapsed) is int
        and 0 <= elapsed <= 2**31
        and _weekly_digest(row.get("receipt_sha256"))
        and (verdict != "PASS" or _weekly_digest(row.get("snapshot")))
        and all(
            row.get(key) is None or _weekly_digest(row[key])
            for key in ("proof", "target", "snapshot", "view", "proposal")
        )
        and row.get("priority") in (None, *REVIEW_ACTIONS)
        and row.get("repair") in (None, *REPAIR_ACTIONS)
        and type(row.get("reused")) is bool
        and set(row)
        <= set(
            "verdict elapsed_ms receipt_sha256 started_at finished_at view target snapshot proof proposal reused priority repair".split()
        )
    )


def _weekly_rows(directory, today, view):
    rows = {}
    for path in reversed(_weekly_paths(directory, OPERATION_LIMIT)):
        entry = live_record(path)
        row = entry.get("row")
        if not isinstance(row, dict) or not _valid_weekly_row(row):
            continue
        if row.get("view") not in (None, view):
            continue
        day = _weekly_day(row.get("finished_at"), today)
        if 0 <= day <= 6 and entry.get("sha256") == compat_sha(row):
            prior = rows.get(row["receipt_sha256"])
            if prior is None or row["finished_at"] < prior[1]["finished_at"]:
                rows[row["receipt_sha256"]] = (day, row)
    return sorted(rows.values(), key=lambda item: item[1]["finished_at"])


def _weekly_retries(row, failures):
    """Never infer a retry from command shape alone or from overlapping checks."""
    proposal, target = row.get("proposal"), row.get("target")
    start, end = _parse_time(row.get("started_at")), _parse_time(row["finished_at"])
    if (
        not all((proposal or target, row.get("view"), row.get("snapshot"), start))
        or start > end
    ):
        return None, 0
    key = proposal or (target, row["snapshot"])
    previous, count = failures.pop(key, (None, 0))
    if previous and _parse_time(previous["finished_at"]) > start:
        previous, count = None, 0
    if row["verdict"] != "PASS":
        failures[key] = row, count + 1
    return previous, count


def _scored_pass(row, day, metrics, passing, streak, retries, proofs):
    snapshot = row["snapshot"]
    streak.add(snapshot)
    if snapshot not in passing:
        passing.add(snapshot)
        metrics["days"][day] += 1
    elapsed = row["elapsed_ms"]
    metrics["best_ms"] = (
        elapsed if metrics["best_ms"] is None else min(metrics["best_ms"], elapsed)
    )
    proof = row.get("proof")
    if proof and proof not in proofs:
        proofs.add(proof)
        metrics["repairs"] += 1
        prior, count = retries
        if prior:
            metrics["boss_wins"] += int(count >= 2)
            metrics["last_recovery"] = dict(
                pinned_proposal=bool(row.get("proposal")),
                attempts=count,
                before=prior["receipt_sha256"],
                after=row["receipt_sha256"],
                verdict=prior["verdict"],
                before_ms=prior["elapsed_ms"],
                after_ms=row["elapsed_ms"],
                guidance=REPAIR_ACTIONS.get(
                    prior.get("repair"), REVIEW_ACTIONS.get(prior.get("priority"))
                ),
            )


@lru_cache(maxsize=16)
def _weekly_checks(directory, stamp, today, root):
    metrics = dict(
        checks=0,
        passes=0,
        streak=0,
        best_ms=None,
        repairs=0,
        boss_wins=0,
        repeat_priority=None,
        repeat_repair=None,
        repeat_count=0,
        days=[0] * 7,
        reused=0,
        retention=OPERATION_LIMIT,
        retention_days=7,
    )
    if stamp is None:
        return metrics
    passing, streak, proofs = set(), set(), set()
    failures, priorities = {}, Counter()
    for day, row in _weekly_rows(directory, today, _workspace_hash(root)):
        metrics["checks"] += 1
        metrics["reused"] += int(row.get("reused") is True)
        retries = _weekly_retries(row, failures)
        if row["verdict"] == "PASS":
            _scored_pass(row, day, metrics, passing, streak, retries, proofs)
            continue
        streak.clear()
        priority, repair = row.get("priority"), row.get("repair")
        if priority in REVIEW_ACTIONS and priority != "continue":
            priorities[priority, repair if repair in REPAIR_ACTIONS else None] += 1
    if priorities and (winner := priorities.most_common(1)[0])[1] >= 2:
        (
            (metrics["repeat_priority"], metrics["repeat_repair"]),
            metrics["repeat_count"],
        ) = winner
    metrics.update(passes=len(passing), streak=len(streak))
    return metrics


def _weekly_view(root, window, *, locate=live_directory):
    today = datetime.now(timezone.utc).date()
    directory = stamp = None
    try:
        directory = _local_directory(locate(root) / "checks")
        stamp = directory.stat().st_mtime_ns
    except (OSError, ValueError):
        pass
    return {
        **_weekly_checks(directory, stamp, today, root),
        **_live_savings(root, today, window, live_app())[1],
    }


def _monitor_jobs(payload):
    rows = payload.get("jobs")
    if (
        not isinstance(rows, list)
        or len(rows) > 1000
        or not all(isinstance(item, dict) for item in rows)
    ):
        raise ValueError("Bad job list")
    active = {"PENDING", "QUEUED", "RUNNING", "IN_PROGRESS"}
    done = [r for r in rows if r.get("status") == "DONE"]
    return {
        "state": "connected",
        "active": sum(r.get("status") in active for r in rows),
        "ready": len(done),
        "failed": sum(r.get("status") in {"FAILED", "ERROR", "ABORTED"} for r in rows),
    }, done


def reporting_snapshot(root: Path, *, read: bool = False) -> dict:
    """Summarize existing jobs on the wired local account. No target or tool arguments from a browser."""
    from .redteam_bridge import DEFAULT_URL, call_tool
    from urllib.error import HTTPError

    try:
        return _read_reporting(root, read, DEFAULT_URL, call_tool)
    except FileNotFoundError:
        return {"state": "unwired"}
    except HTTPError as exc:
        return {"state": "unauthorized" if exc.code in (401, 403) else "unavailable"}
    except (AttributeError, KeyError, TypeError, ValueError, OSError, RecursionError):
        return {"state": "unavailable"}


def _read_reporting(root, read, endpoint, call_tool):
    key = _monitor_key(root)
    if not key:
        return {"state": "unwired"}
    reply = call_tool(endpoint, "job_list", {}, key, 2.0)
    if reply["is_error"]:
        return {"state": "unavailable"}
    view, done = _monitor_jobs(reply["data"])
    if read and done:
        job = done[0]["job_id"]
        if not isinstance(job, str) or not job or len(job) > 160:
            raise ValueError("Invalid report id")
        result = call_tool(endpoint, "job_report", {"job_id": job}, key, 2.0)
        payload = result["data"]
        if (
            result["is_error"]
            or payload.get("job_id") != job
            or payload.get("status", "DONE") != "DONE"
            or not isinstance(payload.get("findings"), list)
        ):
            return {"state": "report_unavailable"}
        view["summary"] = _brief_fields(
            {"tier": payload.get("tier"), "items": len(payload["findings"])}
        )
        if str(payload.get("tier", "")).startswith("free-trial ("):
            view["summary"]["tier"] = "free-trial"
    return view


def _project_operations(paths, now, strict=False):
    """Keep warm frames serial and overlap reads only on a cold inventory."""
    window = int(time.monotonic() // 30)

    def project(pair):
        name, identity, archived = pair
        row = _operation_view(name, identity, window, now)
        if strict and row is None:
            raise ValueError("Unreadable Live operation")
        if archived and row and (not _needs_review(row) or row["status"] != "finished"):
            row = None
        return name, row, archived

    yield from _project_counters(paths, project, _display_operation)


def _project_counters(paths, project, cache, *, batch_size=1):
    """Overlap cold local reads only. Do not allocate a pool per warm frame."""
    before = cache.cache_info().misses
    yield from map(project, paths[:8])
    if len(paths) < 24 or cache.cache_info().misses - before < 6:
        yield from map(project, paths[8:])
        return
    yield from worker_budget.ordered_work(
        project,
        paths[8:],
        worker_budget.optimal_worker_count(cap=6),
        batch_size=batch_size,
    )


_WORKSPACE_OPS_LOCK = Lock()
_WORKSPACE_OPS_CACHE: dict[
    tuple, tuple[list[dict[str, Any]], dict[str, Any] | None]
] = {}
_WORKSPACE_OPS_MAX = 16


def _workspace_operations(root: Path, *, locate=live_directory, strict=False):
    """Load scoped actions and the last daily check in the same snapshot."""
    key = None
    try:
        directory = locate(root)
        paths, _, signature = _display_inputs_with_meta(directory, strict)
        if not os.getenv("T3CODE_THREAD_ID"):
            key = (str(directory), strict, signature, int(time.monotonic() // 30))
            with _WORKSPACE_OPS_LOCK:
                cached = _WORKSPACE_OPS_CACHE.get(key)
            if cached is not None:
                return copy.deepcopy(cached)
    except (OSError, ValueError):
        if strict:
            raise
        return [], None
    result = _read_operations(paths, strict)
    _remember_finished(key, paths, result)
    return result


def _read_operations(paths, strict):
    now = datetime.now(timezone.utc)
    operations = []
    check = first_proof = None
    t3 = bool(os.getenv("T3CODE_THREAD_ID"))
    for name, row, archived in _project_operations(paths, now, strict):
        if row is None:
            continue
        if (
            t3
            and not archived
            and first_proof is None
            and row["action"] == "first-proof"
        ):
            first_proof = _completed_checkpoint(name, row)
        if not archived and row["action"] == "check" and not _not_run(row):
            daily = _daily_summary(Path(name), row, details=check is None) or {}
            if check is None and not daily.get("external"):
                check = daily
            if daily:
                _bind_display_check(row, daily)
        operations.append(row)
    return _display_bricks(operations, check, t3, first_proof)


def _remember_finished(key, paths, result):
    operations, check = result
    if (
        key
        and check is None
        and len(operations) == len(paths)
        and all(row["status"] == "finished" for row in operations)
    ):
        with _WORKSPACE_OPS_LOCK:
            if len(_WORKSPACE_OPS_CACHE) >= _WORKSPACE_OPS_MAX:
                _WORKSPACE_OPS_CACHE.pop(next(iter(_WORKSPACE_OPS_CACHE)))
            _WORKSPACE_OPS_CACHE[key] = copy.deepcopy(result)


def _display_bricks(operations, check, t3, first_proof):
    if t3 and check:
        pin = check.get("thread_checkpoint")
        check["thread_state"] = (
            "match" if pin and pin == (first_proof or {}).get("key") else "unverified"
        )
        if check["thread_state"] != "match":
            check.pop("evidence", None)
    operations.sort(key=lambda row: row["status"] != "running")
    # Split the reporting lane for display only. It is never a launchable binary.
    for row in operations:
        if row["brick"] == "factory" and row["action"] in BRIDGE_ACTIONS:
            row["brick"] = "redteam"
            row.pop("current_file", None)
    return operations, check


def _failure_focus(activity):
    active = activity["active_by_brick"]
    for brick, row in activity["latest_by_brick"].items():
        if row.get("history_only") or not _needs_review(row):
            continue
        if _matchable(row) and _retry_key(active.get(brick, {})) == _retry_key(row):
            return "RETRYING", brick, "WAIT_FOR_RESULT"
        if row["status"] in ("stale", "interrupted"):
            return "INTERRUPTED", brick, "CHECK_RUN_STATE"
        return "ATTENTION", brick, "REVIEW_FAILURE"
    return None


def _priority(activity, assembly, check):
    """Choose one local next step. Never infer a pass from a previous run."""
    if (
        assembly.get("status") == "waiting_for_human"
        or check.get("milestone") == "checkpoint"
    ):
        return "CHECKPOINT", "factory", "ASK_HUMAN"
    if failure := _failure_focus(activity):
        return failure
    if assembly.get("status") in ("stale", "failed"):
        return "ATTENTION", "factory", "REVIEW_ASSEMBLY"
    for brick, row in activity["active_by_brick"].items():
        if row["action"] not in ("status", "help", "version", "adopt"):
            return "RUNNING", brick, "WAIT_FOR_RESULT"
    if assembly.get("status") == "active":
        return "RUNNING", "factory", "WAIT_FOR_RESULT"
    if check.get("verdict") in ("WARN", "INCOMPLETE", "BLOCK"):
        return "GAPS", "factory", "INSPECT_LAST_CHECK"
    if check.get("scope") == "pr":
        return "IDLE", "factory", "RECHECK_PR_SCOPE"
    return "IDLE", "factory", "CHECK_CHANGES"


def _focus(activity, assembly, check):
    state, brick, action = _priority(activity, assembly or {}, check or {})
    return {"situation": state, "focus_brick": brick, "next_action": action}


def workspace_focus(root: Path) -> dict:
    """Use the same scoped observations as Live without loading analytics."""
    operations, check = _workspace_operations(root)
    return _focus(_command_activity(operations), _assembly_view(root), check)


def _brick_line(brick, activity):
    if row := activity["active_by_brick"].get(brick):
        return "RUNNING", row["action"]
    row = activity["latest_by_brick"].get(brick)
    if not row or row.get("history_only"):
        return "IDLE", None
    if _needs_review(row):
        return ("INTERRUPTED" if row["status"] != "finished" else "ATTENTION"), row[
            "action"
        ]
    if row.get("verdict") == "STATIC_REVIEWED":
        return "REVIEWED", row["action"]
    return ("RESOLVED" if row.get("recovered") else "COMPLETE"), row["action"]


def _panel_module(name):
    key = _brick_name(name)
    return key if key in (*BRICKS, "redteam") else None


def _panel_assembly(bricks, assembly):
    for step in assembly.get("recent_stages", []):
        brick = _panel_module(step.get("module"))
        if not brick or bricks[brick]["state"] in (
            "RUNNING",
            "ATTENTION",
            "INTERRUPTED",
        ):
            continue
        if step.get("status") == "failed":
            state = "RESOLVED" if step.get("resolved") else "ATTENTION"
            bricks[brick] = dict(state=state, action="assembly")
        elif step.get("status") == "ok" and bricks[brick]["state"] == "IDLE":
            bricks[brick] = dict(state="COMPLETE", action="assembly")
    current = _panel_module((assembly.get("current_stage") or {}).get("module"))
    if current and assembly.get("status") == "active":
        bricks[current] = dict(state="RUNNING", action="assembly")
    steps = assembly.get("recent_handoffs") or []
    if steps:
        pair = [
            _panel_module(steps[-1].get(key)) for key in ("from_module", "to_module")
        ]
        if all(pair):
            return pair
    return []


def operations_panel(root: Path, *, local=False) -> dict:
    """One scoped observation for the terminal and MCP. Only a local terminal sees filenames."""
    rows, check = _workspace_operations(root)
    activity = _command_activity(rows)
    assembly = _assembly_view(root) or {}
    bricks = {}
    for brick in (*BRICKS, "redteam"):
        state, action = _brick_line(brick, activity)
        bricks[brick] = dict(state=state, action=action)
        if local and (active := activity["active_by_brick"].get(brick)):
            bricks[brick]["file"] = active.get("current_file")
    handoff = _panel_assembly(bricks, assembly)
    pairs = _live_proof_outcomes(root, int(time.monotonic()) // 5)
    proof = {key: pairs[key] for key in ("caught", "attempted", "latest_caught")}
    proof.update(scope="recent_local_pairs", release_approval=False)
    return {
        "schema": "factory.operations.v1",
        "proof": proof,
        "handoff": handoff,
        **_focus(activity, assembly, check),
        "bricks": bricks,
        "open": sum(
            row["state"] in ("ATTENTION", "INTERRUPTED") for row in bricks.values()
        ),
        "resolved": sum(bool(row.get("resolved")) for row in rows)
        + assembly.get("resolved_stages", 0),
        "release_approval": False,
    }


def _jev_counts(report):
    if (
        report["schema"] != "factory.jev-experimental-trial.v1"
        or report["model"] != "typesafe-ai/jev"
    ):
        raise ValueError
    flags = report["authority"]
    if any(
        flags[key] is not False for key in ("release", "approval", "scanner_override")
    ):
        raise ValueError
    if report["mode"] not in ("live", "dry_run") or not isinstance(
        report["results"], list
    ):
        raise ValueError
    counts = {"actionable": 0, "other": 0, "unresolved": 0}
    for row in report["results"]:
        label, key = _jev_label(row["prediction"])
        if row["advisory_label"] != label:
            raise ValueError
        counts[key] += 1
    return _jev_summary(report, counts)


def _jev_label(prediction):
    if prediction is True:
        return "ACTIONABLE", "actionable"
    if prediction is False:
        return "NOT_ACTIONABLE", "other"
    if prediction is None:
        return "INSUFFICIENT_EVIDENCE", "unresolved"
    raise ValueError


def _jev_summary(report, counts):
    metrics, state = report["metrics"], report["state"]
    total, unresolved = sum(counts.values()), counts["unresolved"]
    expected = dict(total=total, unresolved=unresolved, decided=total - unresolved)
    if not total or any(
        type(metrics[k]) is not int or metrics[k] != v for k, v in expected.items()
    ):
        raise ValueError
    if report["mode"] == "dry_run":
        if (
            state != "NOT_RUN"
            or unresolved != total
            or any(
                row["status"] != "not_run" or row["admission"] != "not_run"
                for row in report["results"]
            )
        ):
            raise ValueError
        return {"state": "NOT_RUN"}
    if state not in ("INCOMPLETE", "MEASURED_TRIAL", "ADVISORY_REVIEW") or (
        unresolved and state != "INCOMPLETE"
    ):
        raise ValueError
    return {"state": state, **counts}


@lru_cache(maxsize=16)
def _jev_file(path, stamp):
    with path.open("rb") as stream:
        if _jev_stamp(os.fstat(stream.fileno())) != stamp:
            raise ValueError
        raw = stream.read(1048577)
        if len(raw) != stamp[-1] or _jev_stamp(os.fstat(stream.fileno())) != stamp:
            raise ValueError
    try:
        return _jev_counts(json.loads(raw))
    except (ValueError, TypeError, KeyError, RecursionError):
        return {"state": "UNAVAILABLE"}


def _jev_stamp(info):
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or getattr(info, "st_file_attributes", 0) & 0x400
        or info.st_size > 1048576
    ):
        raise ValueError
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size


def jev_report_name():
    """Keep each Live app and T3 thread separate without exposing their names."""
    return f"actionability-report{_scope()[0]}.json"


def _jev_advisory(root):
    """Expose only counts from the last local trial, never a judgement of current bytes."""
    try:
        path = (
            _local_directory(_local_directory(root / ".factory") / "jev")
            / jev_report_name()
        )
        stamp = _jev_stamp(path.lstat())
        if os.name == "nt":
            # On 3.12 Windows lstat reports creation time as ctime, fstat
            # reports change time. Bind the cache to the handle's change time.
            with path.open("rb") as stream:
                opened = _jev_stamp(os.fstat(stream.fileno()))
                if opened[:3] != stamp[:3] or opened[-1] != stamp[-1]:
                    raise ValueError
                stamp = opened
        return _jev_file(path, stamp).copy()
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return {"state": "UNAVAILABLE"}


_FLEET_STATES = ("queued", "running", "completed", "retryable", "cancelled")


def save_fleet_snapshot(root, jobs):
    """Share bounded counts on explicit request. No worker keys, agent IDs or paths."""
    counts = Counter(job["status"] for job in jobs)
    blocked = sum(
        job["status"] == "completed"
        and (job.get("result") or {}).get("verdict") not in ("PASS", "NO_CHANGES")
        for job in jobs
    )
    row = {key: counts[key] for key in _FLEET_STATES}
    row.update(blocked=blocked, observed=int(time.time()))
    if counts["running"]:
        row["leases"] = sorted(
            int(job["lease"]["expires_at"])
            for job in jobs
            if job["status"] == "running"
        )
    try:
        write_live_record(live_directory(root, create=True) / "fleet-counts.json", row)
    except (ValueError, OSError):
        return False
    return True


def _fleet_snapshot(workspace):
    try:
        row = live_record(_live_directory_at(workspace) / "fleet-counts.json")
    except (ValueError, OSError):
        return None
    values = {key: row.get(key) for key in (*_FLEET_STATES, "blocked")}
    stamp = row.get("observed")
    if type(stamp) is not int or not 0 <= time.time() - stamp < 86400:
        return None
    if any(type(x) is not int or not 0 <= x <= 100 for x in values.values()):
        return None
    if (
        values["blocked"] > values["completed"]
        or sum(values[k] for k in _FLEET_STATES) > 100
    ):
        return None
    leases = row.get("leases", [])
    if not _valid_fleet_leases(leases, values["running"], stamp):
        return None
    expired = sum(expiry <= time.time() for expiry in leases)
    values["running"] -= expired
    return dict(values, observed=stamp, expired=expired)


def _valid_fleet_leases(leases, count, stamp):
    return (
        isinstance(leases, list)
        and len(leases) == count
        and all(type(expiry) is int and 0 <= expiry <= stamp + 61 for expiry in leases)
    )


def live_view_snapshot(root: Path, *, summary_only: bool = False) -> dict[str, Any]:
    """Project bounded state. Command arguments, logs, and source stay local."""
    workspace = root.resolve()
    from .receipt_index import auto_audit_status

    suffix, workflow_label = _scope()
    operations, check = _workspace_operations(workspace, locate=_live_directory_at)
    activity = _command_activity(operations)
    window = int(time.monotonic()) // 5
    assembly = _assembly_view(workspace)
    totals, _, session = _live_savings(
        workspace, datetime.now(timezone.utc).date(), window, live_app()
    )
    summary = {
        **activity,
        "daily_check": check or None,
        "auto_audit": auto_audit_status(workspace, suffix),
        "resolved_commands": sum(row.get("resolved", False) for row in operations),
        "assembly": assembly,
        "token_savings": totals,
        "token_usage": _live_run_usage(workspace, window),
    }
    if summary_only:
        return summary
    latest = activity["latest_by_brick"].get("factory")
    if latest and latest["action"] == "check" and _needs_review(latest):
        target = retry_target(workspace, "factory", "check", ["check", "--staged"])
        if latest.get("target_sha256") == compat_sha(target):
            latest["retry_staged"] = True
    ran = [row for row in operations if not _not_run(row)]
    return {
        **summary,
        "session_savings": session,
        "fleet_snapshot": _fleet_snapshot(workspace),
        "focus": _focus(activity, assembly, check),
        "jev": _jev_advisory(workspace),
        "workflow_label": workflow_label,
        "operations": operations[:24],
        "last_gate_by_brick": _last_gates(ran),
        "weekly": _weekly_view(workspace, window, locate=_live_directory_at),
        "redteam": {
            "wired": _wired_reports(workspace, window),
            "latest": next((row for row in ran if row["brick"] == "redteam"), None),
            "brief": _bridge_report(workspace, locate=_live_directory_at),
        },
        "issue_history": [
            row
            for row in operations
            if row["status"] != "running" and _needs_review(row)
        ],
        "failed_commands": sum(
            row["status"] == "finished" and row["exit_code"] not in (None, 0)
            for row in ran
        ),
        **_usage_views(workspace),
        "local_usage": _live_local_usage(workspace),
        "proof_outcomes": _live_proof_outcomes(workspace, window),
    }


def _alternate_retry(row):
    if not _successful_retry(row):
        return None
    if row["brick"] == "factory" and row["action"] == "command":
        pin = row.get("rejected_repair_sha256")
    elif row.get("assembly_scope_sha256"):
        pin = row.get("target_sha256")
    elif row.get("brick") == "prestige" and row.get("action") == "challenge":
        pin = row.get("format_target_sha256")
    elif (
        row.get("brick") == "factory"
        and row.get("action") == "scan"
        and row.get("verdict") == "STATIC_CLEAN"
        and row.get("observations") == 0
        and _weekly_digest(row.get("receipt_sha256"))
    ):
        pin = row.get("review_target_sha256")
    else:
        return None
    if _weekly_digest(pin):
        return row["brick"], row["action"], pin
    return None


def _notice(row):
    return (
        row.get("action") == "scan"
        and row.get("verdict") == "INCOMPLETE"
        and row.get("status") == "finished"
        and row.get("exit_code") == 0
        and _weekly_digest(row.get("target_sha256"))
        and _weekly_digest(row.get("receipt_sha256"))
        and type(row.get("observations")) is int
    )


def _status_key(row):
    if row.get("staged_attempt") or _notice(row):
        return _retry_key(row)
    return row["brick"], row["action"], row.get("host")


def _requires_input_identity(row):
    return (row["brick"] == "prestige" and row["action"] in _PRESTIGE_INPUTS) or (
        row["brick"] == "factory" and row["action"] == "verify-workers"
    )


def _superseded_attempt(row, newer):
    legacy = _requires_input_identity(row) and not row.get("target_sha256")
    notice_only = _notice(row) and row["observations"] == 0
    if not legacy and row.get("staged_attempt") != "scan_timeout" and not notice_only:
        return False
    ended = _parse_time(row["heartbeat_at"])
    if newer and ended and newer >= ended:
        row.update(history_only=True, superseded=True, resolved=False)
        return True
    return False


def _remember_retry(row, successes, superseding):
    started = _parse_time(row["started_at"])
    if not started:
        return
    if row.get("clean_commit"):
        superseding.setdefault("clean_commit", started)
    if pin := _snapshot_key(row, "clean_snapshot"):
        superseding.setdefault(pin, started)
    if pin := row.get("watch_pass"):
        superseding.setdefault(pin, started)
    if row.get("staged_attempt") == "review":
        superseding.setdefault(_status_key(row), started)
    elif _successful_retry(row):
        if row["brick"] != "prestige" or row.get("target_sha256"):
            successes.setdefault(_retry_key(row), (started, row))
        if _requires_input_identity(row) and row.get("target_sha256"):
            superseding.setdefault(_status_key(row), started)


def _record_recovery(row, previous, retry):
    ended = _parse_time(row["heartbeat_at"])
    row["resolved"] = bool(retry and ended and retry[0] >= ended)
    if row["resolved"]:
        started, match = retry
        row["retry_started_at"] = started.isoformat()
        if _weekly_digest(pin := match.get("receipt_sha256")):
            row["retry_receipt_sha256"] = pin
    if (
        row["resolved"]
        and _retry_key(previous) == _retry_key(row)
        and not _needs_review(previous)
    ):
        previous["recovered"] = True


def _remember_display_scope(row, scoped_success, formats):
    started = _parse_time(row.get("started_at"))
    if not started:
        return
    if _notice(row) and not row["observations"]:
        scoped_success.setdefault(_status_key(row), started)
    if alias := _alternate_retry(row):
        formats.setdefault(_display_alias_key(alias, row), (started, row))


def _command_activity(operations: list[dict]) -> dict[str, dict]:
    """Keep the latest result per command type even after the timeline scrolls."""
    latest_by_brick: dict[str, dict] = {}
    active_by_brick: dict[str, dict] = {}
    successes: dict[tuple, tuple[datetime, dict]] = {}
    scoped_success, formats = {}, {}
    for row in operations:  # Newest starts first, including concurrent retries.
        brick = row["brick"]
        if row["status"] == "running":
            active_by_brick.setdefault(brick, row)
            continue
        identity = _retry_key(row)
        if row.get("rechecked_scope"):
            row.update(history_only=True, superseded=True, resolved=False)
            continue
        if _not_run(row):  # Neither a success that resolves a retry nor an issue.
            continue
        if not _needs_review(row):
            _remember_display_scope(row, scoped_success, formats)
            _remember_retry(row, successes, scoped_success)
            latest_by_brick.setdefault(brick, row)
            continue
        passed = successes.get(identity, (None, {}))[1]
        if (not passed or passed.get("verdict") == "WARN") and (
            _superseded_attempt(row, scoped_success.get(_status_key(row)))
            or _superseded_by_commit(row, scoped_success)
        ):
            continue
        _remember_display_scope(row, scoped_success, formats)
        previous = latest_by_brick.setdefault(brick, row)
        retry = successes.get(identity)
        if (
            not retry
            and (other := formats.get(_display_alias_key(identity, row)))
            and _retry_applicable(row, other[1])
        ):
            retry = other
        _record_recovery(row, previous, retry)
        if _open_priority(row, previous):
            latest_by_brick[brick] = row
    return {"latest_by_brick": latest_by_brick, "active_by_brick": active_by_brick}


def _open_priority(row, previous):
    """Keep lost contact and superseded unscoped records in history only."""
    if row["resolved"]:
        return False
    if (
        _notice(previous)
        and not _notice(row)
        and _matchable(row)
        and not _lost_contact(row)
    ):
        return True
    if _lost_contact(row) or (previous is not row and not _matchable(row)):
        row["history_only"] = True
        return False
    return not _needs_review(previous) or bool(previous.get("history_only"))


def _lost_contact(row):
    """A stopped heartbeat alone proves neither success nor an error."""
    return (
        row["status"] in ("stale", "interrupted")
        and row.get("exit_code") in (None, 0)
        and row.get("verdict") not in ("INCOMPLETE", "BLOCK", "FAIL", "INVALID")
    )


def _needs_review(row: dict) -> bool:
    return not _not_run(row) and (
        row["status"] != "finished"
        or row["exit_code"] != 0
        or row.get("verdict") in ("INCOMPLETE", "BLOCK", "FAIL", "INVALID")
    )


def _thread_check(root, row, checkpoint, verified_head):
    """Only a snapshot match, never approval or evidence of a checkpoint proof."""
    from .repo_coordination import _check_snapshot, _staged_snapshot

    if (
        not row
        or not checkpoint
        or os.environ.get("T3CODE_THREAD_ID") != checkpoint["thread_id"]
    ):
        return None
    pin = row.get("binding")
    stale = {"state": "recheck", "advisory": True}
    if (
        checkpoint.get("generation")
        and row.get("receipt_bound")
        and (
            row.get("thread_checkpoint") != _checkpoint_key(root, checkpoint)
            or row.get("thread_state") != "match"
        )
    ):
        return stale
    if not pin or pin["view_sha256"] != _workspace_hash(root):
        return stale
    base = pin["base_commit"] if row["scope"] == "pr" else None
    # The mission reader pins HEAD before and after this one index read.
    deadline = time.monotonic() + 10
    try:
        snapshot = (
            _staged_snapshot(root, deadline, verified_head)
            if verified_head and not base
            else _check_snapshot(root, deadline, base, False)
        )
    except (OSError, ValueError):
        return stale
    if (
        snapshot["head"] != checkpoint["candidate_commit"]
        or compat_sha(snapshot) != pin["snapshot_sha256"]
    ):
        return stale
    return {
        "state": "snapshot_match",
        "advisory": True,
        **{k: v for k, v in row.items() if k != "binding"},
    }


def t3_workspace_summary(activity):
    """Show attributable thread counters separately from workspace evidence."""
    if not activity:
        return []
    saved = activity["saved_tokens"]
    savings = f"{saved} saved tokens" if saved is not None else "savings unmeasured"
    if saved is not None and int(saved) < 0:
        savings = f"{-int(saved)} additional tokens"
    measured = activity.get("measured_runs", 0)
    lines = []
    if thread := activity.get("thread_usage"):
        line = "Thread usage · unmeasured"
        if thread["sessions"]:
            usd = thread["detail"].get("usd")
            cost = f"${usd}" if usd is not None else "cost unreported"
            line = f"Thread usage · {thread['tokens_in']} in · {thread['tokens_out']} out · {cost}"
        lines.append(line)
    lines += [
        f"Workspace bricks · {activity['running_bricks']} running · "
        f"{activity['attention_bricks']} need attention",
        f"Resolved · commands {activity['resolved_commands']} · stages {activity['resolved_stages']}",
        f"Worker budget {activity['subprocess_budget']} · {savings}",
    ]
    if measured:
        lines.append(
            f"Workspace usage · {activity['tokens_in']} in · {activity['tokens_out']} out · {measured} measured runs"
        )
    return lines


def workspace_activity(root: Path, *, checkpoint=None, verified_head=None) -> dict:
    """Advisory aggregates only. No workspace events become thread evidence."""
    try:
        view = live_view_snapshot(root, summary_only=True)
        assembly = view["assembly"] or {}
        savings, usage = view["token_savings"], view["token_usage"]
        daily = _thread_check(root, view.get("daily_check"), checkpoint, verified_head)
        thread = {}
        if (
            checkpoint
            and os.getenv("T3CODE_THREAD_ID") == checkpoint.get("thread_id")
            and _usage_thread()
        ):
            thread["thread_usage"] = _usage_views(root)["thread_usage"]
        return {
            **thread,
            **({"daily_check": daily} if daily else {}),
            "running_bricks": len(view["active_by_brick"]),
            "attention_bricks": sum(
                _needs_review(row) and not row.get("history_only")
                for row in view["latest_by_brick"].values()
            ),
            "resolved_commands": view["resolved_commands"],
            "resolved_stages": assembly.get("resolved_stages", 0),
            "subprocess_budget": worker_budget.cpu_kernel_profile()["subprocess"],
            "measured_runs": usage["measured"],
            "tokens_in": usage["tokens_in"],
            "tokens_out": usage["tokens_out"],
            "pairs": savings["pairs"],
            "saved_tokens": savings["saved_tokens"],
        }
    except (OSError, ValueError, TypeError, KeyError):
        return {}


def _pulse_color(path, row):
    if row["status"] == "running":
        return "running"
    if row["status"] != "finished" or row["exit_code"] is None or row.get("not_run"):
        return "unknown"
    if row["exit_code"]:
        return "red"
    report = _daily_summary(path, row) if row["action"] == "check" else row
    verdict = (report or {}).get("verdict")
    if verdict == "BLOCK":
        return "red"
    if verdict in ("WARN", "INCOMPLETE", *_STATIC_VERDICTS):
        return "amber"
    if verdict == "PASS" and (row["action"] == "scan" or report.get("receipt_bound")):
        return "green"
    return "unknown"


def _pulse_sample(path, now):
    if not _OPERATION_FILE.fullmatch(path.name):
        return None
    row = _operation_view(str(path), path.stat().st_mtime_ns, int(now.timestamp()), now)
    if not row or row["action"] not in ("check", "scan"):
        return None
    started = _parse_time(row["started_at"])
    elapsed = row.get("elapsed_ms")
    if not started or elapsed is None or not 0 <= elapsed <= 2**31:
        return None
    return dict(
        id=path.stem,
        action=row["action"],
        state=_pulse_color(path, row),
        started_ms=int(started.timestamp() * 1000),
        elapsed_ms=elapsed,
    )


_VIEWER_INPUTS = tuple(
    "studio_live.html webmcp.py appforge_gallery.html studio.py live_activity.py telemetry.py savings.py cli_studio.py cli_ops.py repo_coordination.py".split()
)


@lru_cache(maxsize=1)
def _viewer_bundle() -> tuple[str, dict[str, str]]:
    """Pin exactly the UI served by this process. Normalize Git and wheel newlines."""
    package = Path(__file__).parent
    inputs, templates = {}, {}
    for name in _VIEWER_INPUTS:
        data = (package / name).read_bytes().replace(b"\r\n", b"\n")
        inputs[name] = sha256(data).hexdigest()
        if name.endswith(".html"):
            templates[name] = data.decode("utf-8")
    from .webmcp import webmcp_manifest

    html = templates["studio_live.html"]
    templates["studio_live.html"] = (
        html.replace("<body data-unbound>", "<body>")
        .replace("/*__LIVE_CORE__*/null", json.dumps(__version__))
        .replace('<script type="application/x-factory-live">', "<script>")
        .replace(
            "/*__LIVE_READ_CONTRACTS__*/[]", json.dumps(webmcp_manifest()["live_tools"])
        )
    )
    return compat_sha([__version__, inputs]), templates


def viewer_fingerprint() -> str:
    """Return the viewer build digest for CLI and editor handshakes."""
    return _viewer_bundle()[0]


def viewer_template(name: str, token: str) -> str:
    """Insert the session token into the pinned HTML only when rendering."""
    return _viewer_bundle()[1][name].replace("__FACTORY_TOKEN__", json.dumps(token))


def publish_viewer(directory: Path, port: int) -> None:
    """Keep at most four builds per app, even when an older CLI rewrites viewer.json."""
    build = viewer_fingerprint()
    registry = directory / "viewer-builds.json"
    peers = {
        key: value
        for key, value in live_record(registry).items()
        if key != build
        and re.fullmatch("[a-f0-9]{64}", key)
        and type(value) is int
        and 0 < value <= 65535
    }
    write_live_record(registry, {**dict(list(peers.items())[-3:]), build: port})
    workspace = _workspace_hash(directory.parent.parent)
    marker = dict(port=port, viewer_sha256=build, workspace_sha256=workspace)
    write_live_record(directory / "viewer.json", marker)


def live_pulse(root):
    """Small local last-run indicator. Never a new gate or an approval."""
    packet = dict(
        schema="factory.live-pulse.v1",
        viewer_sha256=viewer_fingerprint(),
        workspace_sha256=_workspace_hash(root),
        latest=None,
    )
    try:
        now = datetime.now(timezone.utc)
        for path in _operation_paths(live_directory(root))[:12]:
            if sample := _pulse_sample(path, now):
                packet["latest"] = sample
                break
    except (OSError, ValueError, OverflowError, TypeError):
        pass
    return packet


def _workspace_hash(root: Path) -> str:
    return sha256((str(root.resolve()) + _scope()[0]).encode("utf-8")).hexdigest()


def activity_identity(root: Path) -> dict:
    """Identify a local viewer by workspace hash without exposing its path."""
    return {
        "schema": "factory.live-view.v1",
        "viewer_sha256": viewer_fingerprint(),
        "workspace_sha256": _workspace_hash(root),
        "reporting": "read-only.v1",
        "handoffs": "replay.v1",
        "motion": "events.v5",
        "studio": "review.v1",
        "stage_records": "local.v1",
        "audit_guidance": "bound.v1",
        "revision_pulse": "git.v2",
        "pulse": "last-run.v1",
    }


_LIVE_SSE_LOCK = Lock()
_LIVE_SSE_CLIENTS = 0
_LIVE_SSE_MAX_CLIENTS = 16
_LIVE_SSE_MAX_SECONDS = 55.0
_LIVE_SSE_CONFIRM_SECONDS = 2.5  # Below the five-second read freshness limit.


def _package_view(root, persisted_intent_view):
    """Check only the selected Assembly on explicit request, never on a poll."""

    assembly = _assembly_view(root) or {}
    feature = assembly.get("feature")
    if not isinstance(feature, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", feature
    ):
        return {"status": "NO_MISSION"}
    view = persisted_intent_view(root, feature)
    if (
        not view
        or not view.get("run_id")
        or compat_sha(view["run_id"]) != assembly.get("run_sha256")
        or (
            view["status"] == "LOCAL_PACKAGE_READY"
            and assembly.get("status") != "completed"
        )
        or (
            view["status"] == "WAITING_FOR_HUMAN"
            and assembly.get("status") != "waiting_for_human"
        )
    ):
        return {"status": "UNVERIFIED"}
    return {
        "status": view["status"],
        "feature": feature,
        "receipt": view["state_sha256"],
        "run_sha256": assembly["run_sha256"],
        **({"checkpoint": view["checkpoint"]} if "checkpoint" in view else {}),
    }


class _LiveTransport:
    """Live reads and opt-in policy changes on a token-checked Studio handler."""

    def _allow_live_read(self):
        if (
            not self._has_local_host()
            or not self._has_valid_token()
            or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"
        ):
            self._error(403, "TOKEN_REQUIRED", "Use the local activity tab")
            return False
        return True

    def _serve_reporting(self):
        if not self._allow_live_read():
            return
        self._json(
            200,
            reporting_snapshot(self.studio_root, read=self.path.endswith("/summary")),
        )

    def _serve_ops_health(self) -> None:
        if not self._allow_live_read():
            return
        t0 = _real_monotonic()
        try:
            janitor = self._janitor_payload(self.studio_root)
        except Exception:
            janitor = {"state": "UNAVAILABLE"}
        with _LIVE_SSE_LOCK:
            clients = _LIVE_SSE_CLIENTS
        payload = {
            "schema": "factory.live-ops-health.v1",
            "janitor": janitor,
            **self._ops_metrics(),
            "live_stream": {
                "transport": "sse",
                "active_clients": clients,
                "generation": live_generation(),
            },
            "forbidden_actions": sorted(self._forbidden_actions),
            "assisted": getattr(self, "assistant", None) is not None,
            "query_ms": round((_real_monotonic() - t0) * 1000, 2),
        }
        self._json(200, payload)

    def _stream_frames(self):
        started = last_sent = _real_monotonic()
        last_etag: str | None = None
        last_gen = live_generation()
        stop_event = getattr(self.server, "shutdown_event", None)
        while _real_monotonic() - started < _LIVE_SSE_MAX_SECONDS:
            if stop_event is not None and stop_event.is_set():
                break
            if hasattr(self.server, "last_view"):
                self.server.last_view = _real_monotonic()
            try:
                body, etag = self._shared_snapshot(self.studio_root, context=False)
            except TimeoutError:
                self.wfile.write(b": busy\n\n")
                self.wfile.flush()
                last_gen = wait_for_live_change(last_gen, timeout=0.5)
                continue
            if etag != last_etag:
                self.wfile.write(
                    f"event: frame\nid: {etag.strip(chr(34))}\ndata: ".encode("utf-8")
                    + body
                    + b"\n\n"
                )
                self.wfile.flush()
                last_etag, last_sent = etag, _real_monotonic()
            elif _real_monotonic() - last_sent >= _LIVE_SSE_CONFIRM_SECONDS:
                self.wfile.write(f": unchanged {etag}\n\n".encode("ascii"))
                self.wfile.flush()
                last_sent = _real_monotonic()
            remaining = _LIVE_SSE_MAX_SECONDS - (_real_monotonic() - started)
            if remaining <= 0 or (stop_event is not None and stop_event.is_set()):
                break
            last_gen = wait_for_live_change(last_gen, timeout=min(1.5, remaining))

    def _serve_live_stream(self) -> None:
        """Loopback token-authenticated Server-Sent Events push for instant Brick updates."""
        global _LIVE_SSE_CLIENTS

        if not self._allow_live_read():
            return
        with _LIVE_SSE_LOCK:
            if _LIVE_SSE_CLIENTS >= _LIVE_SSE_MAX_CLIENTS:
                self._error(503, "STREAM_LIMIT", "Too many active live streams")
                return
            _LIVE_SSE_CLIENTS += 1
        try:
            self.close_connection = True
            self.send_response(200)
            for k, v in (
                ("Content-Type", "text/event-stream; charset=utf-8"),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Accel-Buffering", "no"),
                ("Connection", "close"),
                (
                    "Content-Security-Policy",
                    f"default-src 'none'; frame-ancestors {self.frame_ancestors}",
                ),
            ):
                self.send_header(k, v)
            self.end_headers()
            self._stream_frames()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            with _LIVE_SSE_LOCK:
                _LIVE_SSE_CLIENTS = max(0, _LIVE_SSE_CLIENTS - 1)

    def _post_ops(self) -> None:
        set_policy = getattr(self.assistant, "set_policy", None)
        if not callable(set_policy):
            return self._reject_post(405, "READ_ONLY", "Ops controls are unavailable.")
        if not (
            self._has_local_host()
            and self.headers.get_all("Origin") == ["http://" + self.headers["Host"]]
            and self.headers.get_all("Sec-Fetch-Site") == ["same-origin"]
            and "Transfer-Encoding" not in self.headers
            and self._has_valid_token()
        ):
            self._reject_post(403, "REFUSED", "Use the local assisted tab.")
            return
        length = self._content_length()
        if length is None:
            return
        if length <= 0 or length > 1024:
            self._drain_rejected_body(length)
            self._error(413, "BODY_LIMIT", "Ops request body must be 1-1024 bytes")
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._error(400, "INVALID_JSON", "Expected a JSON object")
            return
        if not isinstance(payload, dict) or not payload:
            self._error(400, "INVALID_PAYLOAD", "Expected a non-empty JSON object")
            return
        allowed_keys = {"resolution_mode", "paused", "reset_breaker"}
        unknown = set(payload) - allowed_keys
        if unknown:
            self._error(
                403,
                "FORBIDDEN_FIELD",
                "Only bounded local ops policy fields are accepted.",
            )
            return
        try:
            updated = set_policy(
                resolution_mode=payload.get("resolution_mode"),
                paused=payload.get("paused"),
                reset_breaker=payload.get("reset_breaker", False),
            )
        except ValueError as exc:
            self._error(400, "INVALID_POLICY", str(exc))
            return
        self._json(200, updated)
