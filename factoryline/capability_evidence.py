"""Bind capability claims and collect bounded, file-local scan evidence."""

from __future__ import annotations

from contextvars import ContextVar
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
import multiprocessing
import tokenize
import os
import threading
import hashlib
import io
import json
import sys
import tempfile
import time
from pathlib import Path, PureWindowsPath
from typing import Any

from .runtime_audit_process import run_bounded_command
from . import CodedError, compat_sha, file_sha256

SCHEMA = "factory.capability-evidence-manifest.v1"
MATURITY = frozenset(
    {
        "locally_verified_core",
        "controlled_pilot",
        "reference_pilot",
        "candidate_bound_preflight",
    }
)


class CapabilityEvidenceError(CodedError):
    """A stable refusal for an invalid capability-evidence contract."""


def _file(root: Path, value: object, field: str) -> dict[str, Any]:
    relative = _relative_evidence_file(value, field)
    path = _existing_evidence_file(root, relative, value, field)
    content = _read_evidence_file(path, value, field)
    return {
        "path": relative.as_posix(),
        "sha256": hashlib.sha256(content).hexdigest(),
        "bytes": len(content),
    }


def _relative_evidence_file(value: object, field: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_PATH", f"{field} must be a relative file path"
        )
    relative = Path(value)
    if relative.is_absolute() or PureWindowsPath(value).drive or ".." in relative.parts:
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_PATH", f"{field} must stay inside the workspace"
        )
    return relative


def _existing_evidence_file(
    root: Path, relative: Path, value: object, field: str
) -> Path:
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_PATH", f"{field} escapes the workspace"
        ) from exc
    if not path.is_file():
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_MISSING",
            f"{field} does not name an existing file: {value}",
        )
    return path


def _read_evidence_file(path: Path, value: object, field: str) -> bytes:
    with path.open("rb") as stream:
        content = stream.read(10_000_001)
    if len(content) > 10_000_000:
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_SIZE", f"{field} exceeds 10000000 bytes"
        )
    if not content:
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_HOLLOW", f"{field} is empty: {value}"
        )
    return content


def _argv(value: object, capability_id: str, tests: list[dict[str, Any]]) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(arg, str) and arg for arg in value)
    ):
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_COMMAND",
            f"{capability_id}.verify.argv must be a non-empty string array",
        )
    expected = ["python", "-m", "pytest", "-q", *[item["path"] for item in tests]]
    if any(
        item["path"].startswith("-") or not item["path"].endswith(".py")
        for item in tests
    ):
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_COMMAND",
            "Test paths must be Python files, not pytest options",
        )
    if value != expected:
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_COMMAND",
            f"{capability_id}.verify.argv must run exactly its declared test files through python -m pytest -q",
        )
    return [sys.executable, *value[1:]]


def _claim(workspace: Path, item: object, index: int, seen: set[str]) -> dict[str, Any]:
    capability_id, maturity = _claim_identity_and_maturity(item, index, seen)
    files = _claim_files(workspace, item, capability_id)
    argv, timeout = _claim_verification(item, capability_id, files)
    return {
        "id": capability_id,
        "maturity": maturity,
        **files,
        "verification_declared": True,
        "_argv": argv,
        "_timeout": timeout,
    }


def _claim_identity_and_maturity(
    item: object, index: int, seen: set[str]
) -> tuple[str, str]:
    if not isinstance(item, dict):
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_SCHEMA", f"capabilities[{index}] must be an object"
        )
    capability_id = item.get("id")
    if not isinstance(capability_id, str) or not capability_id or capability_id in seen:
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_ID",
            f"capabilities[{index}].id must be unique and non-empty",
        )
    seen.add(capability_id)
    if not isinstance(item.get("maturity"), str) or item["maturity"] not in MATURITY:
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_MATURITY",
            f"{capability_id}.maturity is not approved",
        )

    return capability_id, item["maturity"]


def _claim_files(
    workspace: Path, item: dict[str, Any], capability_id: str
) -> dict[str, list[dict[str, Any]]]:
    implementation, tests = item.get("implementation"), item.get("tests")
    if (
        not isinstance(implementation, list)
        or not 1 <= len(implementation) <= 64
        or not isinstance(tests, list)
        or not 1 <= len(tests) <= 64
    ):
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_SCHEMA",
            f"{capability_id} requires implementation and tests",
        )
    files = {
        "implementation": [
            _file(workspace, path, f"{capability_id}.implementation")
            for path in implementation
        ],
        "tests": [_file(workspace, path, f"{capability_id}.tests") for path in tests],
    }
    return files


def _claim_verification(
    item: dict[str, Any], capability_id: str, files: dict[str, Any]
) -> tuple[list[str], int]:
    verify = item.get("verify")
    if not isinstance(verify, dict):
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_COMMAND", f"{capability_id}.verify must be an object"
        )
    timeout = verify.get("timeout_seconds")
    if (
        not isinstance(timeout, int)
        or isinstance(timeout, bool)
        or not 1 <= timeout <= 300
    ):
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_TIMEOUT",
            f"{capability_id}.verify.timeout_seconds must be 1..300",
        )
    argv = _argv(verify.get("argv"), capability_id, files["tests"])
    return argv, timeout


def _execute(workspace: Path, claim: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="factory-capability-") as scratch:
        observed = run_bounded_command(
            claim["_argv"], workspace, claim["_timeout"], Path(scratch)
        )
    passed = (
        observed["exit_code"] == 0
        and observed["timed_out"] is False
        and observed["launch_error"] is False
        and observed["output_limit_exceeded"] is False
        and observed["cleanup_confirmed"] is True
    )
    return {
        "id": claim["id"],
        "passed": passed,
        "returncode": observed["exit_code"],
        "duration_ms": round((time.monotonic() - started) * 1000),
        **observed,
    }


def _evidence_unchanged(workspace: Path, claim: dict[str, Any]) -> bool:
    try:
        return all(
            _file(workspace, item["path"], claim["id"])["sha256"] == item["sha256"]
            for group in ("implementation", "tests")
            for item in claim[group]
        )
    except (OSError, CapabilityEvidenceError):
        return False


def _manifest(workspace: Path, source: dict[str, Any]) -> dict[str, Any]:
    try:
        data = (workspace / source["path"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != source["sha256"]:
            raise CapabilityEvidenceError(
                "E_CAPABILITY_EVIDENCE_CHANGED", "Manifest changed before validation"
            )
        raw = json.loads(data.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_SCHEMA", "manifest is not valid UTF-8 JSON"
        ) from exc
    if (
        not isinstance(raw, dict)
        or raw.get("schema") != SCHEMA
        or not isinstance(raw.get("capabilities"), list)
        or not 1 <= len(raw["capabilities"]) <= 64
    ):
        raise CapabilityEvidenceError(
            "E_CAPABILITY_EVIDENCE_SCHEMA",
            f"manifest must use {SCHEMA} with non-empty capabilities",
        )
    return raw


def _report(
    source: dict[str, Any],
    claims: list[dict[str, Any]],
    executions: list[dict[str, Any]],
    execute: bool,
) -> dict[str, Any]:
    passed = bool(execute and executions and all(item["passed"] for item in executions))
    marker = (
        "CAPABILITY_EVIDENCE_VERIFIED"
        if passed
        else ("CAPABILITY_EVIDENCE_BLOCKED" if execute else "CAPABILITY_EVIDENCE_BOUND")
    )
    public_claims = [
        {key: value for key, value in claim.items() if not key.startswith("_")}
        for claim in claims
    ]
    findings = [
        {"code": "E_CAPABILITY_EVIDENCE_CHECK_FAILED", "id": item["id"]}
        for item in executions
        if not item["passed"]
    ]
    return {
        "schema": "factory.capability-evidence-audit.v1",
        "marker": marker,
        "ok": passed if execute else True,
        "executed": execute,
        "execution_count": len(executions),
        "manifest": source,
        "claims": public_claims,
        "executions": executions,
        "findings": findings,
        "authority": {
            "source_change": False,
            "approval": False,
            "publication": False,
            "deployment": False,
            "credential_access": False,
        },
        "claim_boundary": "Structural binding and local test execution are not independent battle-testing, production proof, certification, or customer validation. Execution runs reviewed repository code as the caller, not in a sandbox.",
    }


def audit_capability_evidence(
    root: Path, manifest_path: Path, *, execute: bool = False
) -> dict[str, Any]:
    """Validate claim bindings and optionally run their declared local checks."""
    workspace = Path(root).resolve()
    source = _file(workspace, str(manifest_path), "manifest")
    raw = _manifest(workspace, source)
    seen: set[str] = set()
    claims = [
        _claim(workspace, item, index, seen)
        for index, item in enumerate(raw["capabilities"])
    ]
    executions = [_execute(workspace, claim) for claim in claims] if execute else []
    source_unchanged = (
        _file(workspace, source["path"], "manifest")["sha256"] == source["sha256"]
    )
    for claim, execution in zip(claims, executions):
        if not source_unchanged or not _evidence_unchanged(workspace, claim):
            execution.update(passed=False, evidence_changed=True)
    return _report(source, claims, executions, execute)


# Observed sessions are evidence. Reading one requires no execution runtime.
SESSION_RECEIPT_SCHEMA = "factory.observed-session.v1"


class SessionRecorderError(CodedError):
    pass


def session_relative(root: Path, path: Path, field: str) -> tuple[Path, str]:
    """Resolve an observed file and reject paths outside the session workspace."""
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(root).as_posix()
    except ValueError as exc:
        raise SessionRecorderError(
            "SESSION_PATH_OUT_OF_SCOPE", f"{field} must stay inside the workspace"
        ) from exc
    return resolved, relative


def load_session_input(
    root: Path, path: Path, field: str
) -> tuple[dict[str, Any], Path, str]:
    """Read an object once and return both its absolute and workspace-relative paths."""
    value, resolved, relative, _ = _session_document(root, path, field)
    return value, resolved, relative


def _session_document(root: Path, path: Path, field: str):
    resolved, relative = session_relative(root, path, field)
    try:
        raw = resolved.read_bytes()
        value = json.loads(raw.decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SessionRecorderError(
            "SESSION_INPUT_UNREADABLE", f"cannot read {field}: {relative}"
        ) from exc
    if not isinstance(value, dict):
        raise SessionRecorderError(
            "SESSION_INPUT_INVALID", f"{field} must be a JSON object"
        )
    return value, resolved, relative, raw


def inside_session_scope(path: str, scopes: list[str]) -> bool:
    """Match the full path or a descendant of a declared session directory."""
    return any(
        scope == "." or path == scope or path.startswith(scope.rstrip("/") + "/")
        for scope in scopes
    )


def verify_session_receipt(root: Path, receipt_path: Path) -> dict[str, Any]:
    """Verify the receipt digest and its bound result and validation files."""
    verification, _, _ = session_evidence(root, receipt_path)
    return verification


def session_evidence(root: Path, receipt_path: Path):
    """Verify and bind a single read so the projected facts cannot drift."""
    workspace = Path(root).resolve()
    value, _, relative, raw = _session_document(
        workspace, receipt_path, "session receipt"
    )
    return (
        _verify_session(workspace, value, relative),
        value,
        hashlib.sha256(raw).hexdigest(),
    )


def _verify_session(workspace: Path, value: dict, relative: str) -> dict:
    digest = value.get("session_sha256")
    core = {key: item for key, item in value.items() if key != "session_sha256"}
    if value.get("schema") != SESSION_RECEIPT_SCHEMA or digest != compat_sha(core):
        return {
            "schema": SESSION_RECEIPT_SCHEMA,
            "marker": "OBSERVED_SESSION_INVALID",
            "ok": False,
            "path": relative,
        }
    for name in ("result", "verification"):
        binding = value.get(name)
        if (
            not isinstance(binding, dict)
            or set(binding) != {"path", "sha256"}
            or not isinstance(binding["path"], str)
        ):
            return {
                "schema": SESSION_RECEIPT_SCHEMA,
                "marker": "OBSERVED_SESSION_INVALID",
                "ok": False,
                "path": relative,
            }
        bound, _ = session_relative(workspace, workspace / binding["path"], name)
        if not bound.is_file() or file_sha256(bound) != binding["sha256"]:
            return {
                "schema": SESSION_RECEIPT_SCHEMA,
                "marker": "OBSERVED_SESSION_STALE",
                "ok": False,
                "path": relative,
                "reason": name,
            }
    return {
        "schema": SESSION_RECEIPT_SCHEMA,
        "marker": "OBSERVED_SESSION_VERIFIED",
        "ok": True,
        "path": relative,
        "session_sha256": digest,
        "passed": value.get("passed"),
    }


# Only file-local sensors cross this boundary. No worker receives the project
# model, or the authority to report that a file or a workspace passed.
_LOCAL_SENSORS = ContextVar("scan_local_sensors", default=None)
_SENSOR_BATCH_BYTES = 256 * 1024
_SENSOR_RESULT_BYTES = 4 * 1024 * 1024


def _sensor_slots(profile, count, reserved, cap, model_workers=0):
    """One CPU for the parent. Allow 192 MiB per bounded single-file child."""
    free = profile["worker_budget_mib"] - profile["reserved_mib"]
    # Leave the captured project and any whole-model worker their own budget.
    memory = max(0, free - reserved * (1 + model_workers)) // 192
    cpu = max(0, profile["effective_cpus"] - 1)
    if (busy := profile.get("busy_percent")) is not None:
        cpu = min(cpu, max(0, (100 - busy) * profile["effective_cpus"] // 100))
    tasks = profile.get("task_slots")
    if tasks is not None:
        cpu = min(cpu, max(0, tasks - 4))
    if profile.get("override") is not None:
        cap = min(cap, profile["override"])
    available = min(8, cpu, cap) - model_workers
    return max(0, min(count // 16, available, memory))


def _sensor_tag(digest):
    # The callable resolves its own process's ruleset, never a supplied tag.
    return digest("local-python-v1", [])


def _local_sensor_batch(batch, prompts, ffi, digest):
    """Run just the local Python checks, without retaining a second worker LRU."""
    rows = []
    remaining = _SENSOR_BATCH_BYTES
    for relative, raw in batch:
        try:
            codec, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            text = raw.decode(codec)
            hits = prompts(text, relative)
            if len(hits) > 512:
                continue
            hits.extend(ffi(text, relative))
            if len(hits) > 512:
                continue
            payload = json.dumps(hits, separators=(",", ":")).encode()
            size = len(payload) + len(relative.encode()) + 32
            if size <= remaining:
                rows.append((relative, hashlib.sha256(text.encode()).digest(), payload))
                remaining -= size
        except (SyntaxError, LookupError, RecursionError, UnicodeError, ValueError):
            continue
    return os.getpid(), _sensor_tag(digest), rows


def _sensor_batches(root, files):
    batch, used = [], 0
    for path, raw in sorted(files.items(), key=lambda kv: -len(kv[1])):
        if not 0 < len(raw) <= 1024 * 1024:
            continue
        if batch and (used + len(raw) > 512 * 1024 or len(batch) == 12):
            yield batch
            batch, used = [], 0
        batch.append((path.relative_to(root).as_posix(), raw))
        used += len(raw)
    if batch:
        yield batch


class _SensorWindow:
    """A single producer retains only bounded, completed per-file payloads."""

    def __init__(self, pool, slots, deadline, stop_workers):
        self.pool, self.slots = pool, slots
        self.deadline, self.stop_workers = deadline, stop_workers
        self.cancel = threading.Event()
        self.stopping = False
        self.lock = threading.Lock()
        self.ready, self.used = {}, set()
        self.remaining = _SENSOR_RESULT_BYTES

    def retain(self, result):
        pid, version, batch = result
        with self.lock:
            for name, sha, payload in batch:
                size = len(payload) + len(name.encode()) + 32
                if size > self.remaining or len(self.ready) >= 4096:
                    self.remaining = 0
                    return
                self.remaining -= size
                self.ready[name] = pid, version, sha, payload

    def run(self, batches, checks):
        pending = set()
        try:
            while not self.cancel.is_set() and time.monotonic() < self.deadline:
                while self.remaining and len(pending) < self.slots:
                    batch = next(batches, None)
                    if not batch or self.cancel.is_set():
                        break
                    pending.add(self.pool.submit(_local_sensor_batch, batch, *checks))
                if not pending:
                    break
                done, pending = wait(pending, timeout=0.05, return_when=FIRST_COMPLETED)
                for task in done:
                    self.retain(task.result())
        except Exception:  # noqa: BLE001 - abandon speculation on worker failure
            pass
        finally:
            self.retire(pending)

    def stop_once(self):
        # Scope exit may race the coordinator while it is already stopping.
        with self.lock:
            if self.stopping:
                return
            self.stopping = True
        self.stop_workers(self.pool)

    def retire(self, pending):
        for task in pending:
            task.cancel()
        if any(not task.done() for task in pending):
            self.stop_once()
        self.pool.shutdown(wait=False, cancel_futures=True)


def _finish_sensors(window, thread, token, stats):
    try:
        window.cancel.set()
        if thread.ident is not None:
            thread.join(timeout=0.25)
            if thread.is_alive():
                window.stop_once()
        else:
            window.retire(())
        stats["sensor_processes"] = len(window.used)
    finally:
        _LOCAL_SENSORS.reset(token)


def _local_sensor_slots(files, stats, budget):
    if len(files) < 64 or not all(type(raw) is bytes for raw in files.values()):
        return 0
    if budget.spawn_pool_failure() or multiprocessing.current_process().daemon:
        return 0
    size = sum(map(len, files.values()))
    if not 1024 * 1024 <= size <= 32 * 1024 * 1024:
        return 0
    reserved = max(512, (size + 16383) // 16384)
    limit = budget._positive_env_int("FACTORY_SCAN_WORKERS") or 8
    capacity = getattr(budget._SPAWN_POOL, "_max_workers", 0)
    if stats.get("worker_prefetch") in ("pending", "ready"):
        capacity = max(capacity, 1)
    return _sensor_slots(
        budget.cpu_kernel_profile(), len(files), reserved, limit, capacity
    )


def prepare_local_sensors(root, files, stats, owner, sensors):
    """Overlap a bounded file-local pass with the parent's cross-file work."""
    budget, stack = owner.worker_state.budget, owner._MODEL_TASKS.get()
    if not stack or not stats or _LOCAL_SENSORS.get() is not None:
        return
    deadline = stats.get("_scan_deadline") or 0
    if deadline - budget.monotonic() < 30:
        return
    try:
        slots = _local_sensor_slots(files, stats, budget)
        if slots < 2:
            return
        checks = (
            sensors.scan_prompt_injection_and_bidi,
            sensors.scan_python_ast_ffi,
            sensors._cache_entry_digest,
        )
        stop = owner._ScanDrainTimeout().stop_workers
        pool = ProcessPoolExecutor(
            slots, mp_context=multiprocessing.get_context("spawn")
        )
        window = _SensorWindow(pool, slots, deadline, stop)
        thread = threading.Thread(
            target=window.run, args=(_sensor_batches(root, files), checks), daemon=True
        )
        token = _LOCAL_SENSORS.set(window)
        stack.callback(_finish_sensors, window, thread, token, stats)
        thread.start()
        stats["sensor_slots"] = slots
        budget.scan_progress(phase=f"Python local sensors ({slots} processes)")
    except (RuntimeError, OSError, ValueError):
        return


def _take_sensor_rows(state, relative, text, sensors):
    with state.lock:
        result = state.ready.pop(relative, None)
    if result is None:
        return None
    try:
        pid, version, sha, payload = result
        if version != _sensor_tag(sensors._cache_entry_digest):
            return None
        if sha != hashlib.sha256(text.encode()).digest():
            return None
        rows = json.loads(payload)
        if isinstance(rows, list) and all(
            sensors._valid_cached_finding(r, relative) for r in rows
        ):
            state.used.add(pid)
            return rows
    except Exception:  # noqa: BLE001 - an optional worker cannot replace a check
        pass
    return None


def local_sensor_findings(path, relative, tree, text, sensors):
    """Reuse validated findings for these exact bytes or scan the source locally."""
    state = _LOCAL_SENSORS.get()
    if state is not None and text is not None:
        rows = _take_sensor_rows(state, relative, text, sensors)
        if rows is not None:
            return sensors._enterprise_rows(relative, rows)
    return sensors.enterprise_security_findings(path, relative, tree, text)
