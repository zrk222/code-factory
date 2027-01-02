"""Signed lane policy, execution identity and receipt decision invariants."""

from __future__ import annotations

import ast
from contextlib import closing, contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import threading
import time
from typing import Any

from . import __version__, update_check as probes
from .runtime_audit_common import (
    RuntimeAuditError,
    read_stable_json,
    exact_keys,
    require_bool,
    require_digest,
    require_int,
    require_number,
    require_str,
    require_unique_strings,
)

ENGINES = {
    "stateful_invariant": {"hypothesis", "approved_state_machine"},
    "tenant_isolation": {"runtime_http_matrix"},
    "failure_recovery": {"toxiproxy", "approved_fault_runner"},
    "consumer_compatibility": {"pact_verifier", "approved_schema_validator"},
    "migration_integrity": {"database_rehearsal", "flyway"},
    "performance_regression": {"k6", "approved_load_runner"},
}
LANES = tuple(ENGINES)


def records(
    value: object, field: str, required: set[str], maximum: int = 256
) -> list[dict[str, Any]]:
    """Validate bounded policy records with exact fields and unique stable identifiers."""
    if not isinstance(value, list) or not 1 <= len(value) <= maximum:
        raise RuntimeAuditError("E_POLICY", f"{field} requires 1..{maximum} records")
    seen: set[str] = set()
    for record in value:
        exact_keys(record, required)
        record_id = require_str(record.get("id"), f"{field}.id")
        if record_id in seen:
            raise RuntimeAuditError("E_DUPLICATE_ID", f"{field}: {record_id}")
        seen.add(record_id)
    return value


def validate_lane_policy(kind: str, config: dict[str, Any]) -> None:
    """Validate one signed lane policy before any audit command receives execution authority."""
    validators = {
        "stateful_invariant": _stateful,
        "tenant_isolation": _tenant,
        "failure_recovery": _recovery,
        "consumer_compatibility": _compatibility,
        "migration_integrity": _migration,
        "performance_regression": _performance,
    }
    if kind not in validators:
        raise RuntimeAuditError("E_LANES", "unknown audit lane")
    validators[kind](config)


def _stateful(config: dict[str, Any]) -> None:
    exact_keys(
        config, {"invariant_ids", "required_actions", "min_examples", "min_actions"}
    )
    for key in ("invariant_ids", "required_actions"):
        require_unique_strings(config[key], key, minimum=1, maximum=128)
    require_int(config["min_examples"], "min_examples", minimum=2, maximum=1000)
    require_int(config["min_actions"], "min_actions", minimum=2, maximum=200)


def _tenant(config: dict[str, Any]) -> None:
    exact_keys(config, {"forbidden_fields", "denial_statuses", "surfaces"})
    require_unique_strings(
        config["forbidden_fields"], "forbidden_fields", minimum=1, maximum=128
    )
    statuses = config["denial_statuses"]
    if (
        not isinstance(statuses, list)
        or not statuses
        or any(type(s) is not int or s not in {401, 403, 404} for s in statuses)
        or len(set(statuses)) != len(statuses)
    ):
        raise RuntimeAuditError(
            "E_POLICY", "denial_statuses must be distinct 401, 403 or 404 values"
        )
    categories = {
        "api",
        "cache",
        "session",
        "export",
        "storage",
        "queue",
        "background_job",
    }
    # Every surface requires 12 observations (4 relations x 3 phases), so 21
    # surfaces is the largest complete matrix that fits the 256-case artifact cap.
    for item in records(
        config["surfaces"],
        "surfaces",
        {
            "id",
            "category",
            "operation",
            "resource",
            "owner_data_sha256",
            "owner_required_fields",
        },
        21,
    ):
        if item["category"] not in categories:
            raise RuntimeAuditError("E_POLICY", "unsupported tenant surface category")
        require_str(item["operation"], "operation", maximum=80)
        require_str(item["resource"], "resource", maximum=512)
        require_digest(item["owner_data_sha256"], "owner_data_sha256")
        require_unique_strings(
            item["owner_required_fields"],
            "owner_required_fields",
            minimum=1,
            maximum=128,
        )


def _recovery(config: dict[str, Any]) -> None:
    bounds = {
        "min_concurrency": 64,
        "min_interleavings": 128,
        "max_attempts_per_key": 64,
    }
    exact_keys(config, {"fault_modes", "postconditions", *bounds})
    require_unique_strings(config["fault_modes"], "fault_modes", minimum=1, maximum=32)
    for key, maximum in bounds.items():
        require_int(config[key], key, minimum=2, maximum=maximum)
    for item in records(
        config["postconditions"],
        "postconditions",
        {"id", "metric", "operator", "value"},
        128,
    ):
        require_str(item["metric"], "metric")
        if item["operator"] not in {"eq", "lte", "gte"}:
            raise RuntimeAuditError("E_POLICY", "unknown postcondition operator")
        require_number(item["value"], "value")


def _compatibility(config: dict[str, Any]) -> None:
    provider = ("provider_version", "provider_branch", "environment")
    exact_keys(config, {*provider, "interactions", "deployment_matrix_required"})
    for key in provider:
        require_str(config[key], key)
    for item in records(
        config["interactions"],
        "interactions",
        {"id", "consumer_id", "consumer_version", "expected_sha256"},
    ):
        require_str(item["consumer_id"], "consumer_id")
        require_str(item["consumer_version"], "consumer_version")
        require_digest(item["expected_sha256"], "expected_sha256")
    require_bool(config["deployment_matrix_required"], "deployment_matrix_required")


def _migration(config: dict[str, Any]) -> None:
    digests = ("before_schema_sha256", "expected_after_schema_sha256")
    exact_keys(
        config,
        {
            *digests,
            "invariants",
            "tables",
            "recovery_strategy",
            "required_catalog_objects",
            "max_lock_wait_seconds",
        },
    )
    for key in digests:
        require_digest(config[key], key)
    for item in records(config["invariants"], "invariants", {"id", "expected_sha256"}):
        require_digest(item["expected_sha256"], "expected_sha256")
    for item in records(config["tables"], "tables", {"id", "before", "after"}):
        require_int(item["before"], "before", minimum=0, maximum=10**12)
        require_int(item["after"], "after", minimum=0, maximum=10**12)
    if config["recovery_strategy"] not in {"rollback", "forward_fix"}:
        raise RuntimeAuditError("E_POLICY", "unknown recovery strategy")
    key = "required_catalog_objects"
    require_unique_strings(config[key], key, minimum=1, maximum=256)
    require_number(config["max_lock_wait_seconds"], "max_lock_wait_seconds")


def _performance(config: dict[str, Any]) -> None:
    exact_keys(
        config,
        {
            "workload_sha256",
            "environment_sha256",
            "thresholds",
            "resource_metrics",
            "minimum_resource_samples",
            "max_retained_growth_ratio",
            "max_loadgen_cpu_pct",
            "max_loadgen_memory_pct",
            "max_dropped_iterations",
            "min_soak_seconds",
            "min_cooldown_seconds",
            "leak_engine",
        },
    )
    require_digest(config["workload_sha256"], "workload_sha256")
    require_digest(config["environment_sha256"], "environment_sha256")
    for item in records(
        config["thresholds"],
        "thresholds",
        {"id", "metric", "mode", "operator", "value", "origin"},
        128,
    ):
        require_str(item["metric"], "metric")
        if (
            item["mode"] not in {"absolute", "ratio"}
            or item["operator"] not in {"lte", "gte", "eq"}
            or item["origin"]
            not in {
                "human_confirmed",
                "trusted_source",
                "observed_production",
                "agent_proposed",
            }
        ):
            raise RuntimeAuditError(
                "E_POLICY", "unknown threshold mode/operator/provenance"
            )
        require_number(item["value"], "value")
    require_unique_strings(
        config["resource_metrics"], "resource_metrics", minimum=1, maximum=16
    )
    key = "minimum_resource_samples"
    require_int(config[key], key, minimum=3, maximum=10000)
    require_number(config["max_retained_growth_ratio"], "max_retained_growth_ratio")
    for key in ("max_loadgen_cpu_pct", "max_loadgen_memory_pct"):
        if require_number(config[key], key) > 100:
            raise RuntimeAuditError("E_POLICY", "percentage exceeds 100")
    key = "max_dropped_iterations"
    require_int(config[key], key, minimum=0, maximum=1000000)
    for key in ("min_soak_seconds", "min_cooldown_seconds"):
        require_int(config[key], key, minimum=1, maximum=86400)
    if config["leak_engine"] not in {
        "leak_sanitizer",
        "valgrind_memcheck",
        "dotnet_counters",
        "jvm_profiler",
        "node_heap",
        "runtime_metrics",
        "python_tracemalloc",
    }:
        raise RuntimeAuditError("E_POLICY", "unknown leak engine")


def _expected_lanes(plan):
    lanes = plan["lanes"]
    expected = {lane["id"]: lane["kind"] for lane in lanes}
    if (
        len(lanes) != len(LANES)
        or len(expected) != len(LANES)
        or sorted(expected.values()) != sorted(LANES)
    ):
        raise RuntimeAuditError(
            "E_AUDIT_LANE_SET", "exactly one signed lane of each kind required"
        )
    return expected


def index_executions(plan, executions):
    """Reject ambiguous execution collections rather than silently overwriting evidence."""
    expected = _expected_lanes(plan)
    entries = executions.get("executions", [])
    if not isinstance(entries, list) or len(entries) > len(LANES):
        raise RuntimeAuditError(
            "E_AUDIT_EXECUTION_SET", "bounded execution list required"
        )
    result = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            raise RuntimeAuditError(
                "E_AUDIT_EXECUTION_SET", "execution identity required"
            )
        key = entry["id"]
        if key in result or key not in expected or entry.get("kind") != expected[key]:
            raise RuntimeAuditError(
                "E_AUDIT_EXECUTION_SET",
                "duplicate, unknown or mismatched execution identity",
            )
        result[key] = entry
    return result


def repair_guidance(result, lane):
    """Separate evidence repair from application repair without granting execution authority."""
    evidence_problem = (
        result["state"] == "INCOMPLETE" or result["finding"] == "HOLLOW_RUNTIME_AUDIT"
    )
    return {
        "action_summary": "Repair audit evidence before judging the application."
        if evidence_problem
        else "Review the observed application behavior against the signed obligation.",
        "repair_target": "audit_evidence"
        if evidence_problem
        else "application_behavior",
        "required": result["state"] != "PASS",
        "authority": "none",
        "target_argv": list(lane["target_argv"]),
        "negative_argv": list(lane["known_bad_argv"]),
        "expected_negative_code": lane["expected_negative_code"],
        "acceptance": "Target must pass and known-bad control must trigger the unchanged signed expected finding.",
        "execution_boundary": "Suggestions only; replay requires the verified plan and supervised runner.",
    }


def validate_receipt_decision(receipt):
    """Reject false readiness even when a local author recomputes the self-hash."""
    lanes = receipt.get("lanes")
    if not isinstance(lanes, list) or len(lanes) != len(LANES):
        raise RuntimeAuditError("E_RECEIPT_LANES", "complete six-lane receipt required")
    _validate_receipt_lanes(lanes)
    if (
        receipt.get("authority") != "none"
        or receipt.get("release_approval") is not False
    ):
        raise RuntimeAuditError(
            "E_RECEIPT_AUTHORITY", "runtime audit cannot authorize release"
        )
    boundary = receipt.get("runtime_boundary")
    boundary_blocked = isinstance(boundary, dict) and boundary.get("state") == "BLOCKED"
    expected = (
        "READY_FOR_HUMAN_REVIEW"
        if all(lane["state"] == "PASS" for lane in lanes) and not boundary_blocked
        else "BLOCKED"
    )
    if receipt.get("decision") != expected:
        raise RuntimeAuditError(
            "E_RECEIPT_DECISION", "decision contradicts lane results"
        )


def _validate_receipt_lanes(lanes):
    ids, kinds = set(), set()
    for lane in lanes:
        if not isinstance(lane, dict):
            raise RuntimeAuditError("E_RECEIPT_LANES", "lane object required")
        identity, kind = lane.get("id"), lane.get("lane")
        if not isinstance(identity, str) or not identity.strip() or identity in ids:
            raise RuntimeAuditError(
                "E_RECEIPT_LANES", "distinct nonempty lane identities required"
            )
        if not isinstance(kind, str) or kind not in LANES or kind in kinds:
            raise RuntimeAuditError(
                "E_RECEIPT_LANES", "distinct recognized lane kinds required"
            )
        if lane.get("state") not in ("PASS", "FAIL", "INCOMPLETE"):
            raise RuntimeAuditError("E_RECEIPT_LANES", "recognized lane state required")
        ids.add(identity)
        kinds.add(kind)


def structured_text_shape(text: str) -> tuple[str, int] | None:
    """Recognize Python modules and titled prose only after named formats decline."""
    if len(text) > 65536:
        return None
    imports = re.search(r"^(?:from |import )", text, re.M)
    if imports and re.search(r"^(?:async )?def ", text, re.M):
        return _python_text_shape(text)
    return _titled_prose_shape(text)


def _titled_prose_shape(text: str) -> tuple[str, int] | None:
    lines = text.splitlines()
    title = r"[^\W\d_][\w -]{0,79}"
    if len(lines) < 3 or lines[1].strip() or not re.fullmatch(title, lines[0]):
        return None
    body = [line.strip() for line in lines[2:] if line.strip()]
    if not body or not body[-1].endswith((".", "!", "?")):
        return None
    if not all(
        line[0].isalpha() and re.fullmatch(r"[\w ,.!?;:'’() -]+", line) for line in body
    ):
        return None
    return "titled_prose", len(body) + 1


def _python_text_shape(text: str) -> tuple[str, int] | None:
    try:
        module = ast.parse(text)
        # The parser accepts some invalid scopes, including a module-level return.
        compile(module, "<policy text>", "exec", dont_inherit=True)
    except SyntaxError as exc:
        error = ValueError("invalid Python source")
        vars(error)["lineno"] = exc.lineno
        raise error from None
    kinds = {type(node) for node in module.body}
    imports = kinds & {ast.Import, ast.ImportFrom}
    functions = kinds & {ast.FunctionDef, ast.AsyncFunctionDef}
    return ("python_source_text", len(module.body)) if imports and functions else None


class DoctorHookRegistry:
    """Dispatch only explicitly registered local callbacks, never shell strings."""

    def __init__(self):
        self._subscribers = {}

    def on(self, event, callback):
        """Subscribe a trusted in-process handler to a Doctor event."""
        if not callable(callback):
            raise TypeError("Expected a callback")
        self._subscribers.setdefault(event, []).append(callback)

    def emit(self, event, payload):
        """Isolate handler errors and prevent callbacks from rewriting evidence."""
        failed = 0
        for callback in self._subscribers.get(event, ()):
            try:
                callback(event, json.loads(json.dumps(payload)))
            except Exception:
                failed += 1
        return failed


def _decision(checks, strict):
    statuses = {c["status"] for c in checks}
    if "fail" in statuses:
        return 2, "blocked"
    if "transient" in statuses:
        return 3, "transient"
    if "warn" in statuses:
        return int(strict), "degraded"
    return 0, "ready"


def _events(checks, status):
    events = set()
    if status != "ready":
        events.add("on_blocker" if status == "blocked" else "on_" + status)
    for item in checks:
        name, state, data = item["probe_id"], item["status"], item.get("details", {})
        if state in {"warn", "fail", "transient"}:
            events.add(f"on_{name}_{state}")
        if name == "scan_survivability" and data.get("recommended_partitions", 1) > 1:
            events.add("on_resource_pressure")
        if name == "factory_hygiene" and state == "fail":
            events.add("on_telemetry_anomaly")
        if name == "token_meter" and data.get("state") in {"unavailable", "stale"}:
            events.add("on_meter_unavailable")
    return sorted(events)


def _meter_age():
    app = os.getenv("FACTORY_LIVE_APP")
    if not app:
        return None
    path = Path.home() / ".factoryline" / "usage-v1.sqlite3"
    try:
        probes._local_stat(path.parent)
        probes._local_stat(path)
        if probes._database_busy(path):
            return None
        with closing(
            sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=0)
        ) as conn:
            conn.execute("PRAGMA trusted_schema=OFF")
            if not {"session", "at_ms"} <= {
                row[1] for row in conn.execute("PRAGMA table_info(brief_latest)")
            }:
                return None
            key = hashlib.sha256(app.encode()).hexdigest()
            row = conn.execute(
                "SELECT at_ms FROM brief_latest WHERE session=?", (key,)
            ).fetchone()
        return max(0, int(time.time() - row[0] / 1000)) if row else None
    except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError):
        return None


def _meter_input():
    try:
        folder = os.getenv("TIKTOKEN_CACHE_DIR", os.getenv("DATA_GYM_CACHE_DIR"))
        if folder == "" or importlib.util.find_spec("tiktoken") is None:
            return False
        base = next(_meter_caches()) if folder is None else Path(folder)
        if not base.is_absolute() or base.as_posix().startswith("//"):
            return False
        probes._local_stat(base)
        from .telemetry import _RANK_FILE, _RANK_HASH

        path = base / _RANK_FILE
        if probes._local_stat(path).st_size != 3613922:
            return False
        with path.open("rb") as fh:
            return hashlib.sha256(fh.read(3613923)).hexdigest() == _RANK_HASH
    except (OSError, ValueError, ImportError):
        return False


def _meter():
    info = "token_meter", "info"
    if os.getenv("FACTORY_AUTO_USAGE", "").lower() in {"off", "0", "false"}:
        return probes._probe(*info, "Local usage disabled", {"state": "disabled"})
    if not _meter_input():
        return probes._probe(
            *info,
            "Token estimate unavailable. Report sizes only.",
            {"state": "unavailable"},
            "Check the optional tiktoken package and its verified offline o200k_base ranks.",
        )
    age = _meter_age()
    details = dict(state="available", last_brief_seconds_ago=age)
    if age is None or age < 900:
        return probes._probe(*info, "Offline tokenizer inputs verified.", details)
    details["state"] = "stale"
    return probes._probe(
        *info,
        "No recent Live brief. Idle time is possible.",
        details,
        "Run a wrapped check to refresh the sample. Repeated reports do not add savings.",
    )


def _stat_key(path):
    try:
        info = path.lstat()
        return info.st_ino, info.st_size, info.st_mtime_ns, info.st_mode
    except OSError:
        return None


def _git_identity(root):
    git = root / ".git"
    try:
        if not git.is_dir() and probes._local_stat(git).st_size < 4096:
            pointer = git.read_text(encoding="utf8").strip()
            if pointer.startswith("gitdir: "):
                git = root / pointer[8:]
        head = git / "HEAD"
        state = [_stat_key(git / name) for name in ("HEAD", "index", "packed-refs")]
        if probes._local_stat(head).st_size < 1024:
            ref = head.read_text(encoding="utf8").strip()
            if ref.startswith("ref: refs/") and ".." not in ref:
                state.append(_stat_key(git / ref[5:]))
        return state
    except (OSError, ValueError):
        return None


def _cache_key(root, version):
    paths = [root / ".factory" / "doctor_hooks.json", Path(sys.executable)]
    variables = (
        "PATH VIRTUAL_ENV FACTORY_SCAN_WORKERS PYTHONPATH NODE_PATH FACTORY_AUTO_USAGE "
        "FACTORY_JANITOR_PUBLIC_KEY TIKTOKEN_CACHE_DIR DATA_GYM_CACHE_DIR"
    ).split()
    env = [os.environ.get(name) for name in variables]
    facts = (
        str(root),
        version,
        sys.version,
        str(sys.executable),
        env,
        _git_identity(root),
        probes._effective_ram_mib(),
        [_stat_key(p) for p in paths],
    )
    return hashlib.sha256(repr(facts).encode()).hexdigest()


def _cache_location(root):
    key = hashlib.sha256(os.fsencode(root)).hexdigest()[:24]
    return probes.user_cache_path().with_name(f"doctor-{key}.json")


def _cached_advice(path, key, ttl):
    try:
        if probes._local_stat(path).st_size > 32768:
            return None
        data = json.loads(path.read_bytes())
        if data["key"] != key or not 0 <= time.time() - data["time"] < ttl:
            return None
        rows = data["rows"]
        if [c["probe_id"] for c in rows] != ["scan_survivability", "runner_and_lanes"]:
            return None
        if all(_valid_advice(c) for c in rows):
            return rows
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        pass
    return None


def _valid_advice(row):
    return (
        row["status"] in ("ok", "info", "warn")
        and isinstance(row["details"], dict)
        and type(row["details"].get("recommended_partitions", 1)) is int
        and isinstance(row["summary"], str)
        and isinstance(row["remediation"], str)
    )


def _cache_parent(path):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    return probes._local_root(path.parent)


def _cache_bytes(path, data):
    try:
        with tempfile.NamedTemporaryFile(dir=_cache_parent(path), delete=False) as f:
            f.write(data)
        try:
            # Windows file write times can lead the wall clock used by IDE hooks.
            os.utime(f.name, ns=(time.time_ns(),) * 2)
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)
    except (OSError, ValueError):
        pass


def _advice(root, version, ttl):
    if not ttl or not 0 < ttl <= 300:
        return [
            probes.probe_scan_survivability(root),
            probes.probe_test_runner_and_lanes(root),
        ], False
    path, key = _cache_location(root), _cache_key(root, version)
    rows = _cached_advice(path, key, ttl)
    if rows is not None:
        return rows, True
    rows, _ = _advice(root, version, 0)
    _cache_bytes(path, json.dumps(dict(key=key, time=time.time(), rows=rows)).encode())
    return rows, False


def _meter_caches():
    from .telemetry import meter_cache_paths

    return meter_cache_paths(sys.platform, os.environ)


def _repair_meter():
    var = "TIKTOKEN_CACHE_DIR"
    if {var, "DATA_GYM_CACHE_DIR"} & os.environ.keys():
        return False
    if os.getenv("FACTORY_AUTO_USAGE", "").lower() in {"off", "0", "false"}:
        return False
    verified = False
    try:
        for folder in _meter_caches():
            os.environ[var] = str(folder)
            if verified := _meter_input():
                return True
    except (OSError, RuntimeError, ValueError):
        pass
    finally:
        if not verified:
            os.environ.pop(var, None)
    return False


_REPAIRS = {
    "on_resource_pressure": "limit_workers",
    "on_meter_unavailable": "restore_meter",
}


def _repair_names(root, event):
    action = _REPAIRS.get(event)
    path = root / ".factory" / "doctor_hooks.json"
    try:
        if not action or probes._local_stat(path).st_size > 8192:
            return None
        config = json.loads(path.read_bytes())
        if isinstance(config, dict) and config.get(event) == [action]:
            return action
    except FileNotFoundError:
        return action
    except (OSError, ValueError):
        return None


def _repair_inputs(action):
    if action == "limit_workers":
        return os.getenv("FACTORY_SCAN_WORKERS")
    from .telemetry import _RANK_FILE

    cached = [
        (str(p), _stat_key(p / _RANK_FILE))
        for p in _meter_caches()
        if p.is_absolute() and not p.as_posix().startswith("//")
    ]
    return cached, importlib.util.find_spec("tiktoken") is not None


def _repair_observation(root, action, checks):
    probe = "token_meter" if action == "restore_meter" else "scan_survivability"
    prior = next((c for c in checks if c["probe_id"] == probe), None)
    if not prior or not _safe_repairs(checks):
        return None
    facts = prior["details"]
    if action == "limit_workers" and facts.get("effective_scan_workers") == 1:
        return None
    if action == "restore_meter" and (
        facts.get("state") != "unavailable"
        or {"TIKTOKEN_CACHE_DIR", "DATA_GYM_CACHE_DIR"} & os.environ.keys()
    ):
        return None
    marker = _cache_location(root).with_suffix("." + action)
    deps = [c["details"] for c in checks if c["probe_id"] in ("observer", "janitor")]
    try:
        identity = (__version__, facts, deps, _repair_inputs(action))
        digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).digest()
    except (ImportError, OSError, RuntimeError, TypeError, ValueError):
        return None
    if _ide_state(marker, None) != digest:
        return prior, marker, digest
    note = "Waiting for changed repair evidence."
    if not prior["remediation"].startswith(note):
        prior["remediation"] = f"{note} {prior['remediation']}".rstrip()


def _janitor_repairs(root, events, checks):
    repairs = []
    for event in sorted(_REPAIRS.keys() & set(events)):
        action = _repair_names(root, event)
        if not action or not (work := _repair_observation(root, action, checks)):
            continue
        prior, marker, digest = work
        if action == "limit_workers":
            previous = os.getenv("FACTORY_SCAN_WORKERS")
            os.environ["FACTORY_SCAN_WORKERS"] = "1"
            check = probes.probe_scan_survivability(root)
            verified = check["details"].get("effective_scan_workers") == 1
            if not verified:
                _restore_env("FACTORY_SCAN_WORKERS", previous)
        else:
            if not _repair_meter():
                _cache_bytes(marker, digest)
                continue
            check = _meter()
            verified = check["details"]["state"] == "available"
            if not verified:
                os.environ.pop("TIKTOKEN_CACHE_DIR", None)
        _cache_bytes(marker, b"" if verified else digest)
        result = dict(action=action, verified=verified, scope="process")
        resolved = verified and check["status"] in ("ok", "info")
        repairs.append(dict(result, before=prior, after=check, resolved=resolved))
    return repairs


def _restore_env(name, value):
    if value is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = value


_REPAIR_LOCK = threading.RLock()


@contextmanager
def doctor_environment(enabled=True):
    """Limit all automatic repairs to the current invocation, including embedded use."""
    if not enabled:
        yield
        return
    with _REPAIR_LOCK:
        original = {
            k: os.environ.get(k) for k in ("FACTORY_SCAN_WORKERS", "TIKTOKEN_CACHE_DIR")
        }
        try:
            yield
        finally:
            for name, value in original.items():
                _restore_env(name, value)


def preflight_doctor_trigger(
    repo_root,
    *,
    command_name,
    core_version=__version__,
    strict=False,
    ttl_s=300,
    hooks=None,
    auto_repair=False,
    extra=(),
):
    """Refresh advisory facts on drift and always inspect live safety boundaries."""
    root = Path(repo_root).resolve()
    hygiene = probes.probe_factory_hygiene(root, strict=True)
    checks = [hygiene]
    cached = False
    if hygiene["status"] == "ok":
        checks.extend(extra() if callable(extra) else extra)
        advisory, cached = _advice(root, core_version, 0 if strict else ttl_s)
        checks.extend(advisory)
        if command_name == "doctor" or auto_repair:
            checks.append(_meter())
    code, status = _decision(checks, strict)
    events = _events(checks, status)
    repairs = []
    if auto_repair and code not in (2, 3) and _safe_repairs(checks):
        repairs = _janitor_repairs(root, events, checks)
        _apply_verified(checks, repairs)
        code, status = _decision(checks, strict)
    report = dict(
        schema_version="doctor.v2",
        timestamp_utc=round(time.time(), 3),
        core_version=core_version,
        mode="strict" if strict else "default",
        checks=checks,
        overall_status=status,
        exit_code=code,
        triggers_fired=events,
        repairs=repairs,
    )
    report["hook_errors"] = _notify_hooks(
        hooks, cached, events, checks, strict, command_name, report
    )
    return dict(command=command_name, report=report, cached=cached, exit_code=code)


def _notify_hooks(hooks, cached, events, checks, strict, command_name, report):
    if not hooks:
        return 0
    if cached:
        cold = {"scan_survivability", "runner_and_lanes"}
        current = [c for c in checks if c["probe_id"] not in cold]
        events = _events(current, _decision(current, strict)[1])
    return sum(hooks.emit(e, dict(command=command_name, report=report)) for e in events)


def _apply_verified(checks, repairs):
    for result in repairs:
        if result["verified"]:
            checks[checks.index(result["before"])] = result["after"]


def _safe_repairs(checks):
    return all(
        c["status"] in ("ok", "info")
        for c in checks
        if c["probe_id"] in ("observer", "janitor")
    )


def recovery_enabled(root):
    """Process opt-out, durable operator pause or unreadable settings veto repairs."""
    flag = os.getenv("FACTORY_DOCTOR_AUTO_REPAIR", "1").lower()
    if flag not in {"1", "on", "true", "yes"}:
        return False
    path = Path(root) / ".factory/live-policy/checks.json"
    try:
        for item in (path.parent.parent, path.parent, path):
            probes._local_stat(item)
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    try:
        row, _ = read_stable_json(path)
        return (
            row.get("resolution_mode") == "auto_resolve_safe"
            and row.get("paused") is False
        )
    except (OSError, ValueError, RuntimeAuditError):
        return False


def automatic_doctor(root, command, dispatch, evidence=None, *, as_json=False):
    """Check state before starting a scan and confine changes to this command."""
    automatic = recovery_enabled(root)
    with doctor_environment(automatic):
        opts = dict(command_name=command, auto_repair=automatic, extra=evidence or ())
        result = preflight_doctor_trigger(root, **opts)
        if result["exit_code"] in (2, 3):
            state = {2: "fail", 3: "transient"}[result["exit_code"]]
            checks = result["report"]["checks"]
            reason = next(c["summary"] for c in checks if c["status"] == state)
            message = f"Doctor preflight: {reason}. Use factory doctor --strict to diagnose. Verify recovery before rerunning."
            if as_json:
                message = json.dumps({"code": "E_DOCTOR_PREFLIGHT", "message": message})
            print(message, file=sys.stderr)
            return result["exit_code"]
        if not as_json:
            for repair in result["report"]["repairs"]:
                if command == "scan" and repair["verified"]:
                    continue
                message = f"Doctor {repair['action']} verified={repair['verified']}"
                print(message, file=sys.stderr)
        return dispatch()


_TRANSIENT_ERRORS = ("unreadable", "temporarily unavailable", "503", "locked", "429")


def retry_canary(canary, module):
    """Classify a single observation without retrying unchanged inputs."""
    try:
        result = canary(module)
    except (TimeoutError, BlockingIOError):
        result = {"ok": False, "reason": "temporarily unavailable"}
    reason = str(result.get("reason", "")).lower()
    if not result.get("ok") and any(
        s in reason for s in (*_TRANSIENT_ERRORS, "timeout")
    ):
        return result | {"transient": True}
    return result


def version_fault(result):
    """Classify temporary version failures without exposing command output."""
    detail = str(result.get("stderr", "")).lower()
    if result.get("timed_out") or any(t in detail for t in _TRANSIENT_ERRORS):
        return "Version temporarily unavailable"
    return "version command failed"


def _ide_marker(root, version):
    """Cache a strict toolchain result privately, never a workspace verdict."""
    from .contract import MODULES
    from .protocol import companion_binary

    seed = hashlib.sha256(_cache_key(root, version).encode())
    # Package installs change the site directory even when Python itself is unchanged.
    for folder in sys.path:
        if Path(folder).name in {"site-packages", "dist-packages"}:
            seed.update(repr(_stat_key(Path(folder))).encode())
    for meta in MODULES.values():
        binary = companion_binary(meta["cli"])
        identity = _stat_key(Path(binary)) if binary else None
        seed.update(repr((binary, identity)).encode())
    for name, limit in (
        ("factory.toml", 1024 * 1024),
        ("factory.database.json", 16384),
    ):
        seed.update(probes._ide_config_key(root, name, limit))
    return probes.user_cache_path().with_name("doctor-ide-" + seed.hexdigest() + ".ok")


def _ide_state(marker, seconds):
    try:
        probes._local_root(marker.parent)
        info = probes._local_stat(marker)
        age = time.time_ns() - info.st_mtime_ns
        if seconds is None and info.st_size == 32:
            return marker.read_bytes()
        if seconds and info.st_size <= 5 and 0 <= age < seconds * 10**9:
            return marker.read_bytes()
    except (OSError, ValueError):
        pass


def _store_ide_result(marker, result, recent, automatic):
    """Store the strict verdict separately from short-lived recovery state."""
    pulse = marker.with_suffix(".pulse")
    if result["ok"] is True:
        _cache_bytes(marker, b"live" if result.get("url") else b"ok")
        _cache_bytes(pulse, b"ok")
    elif automatic:
        _cache_bytes(pulse, b"wait" if recent == b"retry" else b"retry")
    return False, result


def _check_ide_health(root, marker, verify, coordination, *, refresh):
    """A brief heartbeat never extends the strict result or replaces trust checks."""
    hygiene = probes.probe_factory_hygiene(root)
    if hygiene["status"] != "ok":
        detail = hygiene["summary"] + ". " + hygiene["remediation"]
        return False, dict(ok=False, url=None, detail=detail)
    automatic = recovery_enabled(root)
    state = _ide_state(marker, 300)
    pulse = marker.with_suffix(".pulse")
    recent = _ide_state(pulse, 30) if automatic else None
    if recent == b"wait":
        return False, dict(ok=False, url=None, detail="Doctor failed. Retry in 30s")
    if state in (b"ok", b"live"):
        for row in coordination(root):
            if row["status"] in {"warn", "fail", "transient"}:
                return False, dict(ok=False, url=None, detail=row["remediation"])
        if not automatic or b"ok" in (state, recent):
            return True, dict(ok=True, url=None)
    return refresh(root, marker, verify, state, recent, automatic)
