"""Signed lane policy, execution identity and receipt decision invariants."""

from __future__ import annotations

import ast
import re
from typing import Any

from .runtime_audit_common import (
    RuntimeAuditError,
    exact_keys,
    require_bool,
    require_digest,
    require_int,
    require_number,
    require_str,
    require_unique_strings,
)

LANES = (
    "stateful_invariant",
    "tenant_isolation",
    "failure_recovery",
    "consumer_compatibility",
    "migration_integrity",
    "performance_regression",
)
ENGINES = {
    "stateful_invariant": {"hypothesis", "approved_state_machine"},
    "tenant_isolation": {"runtime_http_matrix"},
    "failure_recovery": {"toxiproxy", "approved_fault_runner"},
    "consumer_compatibility": {"pact_verifier", "approved_schema_validator"},
    "migration_integrity": {"database_rehearsal", "flyway"},
    "performance_regression": {"k6", "approved_load_runner"},
}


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
    require_unique_strings(
        config["invariant_ids"], "invariant_ids", minimum=1, maximum=128
    )
    require_unique_strings(
        config["required_actions"], "required_actions", minimum=1, maximum=128
    )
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
    exact_keys(
        config,
        {
            "fault_modes",
            "postconditions",
            "min_concurrency",
            "min_interleavings",
            "max_attempts_per_key",
        },
    )
    require_unique_strings(config["fault_modes"], "fault_modes", minimum=1, maximum=32)
    require_int(config["min_concurrency"], "min_concurrency", minimum=2, maximum=64)
    require_int(
        config["min_interleavings"], "min_interleavings", minimum=2, maximum=128
    )
    require_int(
        config["max_attempts_per_key"], "max_attempts_per_key", minimum=2, maximum=64
    )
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
    exact_keys(
        config,
        {
            "provider_version",
            "provider_branch",
            "environment",
            "interactions",
            "deployment_matrix_required",
        },
    )
    for key in ("provider_version", "provider_branch", "environment"):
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
    exact_keys(
        config,
        {
            "before_schema_sha256",
            "expected_after_schema_sha256",
            "invariants",
            "tables",
            "recovery_strategy",
            "required_catalog_objects",
            "max_lock_wait_seconds",
        },
    )
    require_digest(config["before_schema_sha256"], "before_schema_sha256")
    require_digest(
        config["expected_after_schema_sha256"], "expected_after_schema_sha256"
    )
    for item in records(config["invariants"], "invariants", {"id", "expected_sha256"}):
        require_digest(item["expected_sha256"], "expected_sha256")
    for item in records(config["tables"], "tables", {"id", "before", "after"}):
        require_int(item["before"], "before", minimum=0, maximum=10**12)
        require_int(item["after"], "after", minimum=0, maximum=10**12)
    if config["recovery_strategy"] not in {"rollback", "forward_fix"}:
        raise RuntimeAuditError("E_POLICY", "unknown recovery strategy")
    require_unique_strings(
        config["required_catalog_objects"],
        "required_catalog_objects",
        minimum=1,
        maximum=256,
    )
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
    require_int(
        config["minimum_resource_samples"],
        "minimum_resource_samples",
        minimum=3,
        maximum=10000,
    )
    require_number(config["max_retained_growth_ratio"], "max_retained_growth_ratio")
    for key in ("max_loadgen_cpu_pct", "max_loadgen_memory_pct"):
        if require_number(config[key], key) > 100:
            raise RuntimeAuditError("E_POLICY", "percentage exceeds 100")
    require_int(
        config["max_dropped_iterations"],
        "max_dropped_iterations",
        minimum=0,
        maximum=1000000,
    )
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
        error.lineno = exc.lineno
        raise error from None
    if not any(isinstance(node, (ast.Import, ast.ImportFrom)) for node in module.body):
        return None
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    if not any(isinstance(node, functions) for node in module.body):
        return None
    return "python_source_text", len(module.body)
