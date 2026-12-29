"""Fault, concurrency, idempotency, cleanup and recovery evaluation."""

from __future__ import annotations
import ast
from dataclasses import dataclass
import re
from .failure_guidance import only_untraced_database_gaps
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from time import monotonic
from . import worker_budget as budget
from typing import Any

from .runtime_audit_common import (
    canonical_bytes,
    exact_keys,
    guarded_lane_evaluator,
    lane_result,
    require_int,
    require_digest,
    require_number,
    require_str,
    require_unique_strings,
    sha256_bytes,
)
from .runtime_audit_policy import validate_lane_policy

LANE = "failure_recovery"


@dataclass(slots=True, frozen=True)
class PinnedLocation:
    start_line: int
    end_line: int
    anchor_line: int
    strategy: str
    original_line: int


_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (*_FUNCTIONS, ast.ClassDef, ast.Lambda, ast.comprehension)
_FRAME = re.compile(r'File "([^"]+)", line ([0-9]{1,9}), in (\S+)')


def _path_parts(path):
    if not isinstance(path, str):
        return []
    parts = path.replace("\\", "/").removeprefix("./").split("/")
    return parts if not {"", ".", ".."}.intersection(parts) else []


def _pin_path_matches(item, path):
    target = _path_parts(path)
    return bool(target) and all(
        _path_parts(item[k]) == target
        for k in ("file", "path", "filename", "rel_path", "rel_posix")
        if k in item
    )


def _frame_matches(path, target):
    parts = _path_parts(path)
    return bool(parts) and (
        parts == target
        or (
            len(target) > 1
            and len(parts) > len(target)
            and re.fullmatch("[A-Za-z]:", parts[0])
            and parts[-len(target) :] == target
        )
    )


def _covers(node, line):
    start = min(
        (d.lineno for d in getattr(node, "decorator_list", ())), default=node.lineno
    )
    return start <= line <= node.end_lineno


def _statement(tree, line):
    nodes = [n for n in ast.walk(tree) if isinstance(n, ast.stmt) and _covers(n, line)]
    if not nodes:
        return None, None
    stmt = nodes[-1]
    if any(n is not stmt and n.lineno == stmt.lineno for n in nodes):
        return None, None
    scope = next(
        (n for n in reversed(nodes) if isinstance(n, (*_FUNCTIONS, ast.ClassDef))), None
    )
    return stmt, scope if isinstance(scope, _FUNCTIONS) else None


def _trace_anchor(tree, fn, target, text):
    frames = [
        (int(line), name, tuple(_path_parts(path)))
        for path, line, name in _FRAME.findall(text)
        if _frame_matches(path, target)
    ]
    if not frames or fn is None:
        return None
    if len({path for _, _, path in frames}) != 1:
        return None
    matches = [
        line for line, name, _ in frames if name == fn.name and _covers(fn, line)
    ]
    if len(matches) != 1:
        return None
    stmt, owner = _statement(tree, matches[0])
    if owner is fn and stmt in fn.body and stmt is not fn:
        return matches[0]
    return None


def _header_end(stmt):
    if isinstance(stmt, (ast.If, ast.While)):
        return stmt.test.end_lineno
    if isinstance(stmt, (ast.For, ast.AsyncFor)):
        return stmt.iter.end_lineno
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return stmt.items[-1].context_expr.end_lineno
    if isinstance(stmt, ast.Match):
        return stmt.subject.end_lineno
    return stmt.lineno if hasattr(stmt, "body") else stmt.end_lineno


def _direct_nodes(stmt):
    if isinstance(stmt, (ast.If, ast.While)):
        return ast.walk(stmt.test)
    return () if hasattr(stmt, "body") else ast.walk(stmt)


def _header_candidate(fn, symbols, diff):
    candidates = []
    for stmt in fn.body:
        if isinstance(stmt, _SCOPES):
            continue
        nodes = list(_direct_nodes(stmt))
        if any(isinstance(n, _SCOPES) for n in nodes):
            continue
        names = {n.id for n in nodes if isinstance(n, ast.Name)}
        names.update(n.attr for n in nodes if isinstance(n, ast.Attribute))
        changed = any(n in diff for n in range(stmt.lineno, _header_end(stmt) + 1))
        score = (changed, len(names & symbols))
        if any(score):
            candidates.append((score, stmt))
    if not candidates:
        if len(fn.body) == 1 and isinstance(fn.body[0], ast.Return) and not symbols:
            return fn.body[0]
        return None
    best = max(score for score, _ in candidates)
    winners = [stmt for score, stmt in candidates if score == best]
    return winners[0] if len(winners) == 1 else None


def _definition(fn, stmt, symbols):
    if (
        fn is None
        or stmt not in fn.body
        or not isinstance(stmt, (ast.Expr, ast.Return, ast.Raise))
    ):
        return None
    prior = fn.body[: fn.body.index(stmt)]
    if any(not isinstance(n, (ast.Assign, ast.AnnAssign, ast.Expr)) for n in prior):
        return None
    nodes = [n for item in [*prior, stmt] for n in ast.walk(item)]
    if any(
        isinstance(n, (*_SCOPES, ast.NamedExpr, ast.IfExp, ast.BoolOp)) for n in nodes
    ):
        return None
    loaded = {n.id for n in ast.walk(stmt) if isinstance(n, ast.Name)}
    focus = loaded & symbols if symbols else loaded
    stored = [
        n
        for n in nodes
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id in focus
    ]
    if len(stored) != 1:
        return None
    return next(
        (s for s in prior if isinstance(s, ast.Assign) and s.targets == stored), None
    )


def pin_causal_span(
    *,
    source,
    reported_line,
    target_file="",
    symbols=(),
    traceback_text="",
    pr_diff_lines=(),
    max_span_lines=12,
) -> PinnedLocation:
    """Locate a bounded statement span without evaluating the source."""
    original = reported_line
    fallback = PinnedLocation(original, original, original, "fallback_line", original)
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, TypeError, OverflowError, RecursionError):
        return PinnedLocation(
            original, original, original, "fallback_unparsed", original
        )
    stmt, fn = _statement(tree, original)
    if stmt is None:
        return fallback
    anchor, strategy = original, "stmt_span"
    if _FRAME.search(traceback_text):
        anchor = _trace_anchor(tree, fn, _path_parts(target_file), traceback_text)
        if anchor is None:
            return fallback
        stmt, fn = _statement(tree, anchor)
        strategy = "traceback_enclosing_fn_frame"
    elif stmt is fn or (
        fn and stmt is fn.body[0] and ast.get_docstring(fn, clean=False) is not None
    ):
        stmt = _header_candidate(fn, set(symbols), set(pr_diff_lines))
        if stmt is None:
            return fallback
        anchor, strategy = stmt.lineno, "def_header_descent"
    return _bounded_pin(stmt, fn, anchor, strategy, original, max_span_lines, symbols)


def _bounded_pin(stmt, fn, anchor, strategy, original, limit, symbols):
    start, end = stmt.lineno, _header_end(stmt)
    if anchor > end:
        return PinnedLocation(original, original, original, "fallback_line", original)
    cap = min(12, max(1, limit))
    if end - start >= cap:
        start = min(anchor, end - cap + 1)
        end = start + cap - 1
    cause = (
        None
        if strategy == "def_header_descent"
        else _definition(fn, stmt, set(symbols))
    )
    if cause and end - cause.lineno < cap:
        start = anchor = cause.lineno
        strategy += "+def_use"
    return PinnedLocation(start, end, anchor, strategy, original)


def _confirmed_pin(item, source, path, diff, limit):
    lines = [item[k] for k in ("line", "start_line", "lineno") if k in item]
    if not lines or not all(type(n) is int and n == lines[0] and n > 0 for n in lines):
        return item
    symbols, trace = item.get("symbols", ()), item.get("traceback", "")
    if (
        not isinstance(symbols, (list, tuple))
        or not all(isinstance(s, str) for s in symbols)
        or not isinstance(trace, str)
    ):
        return item
    pin = pin_causal_span(
        source=source,
        reported_line=lines[0],
        target_file=path,
        symbols=symbols,
        traceback_text=trace,
        pr_diff_lines=diff,
        max_span_lines=limit,
    )
    if not pin.strategy.startswith("fallback"):
        item.update(
            line=pin.anchor_line,
            start_line=pin.start_line,
            end_line=pin.end_line,
            original_line=pin.original_line,
            line_pin_strategy=pin.strategy,
        )
    return item


def local_failure_diagnostic(error):
    """Retain controlled command identity and scalar facts, never exception text."""
    value = getattr(error, "native_diagnostic", None)
    if not isinstance(value, dict) or value.get("stage") not in (
        "semgrep_rule_command",
        "semgrep_baseline_command",
    ):
        return {}
    metadata = {"stage": value["stage"]}
    index, rule, argv = (
        value.get(key) for key in ("rule_index", "rule_id", "argv_sha256")
    )
    if type(index) is int and 0 <= index < 64:
        metadata["rule_index"] = index
    if isinstance(rule, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,256}", rule):
        metadata["rule_id"] = rule
    if isinstance(argv, str) and re.fullmatch(r"[0-9a-f]{64}", argv):
        metadata["argv_sha256"] = argv
    if type(value.get("deadline_exhausted")) is bool:
        metadata["deadline_exhausted"] = value["deadline_exhausted"]
    metadata["process"] = _local_failure_process_facts(value.get("process"))
    return {"command_diagnostic": metadata}


def semgrep_verification_diagnostic(message):
    """Map a native verifier message to bounded metadata without exposing text."""
    reasons = {
        "rule exceeds signed budget": "rule_budget",
        "native rule did not complete": "rule_incomplete",
        "native source execution differs": "source_execution",
        "per-rule findings contradict baseline": "baseline_parity",
        "native rule evidence missing": "missing_rule_evidence",
        "rule observation inventory differs": "observation_inventory",
        "bounded source inventory required": "source_inventory",
        "script inventory differs": "script_inventory",
        "invalid native rule record": "rule_record",
        "native report digest differs": "report_digest",
        "isolated command differs": "isolated_command",
        "native command binding differs": "command_binding",
        "bounded raw report required": "raw_report_bound",
        "invalid raw report": "raw_report_invalid",
        "raw report binding differs": "raw_report_binding",
        "local isolated command differs": "local_isolated_command",
        "local execution role binding differs": "local_role_binding",
        "native source accounting incomplete": "source_accounting",
    }
    if not isinstance(message, str) or not (reason := reasons.get(message)):
        return {}
    return {"command_diagnostic": {"stage": "semgrep_verification", "reason": reason}}


def _local_failure_process_facts(value):
    if not isinstance(value, dict):
        return {}
    output = {}
    for key in (
        "timed_out",
        "launch_error",
        "output_limit_exceeded",
        "cleanup_confirmed",
        "cancelled",
    ):
        if type(value.get(key)) is bool:
            output[key] = value[key]
    for key in (
        "exit_code",
        "timeout_seconds",
        "duration_ms",
        "stdout_bytes",
        "stderr_bytes",
    ):
        number = value.get(key)
        if (type(number) is int and -(2**31) <= number < 2**63) or (
            key == "exit_code" and number is None
        ):
            output[key] = number
    for key in ("stdout_sha256", "stderr_sha256"):
        if isinstance(value.get(key), str) and re.fullmatch(
            r"[0-9a-f]{64}", value[key]
        ):
            output[key] = value[key]
    reason = value.get("termination_reason")
    if isinstance(reason, str) and reason in {
        "process_exit",
        "timeout",
        "output_limit",
        "launch_error",
        "cancelled",
    }:
        output["termination_reason"] = reason
    artifact_reason = value.get("artifact_limit_reason")
    if (
        output.get("output_limit_exceeded") is True
        and isinstance(artifact_reason, str)
        and artifact_reason
        in {
            "invalid_root",
            "entry_disappeared",
            "entry_unreadable",
            "linked_entry",
            "file_count",
            "byte_count",
            "entry_count",
        }
    ):
        output["artifact_limit_reason"] = artifact_reason
    return output


def _evidence_digest(observation: dict[str, Any], fields: tuple[str, ...]) -> str:
    return sha256_bytes(canonical_bytes({key: observation[key] for key in fields}))


def _incomplete(finding: str, message: str, details: dict[str, Any] | None = None):
    options = {"details": details} if details is not None else {}
    return lane_result(LANE, "INCOMPLETE", finding, message, **options)


def _identity_matches(artifact: dict[str, Any], engine: str, version: str) -> bool:
    return (
        artifact["schema"] == "factory.runtime.recovery.v2"
        and artifact["engine"] == engine
        and artifact["engine_version"] == version
    )


def _required_faults(config: dict[str, Any], artifact: dict[str, Any]):
    required = set(
        require_unique_strings(
            config.get("fault_modes"), "config.fault_modes", minimum=1, maximum=32
        )
    )
    observations = artifact["fault_observations"]
    if not isinstance(observations, list) or not 1 <= len(observations) <= 32:
        return None, _incomplete(
            "RECOVERY_FAULT_EVIDENCE_MISSING",
            "Each declared fault needs its own observed, phase- and "
            "operation-bound evidence.",
        )
    observed: dict[str, dict[str, Any]] = {}
    operation_ids = {
        require_str(item.get("id"), "operation.id")
        for item in artifact["operations"]
        if isinstance(item, dict)
    }
    for item in observations:
        if not isinstance(item, dict):
            return None, _incomplete(
                "RECOVERY_FAULT_EVIDENCE_INVALID", "A fault observation is malformed."
            )
        exact_keys(
            item,
            {"mode", "observed", "phase", "operation_ids", "evidence_sha256"},
        )
        mode = require_str(item["mode"], "fault_observation.mode", maximum=128)
        if mode in observed:
            return None, _incomplete(
                "RECOVERY_FAULT_EVIDENCE_INVALID", "Fault modes must be unique."
            )
        phase = require_str(item["phase"], "fault_observation.phase", maximum=32)
        ids = require_unique_strings(
            item["operation_ids"],
            "fault_observation.operation_ids",
            minimum=1,
            maximum=64,
        )
        if phase not in {"pre_fault", "during_fault", "recovered"} or not set(
            ids
        ).issubset(operation_ids):
            return None, _incomplete(
                "RECOVERY_FAULT_EVIDENCE_INVALID",
                "Fault evidence must identify a valid phase and recorded operations.",
            )
        require_digest(item["evidence_sha256"], "fault_observation.evidence_sha256")
        if item["evidence_sha256"] != _evidence_digest(
            item, ("mode", "observed", "phase", "operation_ids")
        ):
            return None, _incomplete(
                "RECOVERY_FAULT_EVIDENCE_HASH_MISMATCH",
                "Fault evidence fields do not match their canonical digest.",
                {"mode": mode},
            )
        if item["observed"] is not True:
            return None, _incomplete(
                "RECOVERY_FAULT_NOT_EXERCISED",
                "A declared dependency fault lacks observed execution evidence.",
                {"mode": mode},
            )
        observed[mode] = item
    observed_modes = set(observed)
    missing = sorted(required - observed_modes)
    if missing:
        return None, _incomplete(
            "RECOVERY_FAULT_MISSING",
            "Not every approved dependency fault was injected.",
            {"missing": missing},
        )
    extra = sorted(observed_modes - required)
    if extra:
        return None, _incomplete(
            "RECOVERY_FAULT_EVIDENCE_INVALID",
            "Fault observations include modes not authorized by the signed policy.",
            {"unexpected": extra},
        )
    return observed_modes, None


def _validate_concurrency(artifact: dict[str, Any], config: dict[str, Any], count: int):
    concurrency = require_int(
        artifact["max_concurrency"], "max_concurrency", minimum=1, maximum=64
    )
    if concurrency < config["min_concurrency"]:
        return _incomplete(
            "RECOVERY_FAULT_NOT_EXERCISED",
            "The signed simultaneous-work concurrency bound was not reached.",
        )
    if concurrency > count:
        return _incomplete(
            "RECOVERY_OBSERVATION_CONTRADICTION",
            "Claimed concurrency exceeds recorded operations.",
            {"max_concurrency": concurrency, "observed_operations": count},
        )
    observations = artifact["overlap_observations"]
    if (
        not isinstance(observations, list)
        or not config["min_interleavings"] <= len(observations) <= 128
    ):
        return _incomplete(
            "RECOVERY_RACE_COVERAGE_INCOMPLETE",
            "The signed minimum number of concurrent interleavings was not observed.",
            {"required": config["min_interleavings"]},
        )
    operation_ids = {
        require_str(item.get("id"), "operation.id")
        for item in artifact["operations"]
        if isinstance(item, dict)
    }
    schedule_ids: set[str] = set()
    for observation in observations:
        if not isinstance(observation, dict):
            return _incomplete(
                "RECOVERY_RACE_EVIDENCE_INVALID", "An overlap observation is malformed."
            )
        exact_keys(
            observation,
            {"schedule_id", "operation_ids", "overlap_confirmed", "evidence_sha256"},
        )
        schedule_id = require_str(observation["schedule_id"], "schedule_id")
        ids = require_unique_strings(
            observation["operation_ids"],
            "overlap.operation_ids",
            minimum=config["min_concurrency"],
            maximum=64,
        )
        if schedule_id in schedule_ids:
            return _incomplete(
                "RECOVERY_RACE_EVIDENCE_INVALID",
                "Interleaving schedule IDs must be unique.",
            )
        schedule_ids.add(schedule_id)
        require_digest(observation["evidence_sha256"], "overlap.evidence_sha256")
        if observation["evidence_sha256"] != _evidence_digest(
            observation, ("schedule_id", "operation_ids", "overlap_confirmed")
        ):
            return _incomplete(
                "RECOVERY_RACE_EVIDENCE_HASH_MISMATCH",
                "Interleaving evidence fields do not match their canonical digest.",
                {"schedule_id": schedule_id},
            )
        if not set(ids).issubset(operation_ids):
            return _incomplete(
                "RECOVERY_RACE_EVIDENCE_INVALID",
                "An overlap schedule references an unobserved operation.",
            )
        if observation["overlap_confirmed"] is not True:
            return _incomplete(
                "RECOVERY_RACE_NOT_EXERCISED",
                "The runner did not confirm actual overlapping execution.",
                {"schedule_id": schedule_id},
            )
    return None


def _collect_operations(operations: list[Any]):
    effects: dict[str, int] = {}
    attempts: dict[str, int] = {}
    operation_ids: set[str] = set()
    for operation in operations:
        if not isinstance(operation, dict):
            return (
                None,
                None,
                _incomplete(
                    "RECOVERY_OPERATION_INVALID", "An operation record is malformed."
                ),
            )
        exact_keys(operation, {"id", "idempotency_key", "effects"})
        operation_id = require_str(operation["id"], "operation.id")
        if operation_id in operation_ids:
            return (
                None,
                None,
                _incomplete(
                    "RECOVERY_DUPLICATE_OPERATION", "Operation IDs must be unique."
                ),
            )
        operation_ids.add(operation_id)
        key = require_str(operation["idempotency_key"], "operation.idempotency_key")
        effects[key] = effects.get(key, 0) + require_int(
            operation["effects"], "operation.effects", minimum=0, maximum=1_000_000
        )
        attempts[key] = attempts.get(key, 0) + 1
    return effects, attempts, None


def _phase_metrics(phases: Any):
    required = {"pre_fault", "during_fault", "recovered"}
    if not isinstance(phases, dict) or set(phases) != required:
        return None, _incomplete(
            "RECOVERY_PHASES_INCOMPLETE",
            "Pre-fault, during-fault and recovered observations are required.",
        )
    if not all(isinstance(value, dict) for value in phases.values()):
        return None, _incomplete(
            "RECOVERY_PHASES_INVALID", "Phase metrics must be objects."
        )
    return phases["recovered"], None


def _condition(actual: float, operator: str, expected: float) -> bool:
    return {
        "eq": actual == expected,
        "lte": actual <= expected,
        "gte": actual >= expected,
    }.get(operator, False)


def _check_postcondition(condition: Any, recovered: dict[str, Any], seen: set[str]):
    if not isinstance(condition, dict):
        return None, _incomplete(
            "RECOVERY_CONDITION_INVALID", "A postcondition is malformed."
        )
    exact_keys(condition, {"id", "metric", "operator", "value"})
    condition_id = require_str(condition["id"], "postcondition.id")
    if condition_id in seen:
        return None, _incomplete(
            "RECOVERY_DUPLICATE_CONDITION", "Postcondition IDs must be unique."
        )
    seen.add(condition_id)
    metric = require_str(condition["metric"], "postcondition.metric")
    operator = require_str(condition["operator"], "postcondition.operator", maximum=8)
    if metric not in recovered:
        return None, _incomplete(
            "RECOVERY_METRIC_MISSING",
            "A recovered-state metric is absent.",
            {"metric": metric},
        )
    actual = require_number(recovered[metric], f"phases.recovered.{metric}")
    expected = require_number(condition["value"], "postcondition.value")
    if _condition(actual, operator, expected):
        return None, None
    return {
        "id": condition_id,
        "metric": metric,
        "actual": actual,
        "operator": operator,
        "expected": expected,
    }, None


def _postcondition_failures(conditions: Any, recovered: dict[str, Any]):
    if not isinstance(conditions, list) or not 1 <= len(conditions) <= 128:
        return None, _incomplete(
            "RECOVERY_POSTCONDITIONS_MISSING",
            "Approved post-recovery invariants are required.",
        )
    failures = []
    seen: set[str] = set()
    for condition in conditions:
        failure, issue = _check_postcondition(condition, recovered, seen)
        if issue:
            return None, issue
        if failure:
            failures.append(failure)
    return failures, None


def _cleanup_evidence(cleanup: Any):
    if not isinstance(cleanup, dict):
        return _incomplete("RECOVERY_CLEANUP_MISSING", "Cleanup evidence is absent.")
    exact_keys(cleanup, {"attempted", "succeeded"})
    return None


def _invariant_result(
    effects: dict[str, int],
    failures: list[dict[str, Any]],
    attempts: dict[str, int],
    config: dict[str, Any],
    lost_updates: int,
    cleanup: dict[str, Any],
):
    duplicates = {key: count for key, count in effects.items() if count > 1}
    retry_storm = any(
        count > config["max_attempts_per_key"] for count in attempts.values()
    )
    if not (
        duplicates
        or failures
        or retry_storm
        or lost_updates
        or cleanup.get("attempted") is not True
        or cleanup.get("succeeded") is not True
    ):
        return None
    return lane_result(
        LANE,
        "FAIL",
        "RECOVERY_INVARIANT_VIOLATION",
        "Retries, faults or cleanup left duplicate effects or an invalid "
        "recovered state.",
        details={
            "duplicate_effects": duplicates,
            "postcondition_failures": failures,
            "cleanup": cleanup,
            "retry_storm": retry_storm,
            "lost_updates": lost_updates,
        },
    )


def _operation_evidence(artifact: dict[str, Any], config: dict[str, Any]):
    operations = artifact["operations"]
    if not isinstance(operations, list) or not 2 <= len(operations) <= 64:
        return (
            None,
            None,
            None,
            _incomplete(
                "RECOVERY_OPERATIONS_INCOMPLETE",
                "Recovery needs 2..64 duplicate or concurrent operations.",
            ),
        )
    issue = _validate_concurrency(artifact, config, len(operations))
    if issue:
        return None, None, None, issue
    effects, attempts, issue = _collect_operations(operations)
    if issue:
        return None, None, None, issue
    if not any(count >= 2 for count in attempts.values()):
        issue = _incomplete(
            "RECOVERY_DUPLICATE_NOT_EXERCISED", "No idempotency key was replayed."
        )
        return None, None, None, issue
    return operations, effects, attempts, None


def _recovered_state(artifact: dict[str, Any], config: dict[str, Any]):
    recovered, issue = _phase_metrics(artifact["phases"])
    if issue:
        return None, None, issue
    failures, issue = _postcondition_failures(config.get("postconditions"), recovered)
    if issue:
        return None, None, issue
    cleanup = artifact["cleanup"]
    issue = _cleanup_evidence(cleanup)
    if issue:
        return None, None, issue
    return failures, cleanup, None


@guarded_lane_evaluator(LANE)
def evaluate_recovery(
    artifact: dict[str, Any],
    config: dict[str, Any],
    *,
    engine: str,
    engine_version: str,
) -> dict[str, Any]:
    """Evaluate signed fault coverage, retries, durable effects and cleanup."""
    validate_lane_policy(LANE, config)
    exact_keys(
        artifact,
        {
            "schema",
            "engine",
            "engine_version",
            "operations",
            "overlap_observations",
            "fault_observations",
            "phases",
            "cleanup",
            "max_concurrency",
            "lost_updates",
        },
    )
    if not _identity_matches(artifact, engine, engine_version):
        return _incomplete(
            "RECOVERY_IDENTITY_MISMATCH",
            "Recovery evidence is not bound to the signed engine.",
        )
    observed_faults, issue = _required_faults(config, artifact)
    if issue:
        return issue
    operations, effects, attempts, issue = _operation_evidence(artifact, config)
    if issue:
        return issue
    failures, cleanup, issue = _recovered_state(artifact, config)
    if issue:
        return issue
    lost_updates = require_int(
        artifact["lost_updates"], "lost_updates", minimum=0, maximum=1000000
    )
    result = _invariant_result(
        effects, failures, attempts, config, lost_updates, cleanup
    )
    if result:
        return result
    return lane_result(
        LANE,
        "PASS",
        "RECOVERY_INVARIANTS_HELD",
        "The declared faults recovered without duplicate effects and cleanup "
        "completed.",
        details={"operations": len(operations), "fault_modes": sorted(observed_faults)},
    )


class _LocalScanError(Exception):
    """Keep healthy spawn pools after parent work-stealing scan failures."""

    def __init__(self, cause: BaseException):
        super().__init__(str(cause))
        self.cause = cause


def _drain_ready_futures(pending, ready, parts, progress, *, stop_on_error=False):
    failed = False
    for future in ready:
        idx = pending.pop(future)
        part = parts[idx] = future.result()
        if part is None:
            if stop_on_error:
                return True
            failed = True
        else:
            # Parent and child share a callback. Only a saved child row counts.
            kept = (budget._SCAN_STATS.get() or {}).get("second_pass")
            for path, row in part[0]:
                if kept is not None:
                    kept.child_path = path
                progress(path, row)
    return failed


def _submit_up_to(submit, queue, pending, limit):
    while queue and len(pending) < limit:
        idx, chunk = queue.pop(0)
        pending[submit(chunk)] = idx


def _run_local_window_chunk(
    submit, chunk, job_map, scan_fn, pending, queue, parts, limit, progress
):
    rows = []
    # LPT packs largest first. Checkpoint the short end while the child starts.
    for item in reversed(chunk[6]):
        job = job_map[item[0]]
        try:
            row = scan_fn(*job)
        except Exception as exc:
            raise _LocalScanError(exc) from exc
        progress(job[0], row)
        rows.append((job[0], row))
        ready = [f for f in pending if f.done()]
        if ready:
            if _drain_ready_futures(pending, ready, parts, progress):
                return rows, True
            _submit_up_to(submit, queue, pending, limit)
    return rows, False


class _ScanDrainTimeout(TimeoutError):
    def stop_workers(self, pool):
        """Only stop children of this scan's executor. Its manager owns reaping."""
        if not isinstance(pool, ProcessPoolExecutor):
            return
        try:
            if kill := getattr(pool, "kill_workers", None):
                kill()
                return
            # CPython 3.11–3.13 has no executor kill API. Use the actual child
            # handles before shutdown clears the executor's process table.
            children = (getattr(pool, "_processes", None) or {}).copy()
            for child in children.values():
                try:
                    if child.is_alive():
                        child.kill()
                except (OSError, ValueError):
                    self.add_note("Child stop could not be confirmed.")
        except (OSError, RuntimeError, ValueError):
            self.add_note("Pool stop could not be confirmed.")


def _drain_scan_siblings(pending, deadline):
    """A replay may start only after all submitted calls have stopped."""
    running = [f for f in pending if not f.cancel() and not f.done()]
    if running:
        grace = 1.0 if deadline is None else min(1.0, max(0.0, deadline - monotonic()))
        if wait(running, timeout=grace).not_done:
            raise _ScanDrainTimeout(
                "Scan workers still running. Serial replay stopped."
            )


def _collect_windowed_batches(
    pool, chunks, local, max_in_flight, runner, progress, settle
):
    """Stream sub-chunks with bounded child futures and parent work-stealing."""

    limit = max(1, int(max_in_flight))

    def submit(chunk):
        return pool.submit(runner, chunk)

    queue = list(enumerate(chunks))
    parts = [None] * len(chunks)
    pending = {}
    job_map = (
        {job[0]: job for job in local[0]} if local and local[1] is not None else None
    )
    try:
        _submit_up_to(submit, queue, pending, limit)
        while queue or pending:
            if job_map is not None and queue:
                idx, chunk = queue.pop()
                rows, failed = _run_local_window_chunk(
                    submit,
                    chunk,
                    job_map,
                    local[1],
                    pending,
                    queue,
                    parts,
                    limit,
                    progress,
                )
                parts[idx] = (rows, None)
                if failed:
                    break
                continue
            if not pending:
                _submit_up_to(submit, queue, pending, limit)
                continue
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            if _drain_ready_futures(pending, done, parts, progress):
                break
            _submit_up_to(submit, queue, pending, limit)
    finally:
        settle(pending)
    return parts


def _use_windowed_dispatch(chunks, local, max_in_flight):
    if max_in_flight is None:
        return False
    parent_steal = bool(
        local and local[1] is not None and len(local[0]) >= 2 * len(chunks)
    )
    return len(chunks) > max(1, int(max_in_flight)) + int(parent_steal)


_DATABASE_NOTE_LIMIT = 20


def _database_alone_incomplete(scan, security, database):
    """Any other cause of an incomplete scan rewrites the state or the summary."""
    coverage = security["audit_coverage"]
    return (
        scan["state"] != "BLOCKED"
        and {security["state"], database.get("status")} == {"INCOMPLETE"}
        and security.get("action_summary")
        == _security_scan_action_summary("INCOMPLETE")
        and coverage.get("complete") is True
        and bool(coverage.get("files_audited"))
    )


def database_note(scan: dict) -> dict | None:
    """List untraced details. A visible schema makes a missing table a real problem."""
    security = scan["static_security"]
    database = security.get("database_context") or {}
    gaps = database.get("gaps")
    if not gaps or not _database_alone_incomplete(scan, security, database):
        return None
    if not only_untraced_database_gaps(database):
        return None
    return {"total": len(gaps), "gaps": gaps[:_DATABASE_NOTE_LIMIT]}


def record_database_note(row: dict, scan: dict, policy: str) -> bool:
    """Attach the note to a scan lane. A blocking policy keeps its required action."""
    note = database_note(scan) if row["static_state"] == "INCOMPLETE" else None
    if note and policy != "block" and not row["static_findings"]:
        row["database_note"] = note
        return True
    if note and note["gaps"] == ["database_dialect_confirmation_required"]:
        row["database_dialect_required"] = True
    return False


def _security_scan_action_summary(state: str) -> str:
    if state == "INCOMPLETE":
        return (
            "Some sources or database details could not be verified. "
            "Review the reported coverage gaps and rerun after resolving them."
        )
    if state == "NO_SOURCES":
        return (
            "No eligible Python sources were found; no security conclusions were drawn."
        )
    if state == "CLEAN":
        return "No high-risk static security or quality patterns found."
    return (
        "Resolve each listed finding and rerun this deterministic scan before "
        "release review."
    )
