"""State-machine evidence evaluation; native engines generate, CF decides."""

from __future__ import annotations

import ast
import hashlib
import json
import os
from contextlib import ExitStack
from pathlib import Path
from .failure_guidance import only_untraced_database_gaps
from typing import Any

from .runtime_audit_common import (
    exact_keys,
    guarded_lane_evaluator,
    lane_result,
    require_int,
    require_str,
    require_unique_strings,
)
from .runtime_audit_policy import validate_lane_policy


_ARTIFACT_KEYS = {
    "schema",
    "engine",
    "engine_version",
    "examples",
    "max_actions",
    "seed",
    "invariants",
    "action_counts",
    "replay_stable",
    "examples_isolated",
}


def _identity_result(
    artifact: dict[str, Any], engine: str, engine_version: str
) -> dict[str, Any] | None:
    if (
        artifact["schema"] != "factory.runtime.stateful.v1"
        or artifact["engine"] != engine
        or artifact["engine_version"] != engine_version
    ):
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_IDENTITY_MISMATCH",
            "State-machine evidence is not bound to the signed engine.",
        )
    return None


def _generation_bounds(
    artifact: dict[str, Any], config: dict[str, Any]
) -> tuple[int, int, int, list[str]]:
    examples = require_int(artifact["examples"], "examples", minimum=2, maximum=1000)
    actions = require_int(
        artifact["max_actions"], "max_actions", minimum=2, maximum=200
    )
    seed = require_int(artifact["seed"], "seed", minimum=0, maximum=4_294_967_295)
    expected = require_unique_strings(
        config.get("invariant_ids"), "config.invariant_ids", minimum=1, maximum=128
    )
    return examples, actions, seed, expected


def _coverage_result(
    artifact: dict[str, Any],
    config: dict[str, Any],
    examples: int,
    actions: int,
) -> dict[str, Any] | None:
    if (
        artifact["replay_stable"] is not True
        or artifact["examples_isolated"] is not True
    ):
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_REPLAY_UNSTABLE",
            "Stateful replay or example isolation was not demonstrated.",
        )
    if examples < config["min_examples"] or actions < config["min_actions"]:
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_COVERAGE_SHORT",
            "Signed generation bounds were not reached.",
        )
    return None


def _action_result(
    artifact: dict[str, Any],
    config: dict[str, Any],
    examples: int,
    actions: int,
) -> dict[str, Any] | None:
    counts = artifact["action_counts"]
    if not isinstance(counts, dict) or set(counts) != set(config["required_actions"]):
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_ACTION_MISSING",
            "Approved transitions were omitted.",
        )
    if any(
        require_int(count, "action_count", minimum=0, maximum=200000) == 0
        for count in counts.values()
    ):
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_ACTION_UNEXERCISED",
            "A required transition was never exercised.",
        )
    observed_actions = sum(counts.values())
    if observed_actions > examples * actions:
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_OBSERVATION_CONTRADICTION",
            "Action totals exceed the reported example and sequence bounds.",
            details={
                "observed_actions": observed_actions,
                "maximum_actions": examples * actions,
            },
        )
    return None


def _invariant_identity(
    item: object, observed: dict[str, dict[str, Any]]
) -> tuple[str, dict[str, Any]] | dict[str, Any]:
    if not isinstance(item, dict):
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_ARTIFACT_INVALID",
            "An invariant record is malformed.",
        )
    exact_keys(item, {"id", "violations", "trace", "checks"})
    item_id = require_str(item["id"], "invariant.id")
    if item_id in observed:
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_DUPLICATE_INVARIANT",
            "Duplicate invariant evidence is ambiguous.",
        )
    return item_id, item


def _invariant_counts(
    item_id: str, item: dict[str, Any], examples: int, actions: int
) -> tuple[int, int] | dict[str, Any]:
    violations = require_int(
        item["violations"], "invariant.violations", minimum=0, maximum=1_000_000
    )
    checks = require_int(item["checks"], "invariant.checks", minimum=0, maximum=1000000)
    if checks < examples:
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_INVARIANT_UNEXERCISED",
            "Every generated example must evaluate each approved invariant at least once.",
            details={"invariant": item_id, "checks": checks, "minimum": examples},
        )
    if checks > examples * actions:
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_OBSERVATION_CONTRADICTION",
            "Invariant checks exceed the declared example and action bounds.",
            details={
                "invariant": item_id,
                "checks": checks,
                "maximum": examples * actions,
            },
        )
    if violations > checks:
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_OBSERVATION_CONTRADICTION",
            "Invariant violations exceed recorded checks.",
            details={"invariant": item_id, "violations": violations, "checks": checks},
        )
    return violations, checks


def _invariant_trace(
    item_id: str, item: dict[str, Any], violations: int, actions: int
) -> list[str] | dict[str, Any]:
    trace = item["trace"]
    if (
        not isinstance(trace, list)
        or len(trace) > 200
        or not all(isinstance(step, str) and step for step in trace)
    ):
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_TRACE_INVALID",
            "A counterexample trace is not reproducible.",
        )
    if violations and not trace:
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_TRACE_INVALID",
            "A failing invariant requires a replay trace.",
        )
    if len(trace) > actions:
        return lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_OBSERVATION_CONTRADICTION",
            "Replay trace exceeds the reported maximum sequence length.",
            details={
                "invariant": item_id,
                "trace_actions": len(trace),
                "max_actions": actions,
            },
        )
    for step in trace:
        require_str(step, "trace.step")
    return trace


def _invariant_record_result(
    item: object,
    observed: dict[str, dict[str, Any]],
    examples: int,
    actions: int,
) -> tuple[str, dict[str, Any]] | dict[str, Any]:
    identity = _invariant_identity(item, observed)
    if not isinstance(identity, tuple):
        return identity
    item_id, normalized = identity
    counts = _invariant_counts(item_id, normalized, examples, actions)
    if not isinstance(counts, tuple):
        return counts
    violations, _checks = counts
    trace = _invariant_trace(item_id, normalized, violations, actions)
    if not isinstance(trace, list):
        return trace
    return item_id, {"violations": violations, "trace": trace}


def _invariants_result(
    artifact: dict[str, Any], expected: list[str], examples: int, actions: int
) -> tuple[dict[str, dict[str, Any]], dict[str, Any] | None]:
    invariants = artifact["invariants"]
    if not isinstance(invariants, list) or not 1 <= len(invariants) <= 128:
        return {}, lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_INVARIANTS_MISSING",
            "Approved workflow invariants were not all exercised.",
        )
    observed: dict[str, dict[str, Any]] = {}
    for item in invariants:
        result = _invariant_record_result(item, observed, examples, actions)
        if not isinstance(result, tuple):
            return {}, result
        item_id, observation = result
        observed[item_id] = observation
    missing = sorted(set(expected) - set(observed))
    if missing or set(observed) - set(expected):
        return {}, lane_result(
            "stateful_invariant",
            "INCOMPLETE",
            "STATEFUL_INVARIANTS_MISSING",
            "Approved workflow invariants were omitted.",
            details={"missing": missing},
        )
    return observed, None


def _terminal_result(
    observed: dict[str, dict[str, Any]],
    expected: list[str],
    examples: int,
    actions: int,
    seed: int,
) -> dict[str, Any]:
    failures = [
        {"id": item_id, **observed[item_id]}
        for item_id in expected
        if observed[item_id]["violations"] > 0
    ]
    if failures:
        return lane_result(
            "stateful_invariant",
            "FAIL",
            "STATEFUL_INVARIANT_VIOLATION",
            "A generated action sequence violated an approved business invariant.",
            details={
                "failures": failures,
                "examples": examples,
                "max_actions": actions,
                "seed": seed,
            },
        )
    return lane_result(
        "stateful_invariant",
        "PASS",
        "STATEFUL_INVARIANTS_HELD",
        "No violation was observed within the signed state-machine bounds.",
        details={
            "examples": examples,
            "max_actions": actions,
            "seed": seed,
            "invariants": expected,
        },
    )


@guarded_lane_evaluator("stateful_invariant")
def evaluate_stateful(
    artifact: dict[str, Any],
    config: dict[str, Any],
    *,
    engine: str,
    engine_version: str,
) -> dict[str, Any]:
    """Evaluate generated transition coverage, replay stability, and every approved business invariant."""
    validate_lane_policy("stateful_invariant", config)
    exact_keys(artifact, _ARTIFACT_KEYS)
    identity_error = _identity_result(artifact, engine, engine_version)
    if identity_error is not None:
        return identity_error
    examples, actions, seed, expected = _generation_bounds(artifact, config)
    coverage_error = _coverage_result(artifact, config, examples, actions)
    if coverage_error is not None:
        return coverage_error
    action_error = _action_result(artifact, config, examples, actions)
    if action_error is not None:
        return action_error
    observed, invariant_error = _invariants_result(
        artifact, expected, examples, actions
    )
    if invariant_error is not None:
        return invariant_error
    return _terminal_result(observed, expected, examples, actions, seed)


# Bound worker state to the exact repository snapshot before crediting a batch.
_STOCK_AST_PARSE = ast.parse
_WORKER_MODEL_CACHE: dict[tuple, tuple] = {}


def ast_disk_entries(path, max_bytes):
    """Read bounded structural fingerprints for the current cache format."""
    if path.is_symlink() or not path.is_file():
        return {}
    with path.open("rb") as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        return {}
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("v") != 3:
        return {}
    entries = doc.get("entries")
    return entries if isinstance(entries, dict) else {}


def write_ast_disk_entries(path, snapshot, max_bytes, replace):
    """Publish the bounded fingerprint snapshot by atomic replacement."""
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        raw = json.dumps({"v": 3, "entries": snapshot}, separators=(",", ":")).encode(
            "utf-8"
        )
        if len(raw) > max_bytes:
            return
        tmp = path.parent / f".astfp-{os.urandom(12).hex()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(tmp, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
            replace(tmp, path)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    except OSError:
        return


def _stock_worker_helpers(audit, own_fn):
    return (
        ast.parse is _STOCK_AST_PARSE
        and getattr(own_fn, "__module__", None)
        == "factoryline.credential_role_constructor_provider"
        and getattr(audit._oracle_tree_fingerprint, "__module__", None)
        == "factoryline.review_audits"
    )


def _sources_cache_digest(payload):
    if isinstance(payload, dict):
        if any(
            not isinstance(p, Path) or type(raw) is not bytes
            for p, raw in payload.items()
        ):
            return None
        parts = sorted(
            (str(p), hashlib.sha256(raw).hexdigest()) for p, raw in payload.items()
        )
        return hashlib.sha256(repr(parts).encode("utf-8")).hexdigest()
    if (
        isinstance(payload, tuple)
        and len(payload) == 2
        and isinstance(payload[0], dict)
        and isinstance(payload[1], dict)
        and payload[0].keys() == payload[1].keys()
    ):
        return _packed_sources_digest(payload[0], payload[1])
    return None


def _packed_sources_digest(bindings, packed):
    parts = []
    for p in sorted(bindings, key=str):
        entry, raw = bindings[p], packed[p]
        if (
            not isinstance(p, Path)
            or not isinstance(entry, tuple)
            or len(entry) != 2
            or type(entry[0]) is not int
            or type(entry[1]) is not bytes
            or type(raw) is not bytes
        ):
            return None
        parts.append(
            (str(p), entry[0], entry[1].hex(), hashlib.sha256(raw).hexdigest())
        )
    return hashlib.sha256(repr(parts).encode("utf-8")).hexdigest()


def _precomputed_cache_digest(precomputed):
    if precomputed is None:
        return ("none",)
    if not isinstance(precomputed, dict):
        return None
    parts = []
    for k, fp in precomputed.items():
        if (
            not isinstance(k, tuple)
            or len(k) != 2
            or not isinstance(k[0], Path)
            or type(k[1]) is not str
            or type(fp) is not str
        ):
            return None
        parts.append((str(k[0]), k[1], fp))
    parts.sort()
    return ("dict", hashlib.sha256(repr(parts).encode("utf-8")).hexdigest())


def _worker_cache_key(audit, workspace, raw_retained, model_paths, precomputed, own_fn):
    if (
        model_paths is None
        or not isinstance(workspace, Path)
        or not _stock_worker_helpers(audit, own_fn)
    ):
        return None
    src_dig = _sources_cache_digest(raw_retained)
    pre_dig = _precomputed_cache_digest(precomputed)
    if src_dig is None or pre_dig is None:
        return None
    return (
        workspace,
        src_dig,
        model_paths,
        pre_dig,
        own_fn,
        getattr(own_fn, "__code__", None),
        audit._oracle_tree_fingerprint,
    )


def _clear_worker_snapshot_sidecars(audit, snapshots):
    clear = getattr(getattr(audit, "contracts", None), "_clear_analysis_sidecars", None)
    for tree in snapshots.values():
        if clear is not None:
            clear(tree)
        for attr in ("_security_provider_events", "_security_helper_table"):
            if hasattr(tree, attr):
                delattr(tree, attr)


def _worker_cached_inputs(audit, key, items, workspace, own_fn):
    cached = _WORKER_MODEL_CACHE.get(key)
    if cached is None:
        return None
    retained, snapshots, fingerprints, selected = cached
    check_paths = {item[0] for item in items}
    for _, _, _, ctx in items:
        for name in ctx.get("_spawn_callback_pins", ()):
            check_paths.add(Path(name))
    for path in check_paths:
        tree = snapshots.get(path)
        if tree is None or audit._oracle_tree_fingerprint(tree) != fingerprints.get(
            path
        ):
            _WORKER_MODEL_CACHE.pop(key, None)
            return None
    _clear_worker_snapshot_sidecars(audit, snapshots)
    model = own_fn(workspace, snapshots, selected, fingerprints)
    if model is None:
        _WORKER_MODEL_CACHE.pop(key, None)
        return None
    return retained, snapshots, fingerprints, selected, model


def _spawn_snapshots(audit, retained, model_paths, precomputed=None):
    """Parse the parent's whole model so cross-file rules see every source."""
    snapshots, fingerprints = {}, {}
    known = precomputed or {}
    for path in model_paths:
        raw = retained.get(path)
        try:
            tree = ast.parse(raw)
        except (SyntaxError, ValueError, TypeError, RecursionError):
            continue
        sha = hashlib.sha256(raw).hexdigest()
        tree._oracle_source_sha256 = sha
        snapshots[path] = tree
        fp = known.get((path, sha))
        fingerprints[path] = (
            fp if fp is not None else audit._oracle_tree_fingerprint(tree)
        )
    return snapshots, fingerprints


def _spawn_replica_limit(retained, workers, _SPAWN_WIRE_BYTES):
    size = sum(map(len, retained.values()))
    if size <= _SPAWN_WIRE_BYTES:
        return workers
    return max(1, min(workers, workers * _SPAWN_WIRE_BYTES // size))


def _spawn_precomputed_fingerprints(source):
    """Extract (path, sha256) -> structural_ast_fingerprint pairs from a verified model."""
    fps = getattr(source, "producer_fingerprints", None)
    if not fps:
        return None
    inv = getattr(source, "inventory", {})
    return {
        (p, inv[p]): fp for p, fp in fps.items() if p in inv and isinstance(fp, str)
    }


def _resolve_worker_model(
    audit,
    workspace,
    raw_retained,
    model_paths,
    precomputed,
    items,
    own_fn,
    restore_fn,
    parse_snapshots,
    stock_loader,
):
    key = (
        _worker_cache_key(
            audit, workspace, raw_retained, model_paths, precomputed, own_fn
        )
        if stock_loader
        else None
    )
    if key is not None:
        hit = _worker_cached_inputs(audit, key, items, workspace, own_fn)
        if hit is not None:
            return (*hit, key, True)
    retained = restore_fn(raw_retained)
    if retained is None:
        return None
    parse = model_paths if model_paths is not None else [item[0] for item in items]
    snapshots, fingerprints = parse_snapshots(audit, retained, parse, precomputed)
    model, selected = None, None
    if model_paths is not None:
        if len(snapshots) != len(model_paths):
            return None
        selected = {path: retained.get(path) for path in snapshots}
        model = own_fn(workspace, snapshots, selected, fingerprints)
        if model is None:
            return None
    return retained, snapshots, fingerprints, selected, model, key, False


def _scan_worker_items(
    audit, workspace, retained, snapshots, fingerprints, patterns, items, shared, rebind
):
    rows = []
    for path, calls, bindings, context in items:
        context = {**context, **shared}
        tree = snapshots.get(path)
        if tree is None or not rebind(context, snapshots, fingerprints):
            return None
        args = patterns, retained.get(path), tree, fingerprints.get(path)
        rows.append(
            (
                path,
                audit._security_scan_file_snapshot(
                    workspace, path, calls, bindings, context, *args
                ),
            )
        )
    return rows


def _skip_scan_startup(stats, jobs, warm, clock):
    deadline = (stats or {}).get("_scan_deadline")
    return deadline is not None and (
        jobs <= 20 or (not warm and deadline - clock() < 20)
    )


def _checkpoint_chunk(
    payload,
    parse_snapshots,
    stock_loader,
    prepare_batch,
    settle_batch,
    audit,
    _own_security_snapshot,
    _restore_scan_sources,
    rebind,
    wire_bytes,
):
    """Scan one chunk in a spawned worker; return its rows and batch settle state."""
    workspace, raw_retained, patterns, security_only, configs, model_paths, items = (
        payload[:7]
    )
    precomputed = payload[7] if len(payload) > 7 else None
    resolved = _resolve_worker_model(
        audit,
        workspace,
        raw_retained,
        model_paths,
        precomputed,
        items,
        _own_security_snapshot,
        _restore_scan_sources,
        parse_snapshots,
        stock_loader,
    )
    if resolved is None:
        return None
    retained, snapshots, fingerprints, selected, model, cache_key, cache_hit = resolved
    model_out = {"source": model, "configuration_bytes": configs}
    shared = {
        "_security_source_context": (workspace, retained),
        "_security_launch_configs": configs,
        "_security_provider_mutation_cache": {},
        "_security_provider_batch_index": {},
        "_security_source_model": model,
    }
    skip_owner = cache_hit or (
        stock_loader
        and precomputed is None
        and model is not None
        and isinstance(workspace, Path)
        and _stock_worker_helpers(audit, _own_security_snapshot)
    )
    token = audit._SECURITY_ONLY_SCAN.set(bool(security_only))
    try:
        inputs = snapshots, fingerprints, retained
        with ExitStack() as stack:
            if skip_owner:
                stack.enter_context(audit._security_snapshot_analysis_batch(model_out))
            else:
                stack.enter_context(prepare_batch(audit, workspace, model_out, inputs))
                if model_out["source"] is not model:
                    return None
            rows = _scan_worker_items(
                audit,
                workspace,
                retained,
                snapshots,
                fingerprints,
                patterns,
                items,
                shared,
                rebind,
            )
            if rows is None:
                return None
            settle = settle_batch(model_out)
        if cache_key is not None and model is not None and selected is not None:
            _WORKER_MODEL_CACHE.clear()
            if sum(map(len, retained.values())) <= wire_bytes:
                _WORKER_MODEL_CACHE[cache_key] = (
                    retained,
                    snapshots,
                    fingerprints,
                    selected,
                )
        return rows, settle
    except (audit.RuntimeAuditError, audit.ReviewAuditError):
        if cache_key is not None:
            _WORKER_MODEL_CACHE.pop(cache_key, None)
        return None
    finally:
        audit._SECURITY_ONLY_SCAN.reset(token)


class _LocalScanError(Exception):
    """Wrap parent work-stealing scan_fn errors so healthy spawn pools are not retired."""

    def __init__(self, cause: BaseException):
        super().__init__(str(cause))
        self.cause = cause


def _drain_ready_futures(pending, ready, parts, progress):
    failed = False
    for future in ready:
        idx = pending.pop(future)
        part = parts[idx] = future.result()
        if part is None:
            failed = True
        else:
            for path, row in part[0]:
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
    for item in chunk[6]:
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


def _collect_windowed_batches(pool, chunks, local, max_in_flight, runner, progress):
    """Stream sub-chunks with <= max_in_flight child futures and parent work-stealing."""
    from concurrent.futures import FIRST_COMPLETED, wait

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
        for future in pending:
            future.cancel()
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
    return "Resolve each listed finding and rerun this deterministic scan before release review."


def _fast_implementation_mock_findings(
    relative: str,
    tree: ast.Module,
    parents: dict[ast.AST, ast.AST],
    module_aliases: dict[str, str],
    mock_apis: Any,
    scope_aliases_fn: Any,
    call_name_fn: Any,
    fixture_scope_fn: Any,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    fn_types = (ast.FunctionDef, ast.AsyncFunctionDef)
    scope_types = (*fn_types, ast.ClassDef, ast.Lambda)
    stack: list[tuple[ast.AST, bool, dict[str, str]]] = [
        (tree, False, scope_aliases_fn(tree, module_aliases))
    ]
    while stack:
        node, in_test, aliases = stack.pop()
        if isinstance(node, ast.Call) and not in_test:
            api = call_name_fn(node.func, aliases)
            if api in mock_apis:
                findings.append(
                    {
                        "code": "QUALITY_PRODUCTION_MOCK",
                        "severity": "MEDIUM",
                        "path": relative,
                        "line": node.lineno,
                        "column": node.col_offset,
                        "message": "Production code constructs or applies a test-mocking API; review whether this is an intentional adapter seam.",
                        "facts": {
                            "rule": "production-mock-provenance",
                            "api": api,
                            "intent": "UNKNOWN_REVIEW_REQUIRED",
                            "action": "Confirm the mocked dependency is an intentional production seam and not placeholder behavior.",
                        },
                    }
                )
        if isinstance(node, scope_types):
            in_test = in_test or (
                isinstance(node, fn_types)
                and (node.name.startswith("test_") or fixture_scope_fn(node, parents))
            )
            aliases = scope_aliases_fn(node, aliases)
        for child in ast.iter_child_nodes(node):
            stack.append((child, in_test, aliases))
    return findings


def _scope_has_import_or_global(scope: ast.AST, memo: dict[str, Any]) -> bool:
    flags = memo.setdefault("scope_imp", {})
    if scope in flags:
        return flags[scope]
    skip = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    hit, pending = False, list(getattr(scope, "body", ()))
    while pending:
        node = pending.pop()
        if isinstance(node, skip):
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal)):
            hit = True
            break
        pending.extend(ast.iter_child_nodes(node))
    flags[scope] = hit
    return hit


def _prepare_test_oracle_scan(
    audit: Any,
    relative: str,
    tree: ast.AST,
    context: dict[str, Any],
    test_file_patterns: Any,
):
    oracle_aliases = audit._scope_security_aliases(
        audit._module_security_aliases(tree), tree
    )
    unittest_methods = audit._unittest_test_methods(tree, oracle_aliases)
    for cls in tree.body:
        if isinstance(cls, ast.ClassDef) and cls.name in context.get("mixins", ()):
            unittest_methods.update(id(method) for method in cls.body)
    inherited = audit._pytest_inherited_method_ids(
        tree, context.get("pytest_inherited", set())
    )
    pytest_file = audit._pytest_file_matches(
        relative, audit._pytest_collection_settings(test_file_patterns)["python_files"]
    )
    if not (unittest_methods or inherited or pytest_file):
        tree.__dict__.pop("_oracle_async_runner_fixtures", None)
        tree.__dict__.pop("_oracle_mock_fixture_provenance", None)
        return False, oracle_aliases, set(), set(), unittest_methods, {}, inherited
    tree._oracle_async_runner_fixtures = context.get("async_runner_fixtures", {})
    tree._oracle_mock_fixture_provenance = context.get("mock_fixture_provenance", {})
    helper_memo: dict = {}
    local_helpers = audit._local_assertion_helpers(
        tree, oracle_aliases, memo=helper_memo
    )
    helpers = local_helpers | set(context.get("helpers", ()))
    weak = audit._local_weak_assertion_helpers(
        tree, oracle_aliases, strong_helpers=local_helpers, memo=helper_memo
    ) | set(context.get("weak_helpers", ()))
    class_helpers = audit._class_oracle_helpers(tree, oracle_aliases, unittest_methods)
    return (
        True,
        oracle_aliases,
        helpers,
        weak,
        unittest_methods,
        class_helpers,
        inherited,
    )
