"""State-machine evidence evaluation; native engines generate, CF decides."""

from __future__ import annotations

import ast
from weakref import WeakKeyDictionary
import hashlib
import json
import os
from contextlib import ExitStack
from pathlib import Path
from . import record_fresh_ast, release_tree_sidecars, worker_budget as budget
from .runtime_audit_recovery import (
    PinnedLocation as PinnedLocation,
    pin_causal_span as pin_causal_span,
    _confirmed_pin,
    _pin_path_matches,
    database_note as database_note,
    record_database_note as record_database_note,
    _security_scan_action_summary as _security_scan_action_summary,
    _LocalScanError as _LocalScanError,
    _ScanDrainTimeout as _ScanDrainTimeout,
    _collect_windowed_batches as _collect_windowed_batches,
    _drain_ready_futures as _drain_ready_futures,
    _drain_scan_siblings as _drain_scan_siblings,
    _use_windowed_dispatch as _use_windowed_dispatch,
)
from typing import Any, NamedTuple
from functools import partial

from .runtime_audit_common import (
    exact_keys,
    guarded_lane_evaluator,
    lane_result,
    require_int,
    require_str,
    require_unique_strings,
)
from .runtime_audit_policy import validate_lane_policy


_incomplete = partial(lane_result, "stateful_invariant", "INCOMPLETE")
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
        return _incomplete(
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
    stable = artifact["replay_stable"] is True
    if not stable or artifact["examples_isolated"] is not True:
        return _incomplete(
            "STATEFUL_REPLAY_UNSTABLE",
            "Stateful replay or example isolation was not demonstrated.",
        )
    if examples < config["min_examples"] or actions < config["min_actions"]:
        return _incomplete(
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
        return _incomplete(
            "STATEFUL_ACTION_MISSING",
            "Approved transitions were omitted.",
        )
    if any(
        require_int(count, "action_count", minimum=0, maximum=200000) == 0
        for count in counts.values()
    ):
        return _incomplete(
            "STATEFUL_ACTION_UNEXERCISED",
            "A required transition was never exercised.",
        )
    observed_actions = sum(counts.values())
    if observed_actions > examples * actions:
        return _incomplete(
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
        return _incomplete(
            "STATEFUL_ARTIFACT_INVALID",
            "An invariant record is malformed.",
        )
    exact_keys(item, {"id", "violations", "trace", "checks"})
    item_id = require_str(item["id"], "invariant.id")
    if item_id in observed:
        return _incomplete(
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
        return _incomplete(
            "STATEFUL_INVARIANT_UNEXERCISED",
            "Every generated example must evaluate each approved invariant "
            "at least once.",
            details={"invariant": item_id, "checks": checks, "minimum": examples},
        )
    if checks > examples * actions:
        return _incomplete(
            "STATEFUL_OBSERVATION_CONTRADICTION",
            "Invariant checks exceed the declared example and action bounds.",
            details={
                "invariant": item_id,
                "checks": checks,
                "maximum": examples * actions,
            },
        )
    if violations > checks:
        return _incomplete(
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
        return _incomplete(
            "STATEFUL_TRACE_INVALID",
            "A counterexample trace is not reproducible.",
        )
    if violations and not trace:
        return _incomplete(
            "STATEFUL_TRACE_INVALID",
            "A failing invariant requires a replay trace.",
        )
    if len(trace) > actions:
        return _incomplete(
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
    violations = counts[0]
    trace = _invariant_trace(item_id, normalized, violations, actions)
    if not isinstance(trace, list):
        return trace
    return item_id, {"violations": violations, "trace": trace}


def _invariants_result(
    artifact: dict[str, Any], expected: list[str], examples: int, actions: int
) -> tuple[dict[str, dict[str, Any]], dict[str, Any] | None]:
    invariants = artifact["invariants"]
    if not isinstance(invariants, list) or not 1 <= len(invariants) <= 128:
        return {}, _incomplete(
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
        return {}, _incomplete(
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
    """Evaluate transition coverage, replay stability and approved invariants."""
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
_WORKER_PARSE_CACHE: dict[tuple, tuple] = {}
_WORKER_BATCH_INDEX: dict[tuple, dict] = {}


def _resident_scan_wire(retained, replicas):
    """A single worker can address its own verified snapshot without another upload."""
    stats = budget._SCAN_STATS.get() or {}
    identity = stats.get("_resident_scan")
    if replicas != 1 or not identity:
        return None
    owner, digest, wire = identity
    pool = budget._SPAWN_POOL
    if owner != id(pool) or not digest or digest != _sources_cache_digest(retained):
        stats["_resident_miss"] = "pool or source changed"
        return None
    if stats.get("worker_prefetch") == "pending":
        remaining = stats.get("_scan_deadline", 0) - budget.monotonic()
        if remaining >= 30:
            pool._resident_ready.wait(min(5, remaining - 30))
    if stats.get("worker_prefetch") == "ready" and pool is budget._SPAWN_POOL:
        return wire
    return None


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
    src_dig = (
        raw_retained
        if type(raw_retained) is str
        else _sources_cache_digest(raw_retained)
    )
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


def _worker_chunk_paths(items):
    check_paths = {item[0] for item in items}
    for _, _, _, ctx in items:
        for name in ctx.get("_spawn_callback_pins", ()):
            check_paths.add(Path(name))
    return check_paths


def _verify_worker_chunk_paths(audit, snapshots, fingerprints, items):
    """Verify exact tree fingerprints for every item and callback pin in this chunk."""
    check_paths = _worker_chunk_paths(items)
    for path in check_paths:
        tree = snapshots.get(path)
        if tree is None or audit._oracle_tree_fingerprint(tree) != fingerprints.get(
            path
        ):
            return None
    return check_paths


def _worker_cached_inputs(audit, key, items, workspace, own_fn):
    cached = _WORKER_MODEL_CACHE.get(key)
    if cached is None:
        return None
    retained, snapshots, fingerprints, selected = cached
    if _verify_worker_chunk_paths(audit, snapshots, fingerprints, items) is None:
        _WORKER_MODEL_CACHE.pop(key, None)
        _WORKER_BATCH_INDEX.pop(key, None)
        return None
    _clear_worker_snapshot_sidecars(audit, snapshots)
    model = own_fn(workspace, snapshots, selected, fingerprints)
    if model is None:
        _WORKER_MODEL_CACHE.pop(key, None)
        _WORKER_BATCH_INDEX.pop(key, None)
        return None
    return retained, snapshots, fingerprints, selected, model


# Private, tree-lifetime evidence from the stock parser, never AST sidecars.
def _database_utf8(data):
    """The DB worker parses decoded text. Keep BOMs and source codecs local."""
    import io
    import tokenize

    try:
        return tokenize.detect_encoding(io.BytesIO(data).readline)[0] == "utf-8"
    except (SyntaxError, UnicodeError):
        return False


_PROVIDER_ROOTS = WeakKeyDictionary()


def remember_import_roots(tree, raw, digest):
    """Overestimate import roots reachable by the stock alias reader."""
    if (
        ast.parse is not _STOCK_AST_PARSE
        or type(tree) is not ast.Module
        or type(raw) is not bytes
        or not _database_utf8(raw)
    ):
        return
    roots, stack = set(), [tree]
    while stack:
        node = stack.pop()
        if type(node) in (ast.Import, ast.ImportFrom):
            module = getattr(node, "module", None)
            roots.update((module or item.name).partition(".")[0] for item in node.names)
        else:
            for field in ("body", "orelse", "handlers", "finalbody", "cases"):
                suite = getattr(node, field, None)
                if type(suite) is list:
                    stack.extend(suite)
    _PROVIDER_ROOTS[tree] = digest, frozenset(roots)


def _owned_import_roots(epoch, sources):
    model = epoch.index
    if not model.bounded or sources.keys() != model.snapshots.keys():
        return None
    if any(type(raw) is not bytes for raw in sources.values()):
        return None
    bindings = tuple(sources.items()), tuple(model.snapshots.items())
    cached = getattr(epoch, "_all_provider_roots", None)
    if cached and cached[0] == bindings:
        return cached[1]
    roots = set()
    for path, raw in bindings[0]:
        tree = model.snapshots[path]
        digest, names = _PROVIDER_ROOTS.get(tree, (None, None))
        if not digest or epoch.provider_digests.get(raw) != digest:
            return None
        roots.update(names)
    epoch._all_provider_roots = bindings, frozenset(roots)
    return epoch._all_provider_roots[1]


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
        if ast.parse is _STOCK_AST_PARSE:
            remember_import_roots(tree, raw, sha)
        snapshots[path] = tree
        fp = known.get((path, sha))
        fingerprints[path] = (
            fp if fp is not None else audit._oracle_tree_fingerprint(tree)
        )
        if ast.parse is _STOCK_AST_PARSE and fp is None:
            record_fresh_ast(tree, sha, fingerprints[path])
    return snapshots, fingerprints


def _spawn_replica_limit(retained, workers, _SPAWN_WIRE_BYTES):
    size = sum(map(len, retained.values()))
    if size <= _SPAWN_WIRE_BYTES:
        return workers
    return max(1, min(workers, workers * _SPAWN_WIRE_BYTES // size))


def _late_parent_rows(jobs, retained, scan, replicas):
    """Checkpoint short jobs first for serial runs or a small unsplittable tail."""

    stats = budget._SCAN_STATS.get() or {}
    deadline = stats.get("_scan_deadline")
    if (
        replicas > 1
        or scan is None
        or deadline is None
        or not stats.get("keep_row")
        or (replicas == 1 and (len(jobs) >= 64 or deadline - budget.monotonic() >= 30))
    ):
        return None
    # The single child cannot report a partial bucket. Checkpoint each file
    # against the already verified parent model, retaining canonical row order.
    reason = stats.get("_resident_miss") or stats.get("worker_prefetch", "absent")
    why = stats.get("_spawn_miss", "no spawn")
    budget.scan_progress(phase=f"Python parent analysis ({why}, prefetch: {reason})")
    rows = [None] * len(jobs)
    for index in sorted(
        range(len(jobs)), key=lambda i: len(retained.get(jobs[i][0]) or b"")
    ):
        job = jobs[index]
        rows[index] = job[0], budget.scan_file_progress(job[0], scan(*job))
    return rows


def _spawn_precomputed_fingerprints(source):
    """Extract structural AST fingerprints indexed by path and SHA-256."""
    fps = getattr(source, "producer_fingerprints", None)
    if not fps:
        return None
    inv = getattr(source, "inventory", {})
    return {
        (p, inv[p]): fp for p, fp in fps.items() if p in inv and isinstance(fp, str)
    }


def _take_preparsed_snapshot(workspace, key, parse_snapshots, own_fn):
    if parse_snapshots is not _spawn_snapshots:
        return None
    hit = _WORKER_PARSE_CACHE.pop((workspace, key[1]), None)
    if hit is None:
        return None
    retained, parsed, actual = hit
    paths = key[2]
    if not all(p in parsed for p in paths):
        return None
    snapshots = {p: parsed[p] for p in paths}
    fingerprints = {p: actual[p] for p in paths}
    selected = {p: retained[p] for p in paths}
    model = own_fn(workspace, snapshots, selected, fingerprints)
    if model is None:
        return None
    return retained, snapshots, fingerprints, selected, model, key, False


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
        parsed = _take_preparsed_snapshot(workspace, key, parse_snapshots, own_fn)
        if parsed is not None:
            return parsed
    # Evict before expanding another model, including on invalid packed input.
    _WORKER_MODEL_CACHE.clear()
    _WORKER_PARSE_CACHE.clear()
    _WORKER_BATCH_INDEX.clear()
    if type(raw_retained) is str:
        # A missed reference carries no bytes. Return to the verified parent.
        return None
    retained = restore_fn(raw_retained)
    if retained is None:
        return None
    parse = model_paths if model_paths is not None else [item[0] for item in items]
    # Use independent digests on the first worker batch, including every provider.
    known = None if stock_loader and model_paths is not None else precomputed
    snapshots, fingerprints = parse_snapshots(audit, retained, parse, known)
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
        row = audit._security_scan_file_snapshot(
            workspace, path, calls, bindings, context, *args
        )
        release_tree_sidecars(tree)
        rows.append((path, row))
    return rows


def _skip_scan_startup(stats, jobs, warm, clock):
    deadline = (stats or {}).get("_scan_deadline")
    if deadline is None:
        return False
    if jobs <= 20:
        # A prepared pool can share heavy tails. Late retries checkpoint locally.
        return not warm or jobs < 4 or deadline - clock() < 30
    return not warm and deadline - clock() < 20


def _cacheable_replica(payload, retained, wire_bytes):
    size = sum(map(len, retained.values()))
    # Only the bounded subprocess pool can keep a validated compressed model.
    # _restore_scan_sources still enforces both wire and expanded size limits.
    return size <= wire_bytes or (
        isinstance(payload, (tuple, str)) and size == budget._SCAN_REPLICA_BYTES
    )


def _worker_owner_skip(
    audit,
    workspace,
    cache_hit,
    stock_loader,
    precomputed,
    model,
    snapshots,
    fingerprints,
    items,
    own_fn,
):
    """Return (skip_owner, verified_paths, rejected) for a worker chunk."""
    if cache_hit:
        # _worker_cached_inputs just rehashed this chunk, not the whole model.
        return True, _worker_chunk_paths(items), False
    stock_fresh = (
        stock_loader
        and model is not None
        and isinstance(workspace, Path)
        and _stock_worker_helpers(audit, own_fn)
    )
    if not stock_fresh:
        return False, None, False
    if precomputed is None:
        return True, None, False
    for path, tree in snapshots.items():
        pin = (path, tree._oracle_source_sha256)
        supplied = precomputed.get(pin)
        if supplied is not None and supplied != fingerprints.get(path):
            return False, None, True
    verified = _verify_worker_chunk_paths(audit, snapshots, fingerprints, items)
    return (True, verified, False) if verified is not None else (False, None, True)


def _store_worker_model_cache(
    cache_key,
    model,
    selected,
    raw_retained,
    retained,
    snapshots,
    fingerprints,
    wire,
    batch_index,
):
    if cache_key is not None and model is not None and selected is not None:
        _WORKER_MODEL_CACHE.clear()
        _WORKER_BATCH_INDEX.clear()
        if _cacheable_replica(raw_retained, retained, wire):
            _WORKER_MODEL_CACHE[cache_key] = (
                retained,
                snapshots,
                fingerprints,
                selected,
            )
            _WORKER_BATCH_INDEX[cache_key] = batch_index


def _run_checkpoint_batch(
    audit,
    workspace,
    model,
    model_out,
    retained,
    snapshots,
    fingerprints,
    patterns,
    items,
    shared,
    rebind,
    skip_owner,
    cache_hit,
    precomputed,
    verified_paths,
    prepare_batch,
    settle_batch,
    seed_epoch,
):
    inputs = snapshots, fingerprints, retained
    with ExitStack() as stack:
        if skip_owner:
            stack.enter_context(audit._security_snapshot_analysis_batch(model_out))
            if not cache_hit or precomputed is not None:
                seed_epoch(audit, model, snapshots, fingerprints, verified_paths)
        else:
            stack.enter_context(prepare_batch(audit, workspace, model_out, inputs))
            if model_out["source"] is not model:
                return None
        scan_args = audit, workspace, retained, snapshots, fingerprints
        rows = _scan_worker_items(*scan_args, patterns, items, shared, rebind)
        if rows is None:
            return None
        return rows, settle_batch(model_out)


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
    seed_epoch,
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
    batch_index = (_WORKER_BATCH_INDEX.get(cache_key) if cache_hit else None) or {}
    model_out = {"source": model, "configuration_bytes": configs}
    shared = {
        "_security_source_context": (workspace, retained),
        "_security_launch_configs": configs,
        "_security_provider_mutation_cache": {},
        "_security_provider_batch_index": batch_index,
        "_security_source_model": model,
    }
    skip_owner, verified_paths, rejected = _worker_owner_skip(
        audit,
        workspace,
        cache_hit,
        stock_loader,
        precomputed,
        model,
        snapshots,
        fingerprints,
        items,
        _own_security_snapshot,
    )
    if rejected:
        _WORKER_BATCH_INDEX.pop(cache_key, None)
        return None
    token = audit._SECURITY_ONLY_SCAN.set(bool(security_only))
    committed = False
    try:
        outcome = _run_checkpoint_batch(
            audit,
            workspace,
            model,
            model_out,
            retained,
            snapshots,
            fingerprints,
            patterns,
            items,
            shared,
            rebind,
            skip_owner,
            cache_hit,
            precomputed,
            verified_paths,
            prepare_batch,
            settle_batch,
            seed_epoch,
        )
        if outcome is None:
            return None
        _store_worker_model_cache(
            cache_key,
            model,
            selected,
            raw_retained,
            retained,
            snapshots,
            fingerprints,
            wire_bytes,
            batch_index,
        )
        committed = True
        return outcome
    except (audit.RuntimeAuditError, audit.ReviewAuditError):
        _WORKER_MODEL_CACHE.pop(cache_key, None)
        return None
    finally:
        if not committed:
            _WORKER_BATCH_INDEX.pop(cache_key, None)
        audit._SECURITY_ONLY_SCAN.reset(token)


def _refill_scan_pool(pool, run_chunk, chunks, remaining, pending, target):
    while remaining and len(pending) < target:
        cidx = remaining.pop(0)
        pending[pool.submit(run_chunk, chunks[cidx])] = cidx


def _run_parent_bucket(
    chunk, job_map, scan_one, retained, progress, pending, drain, refill
):
    rows = []
    jobs = sorted(
        (job_map[i[0]] for i in chunk[6]),
        key=lambda j: len(retained[j[0]]),
    )
    for job in jobs:
        row = scan_one(*job)
        progress(job[0], row)
        rows.append((job[0], row))
        if (done := [f for f in pending if f.done()]) and drain(done):
            return None
        refill()
    return rows


def _collect_scan_batches_impl(
    pool, chunks, local, run_chunk, progress, settle, as_completed
):
    chunks = list(chunks)
    pending, parts = {}, [None] * len(chunks)
    use_parent = bool(
        local
        and local[1] is not None
        and len(chunks) >= 2
        and len(local[0]) >= 2 * len(chunks)
    )

    def drain(ready):
        return _drain_ready_futures(pending, ready, parts, progress, stop_on_error=True)

    try:
        if not use_parent:
            for index, chunk in enumerate(chunks):
                pending[pool.submit(run_chunk, chunk)] = index
            drain(as_completed(pending))
            return parts
        job_map, scan_one, retained = {j[0]: j for j in local[0]}, local[1], local[2]
        slot = max(range(len(chunks)), key=lambda i: len(chunks[i][6]))
        remaining = [i for i in range(len(chunks)) if i != slot]
        max_w = getattr(pool, "_max_workers", None)
        dynamic = len(chunks) > 4 and isinstance(max_w, int) and max_w > 0
        target = min(len(remaining), max_w) if dynamic else len(remaining)

        def refill():
            _refill_scan_pool(pool, run_chunk, chunks, remaining, pending, target)

        refill()
        parent_queue = [slot]
        while parent_queue:
            idx = parent_queue.pop(0)
            rows = _run_parent_bucket(
                chunks[idx],
                job_map,
                scan_one,
                retained,
                progress,
                pending,
                drain,
                refill,
            )
            if rows is None:
                return parts
            parts[idx] = (rows, None)
            if dynamic and remaining:
                parent_queue.append(remaining.pop())
        drain(as_completed(pending))
    finally:
        settle(pending)
    return parts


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


def _eligible_pin(item, path):
    states = [item[k] for k in ("status", "verdict") if k in item]
    if not states or not all(
        isinstance(s, str)
        and s.lower() in {"confirmed", "block", "alert", "true_positive"}
        for s in states
    ):
        return False
    if any(item.get(k) for k in ("dropped", "rejected", "abstained", "ambiguous")):
        return False
    if "confirmed" in item and item["confirmed"] is not True:
        return False
    return "original_line" not in item and _pin_path_matches(item, path)


def reanchor_confirmed_findings(
    findings, *, source, target_file, pr_diff_lines=(), max_span_lines=12
) -> list[dict[str, Any]]:
    """Copy findings and annotate only confirmed locations in this source."""
    return [
        _confirmed_pin(dict(item), source, target_file, pr_diff_lines, max_span_lines)
        if _eligible_pin(item, target_file)
        else dict(item)
        for item in findings
    ]


class CoverageSummary(NamedTuple):
    files_line: str
    semantic_status: str
    semantic_line: str
    partial_lanes: tuple[str, ...]
    exit_code: int


def summarize_scan_coverage(
    *,
    language,
    files_audited,
    files_total,
    lane_statuses,
    blocking_findings,
    database_context="COMPLETE",
    strict=False,
):
    """A full inventory alone never establishes semantic coverage."""
    ok = {"complete", "full", "ok", "not_applicable"}
    lanes = {k for k, v in lane_statuses.items() if str(v).lower() not in ok}
    if database_context not in {"COMPLETE", "NOT_APPLICABLE"}:
        lanes.add("database_context")
    if not 0 < files_audited == files_total:
        lanes.add("inventory")
    state = "complete" if not lanes else "partial" if files_audited else "limited"
    detail = f" ({', '.join(sorted(lanes))})" if lanes else ""
    return CoverageSummary(
        f"{language} files visited: {files_audited}/{files_total}",
        state,
        f"Semantic coverage: {state}{detail}",
        tuple(sorted(lanes)),
        2 if blocking_findings or (strict and lanes) else 4 if lanes else 0,
    )
