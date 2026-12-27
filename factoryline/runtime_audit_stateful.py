"""State-machine evidence evaluation; native engines generate, CF decides."""

from __future__ import annotations

import ast
from weakref import WeakKeyDictionary
import atexit
from concurrent.futures import FIRST_COMPLETED, CancelledError, wait
from multiprocessing import Pipe
from functools import lru_cache
from importlib import import_module
from time import perf_counter
import math
import sqlite3
import stat
import unicodedata
from collections import namedtuple
from concurrent.futures import ProcessPoolExecutor, as_completed
from time import monotonic
import hashlib
import json
import os
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from pathlib import Path
from . import worker_budget as budget
from .failure_guidance import only_untraced_database_gaps
from typing import Any

from .runtime_audit_common import (
    RuntimeAuditError,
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
_WORKER_PARSE_CACHE: dict[tuple, tuple] = {}


def _provider_mod():
    from . import credential_role_constructor_provider as mod

    return mod


def _worker_gc_budget(size):
    from .atomic_review_audit import _scan_gc_budget

    return _scan_gc_budget(size)


def _warm_paths(paths, stop, deadline):
    # EOF on this task's private pipe cancels only its own speculative work.
    for path in paths:
        if monotonic() >= deadline or stop.poll():
            raise CancelledError
        yield path
    if monotonic() >= deadline or stop.poll():
        raise CancelledError


def _warm_worker_model(
    workspace, raw_retained, model_paths, wire_bytes, stop=None, deadline=None
):
    """Apply the same bounded GC policy as a normal scan on worker startup."""
    if not isinstance(model_paths, tuple):
        return False
    paths = model_paths if stop is None else _warm_paths(model_paths, stop, deadline)
    with _worker_gc_budget(len(model_paths)):
        try:
            return budget.run_scan_child(
                _preparse_worker_model, workspace, raw_retained, paths, wire_bytes
            )
        except (CancelledError, OSError, EOFError):
            return False


def _preparse_worker_model(workspace, raw_retained, model_paths, wire_bytes):
    if ast.parse is not _STOCK_AST_PARSE or not isinstance(workspace, Path):
        return False
    src_dig = _sources_cache_digest(raw_retained)
    if src_dig is None:
        return False
    key = (workspace, src_dig)
    if key in _WORKER_PARSE_CACHE:
        return True
    # Evict any resident model before expanding a new snapshot (1 replica max).
    _WORKER_MODEL_CACHE.clear()
    _WORKER_PARSE_CACHE.clear()
    retained = _provider_mod()._restore_scan_sources(raw_retained)
    if retained is None or not _cacheable_replica(raw_retained, retained, wire_bytes):
        return False
    from . import review_audits as audit

    snapshots, actual = _spawn_snapshots(audit, retained, model_paths)
    _WORKER_PARSE_CACHE[key] = (retained, snapshots, actual)
    return True


_MODEL_TASKS = ContextVar("model_warmup", default=None)


@contextmanager
def model_warmup_scope():
    """Own speculative work even when the parent leaves before file dispatch."""
    with ExitStack() as tasks:
        token = _MODEL_TASKS.set(tasks)
        try:
            yield
        finally:
            _MODEL_TASKS.reset(token)


def _finish_model_warmup(sender, future, stats):
    sender.close()
    if not future.done() and not future.cancel():
        # A shared executor can be serving unrelated scans. Only wait for our task.
        wait(
            [future], timeout=min(1.0, max(0.0, stats["_scan_deadline"] - monotonic()))
        )


def _submit_warmup(pool, stats, *args):
    tasks = _MODEL_TASKS.get()
    if tasks is None:
        return pool.submit(_warm_worker_model, *args)
    receiver, sender = Pipe(duplex=False)
    try:
        future = pool.submit(
            _warm_worker_model, *args, receiver, stats["_scan_deadline"]
        )
    except BaseException:
        receiver.close()
        sender.close()
        raise
    # The feeder thread still needs the handle after submit() returns.
    future.add_done_callback(lambda _: receiver.close())
    tasks.callback(_finish_model_warmup, sender, future, stats)
    return future


def _model_prefetch_slot(busy, retained, workers, work, provider):
    if busy:
        # A single-replica executor runs the warmup behind the writer. Use
        # the same wire image and keep the parent free to continue parsing.
        if not isinstance(busy, tuple) or len(busy) != 4:
            return None
        pool, _, packed, replicas = busy
        if replicas > _spawn_replica_limit(
            retained, workers, provider._SPAWN_WIRE_BYTES
        ):
            return None
    else:
        replicas, packed = provider._spawn_sources(retained, workers, parent=True)
        if packed is None or replicas < 1:
            return None
        pool = budget.persistent_spawn_pool(replicas, replica_bytes=work)
    if getattr(pool, "_max_workers", replicas) > replicas:
        return None
    return pool, packed


def prefetch_worker_model(root, files, retained, stats, *, busy=False):
    """Warm one spawn worker's ASTs in parallel with parent prep within replica limits."""
    from .audit_action_refs import scan_workers, spawn_scan_workers

    if (
        not stats
        or len(files) < 64
        or budget.spawn_pool_failure() is not None
        or scan_workers(len(files)) > 1
    ):
        return None
    deadline = stats.get("_scan_deadline")
    if not deadline or deadline - budget.monotonic() < 25:
        return None
    try:
        work = sum(map(len, retained.values()))
        workers = spawn_scan_workers(len(files), work)
        if workers < 2:
            return None
        provider = _provider_mod()
        slot = _model_prefetch_slot(busy, retained, workers, work, provider)
        if slot is None:
            return None
        pool, packed = slot
        try:
            future = _submit_warmup(
                pool, stats, root, packed, tuple(files), provider._SPAWN_WIRE_BYTES
            )
        except (OSError, RuntimeError) as exc:
            budget.retire_spawn_pool(f"{type(exc).__name__}: {exc}", expected=pool)
            return None

        identity = _prefetch_identity(pool, retained, packed)
        future.add_done_callback(lambda task: _observe_prefetch(stats, task, identity))
        return future
    except (OSError, ValueError, RuntimeError, TypeError):
        return None


def _prefetch_identity(pool, retained, packed):
    """Bind an already allocated, compressed replica to its source bytes."""
    if getattr(pool, "_max_workers", 0) == 1 and isinstance(packed, tuple):
        return id(pool), _sources_cache_digest(retained), _sources_cache_digest(packed)
    return None


def _resident_scan_wire(retained, replicas):
    """A single worker can address its own verified snapshot without another upload."""
    stats = budget._SCAN_STATS.get() or {}
    identity = stats.get("_resident_scan")
    if replicas != 1 or not identity or stats.get("worker_prefetch") != "ready":
        return None
    owner, digest, wire = identity
    if (
        owner == id(budget._SPAWN_POOL)
        and digest
        and digest == _sources_cache_digest(retained)
    ):
        return wire
    return None


def _observe_prefetch(stats, task, identity=None):
    """A miss still parses the complete worker model during dispatch."""
    try:
        stats["_resident_scan"] = identity
        stats["worker_prefetch"] = "ready" if task.result() else "miss"
    except Exception:  # noqa: BLE001 - never credit a failed speculative task
        stats["worker_prefetch"] = "failed"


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


_DB_PREFETCH_MIN_BYTES = 8 * 1024 * 1024


def _prepare_python_database(root, payload, dialect):
    """Warm only the authenticated projection. No worker report is accepted here."""
    from .intent_quality import database_structure

    captured = _provider_mod()._restore_scan_sources(payload)
    if captured:
        sources = {p.relative_to(root).as_posix(): v for p, v in captured.items()}
        with _worker_gc_budget(len(sources)):
            database_structure(sources, dialect)


def _database_utf8(data):
    """The DB worker parses decoded text. Keep BOMs and source codecs local."""
    import io
    import tokenize

    try:
        return tokenize.detect_encoding(io.BytesIO(data).readline)[0] == "utf-8"
    except (SyntaxError, UnicodeError):
        return False


def _prefetch_database_inputs(root, files, retained):
    from . import intent_quality as iq, context_protocol_audit as cache
    from .context_efficiency import _database_sql_paths

    if (
        len(files) != len(retained)
        or len(files) > 1024
        or any(type(retained.get(p)) is not bytes for p in files)
        or sum(map(len, retained.values())) < _DB_PREFETCH_MIN_BYTES
        or not cache.disk_runtime_clean(iq._DB_CACHE, iq._DB_CACHE_ORIGINAL)
        or cache._namespace_dir("db", create=True) is None
        or not all(map(_database_utf8, retained.values()))
        or (root / "factory.database.json").exists()
        or (root / "factory.database.json").is_symlink()
        or any(_database_sql_paths(root))
    ):
        return None
    sources = {p.relative_to(root).as_posix(): v for p, v in retained.items()}
    if not any(sig in data for data in sources.values() for sig in iq._DB_SIGNALS):
        return None
    dialect = "sqlite" if iq._sqlite_only_sources(sources) else "postgres"
    probe = iq._database_structure(sources, dialect, None, cache_only=True)
    return dialect if probe.get("_deferred_cache_miss") else None


def prefetch_python_database(root, files, retained, stats):
    """Overlap large cold projections with syntax work in an existing scan pool."""
    deadline = (stats or {}).get("_scan_deadline")
    if (
        not deadline
        or deadline - budget.monotonic() < 20
        or not budget.spawn_pool_running()
    ):
        return None
    try:
        dialect = _prefetch_database_inputs(root, files, retained)
        if not dialect:
            return None
        workers = budget.optimal_worker_count(
            "process_pool", items=len(files), env_var="FACTORY_SCAN_WORKERS", cap=8
        )
        if workers < 2:
            return None
        replicas, packed = _provider_mod()._spawn_sources(
            retained, workers, parent=True
        )
        if packed is not None:
            pool = budget.persistent_spawn_pool(replicas)
            writer = pool.submit(_prepare_python_database, root, packed, dialect)
            return pool, writer, packed, replicas
    except (OSError, ValueError, RuntimeError, TypeError):
        return None
    return None


def finish_database_prefetch(task, stats):
    """Join before foreground analysis. The parent always verifies the cache entry."""
    if task is None:
        return
    pool, future = task[:2]
    if future.done():
        return
    deadline = stats["_scan_deadline"]
    # Never overlap a running writer with local fallback, including on parse failure.
    if wait([future], timeout=max(0, deadline - monotonic() - 1)).not_done:
        try:
            _drain_scan_siblings([future], deadline)
        except _ScanDrainTimeout as exc:
            exc.stop_workers(pool)
            budget.retire_spawn_pool(str(exc), expected=pool)
            raise RuntimeAuditError("E_SCAN_DRAIN", str(exc)) from exc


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


def _verify_worker_chunk_paths(audit, snapshots, fingerprints, items):
    """Verify exact tree fingerprints for every item and callback pin in this chunk."""
    check_paths = {item[0] for item in items}
    for _, _, _, ctx in items:
        for name in ctx.get("_spawn_callback_pins", ()):
            check_paths.add(Path(name))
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
        return None
    _clear_worker_snapshot_sidecars(audit, snapshots)
    model = own_fn(workspace, snapshots, selected, fingerprints)
    if model is None:
        _WORKER_MODEL_CACHE.pop(key, None)
        return None
    return retained, snapshots, fingerprints, selected, model


# Private, tree-lifetime evidence from the stock parser, never AST sidecars.
_PROVIDER_ROOTS = WeakKeyDictionary()


def remember_import_roots(tree, raw, digest):
    """Record an overestimate of all import roots reachable by the stock alias reader."""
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


def _original_readers(reader, resolver):
    from . import review_audits as audit

    helpers = reader, resolver, audit._name, audit.provider_imports, ast.parse
    return not any(
        fn is not stock or getattr(fn, "__code__", None) is not code
        for fn, (stock, code) in zip(helpers, audit._PROVIDER_READERS, strict=True)
    )


def _provider_lookup(module):
    from . import import_context as ic

    epoch = ic._FINGERPRINT_EPOCH.get()
    owned = epoch if epoch and epoch.active and module in epoch.owned else None
    return owned, ic._foreign_source_silent


def foreign_import_absent(module, sources, root, reader, resolver):
    """Foreign provider paths start at a canonical import in the stock resolver."""
    epoch, _ = _provider_lookup(module)
    if epoch is None or type(sources) is not dict:
        return False
    if not _original_readers(reader, resolver):
        return False
    roots = _owned_import_roots(epoch, sources)
    return roots is not None and root not in roots


def _silent_import(module, path, data, digest, root):
    """Even if a sibling mentions this name, only imports can bind a provider."""
    epoch, silent = _provider_lookup(module)
    if silent(module, path, data, digest, root):
        return True
    if epoch is None:
        return False
    index = epoch.index
    tree = index.snapshots.get(path)
    recorded, names = _PROVIDER_ROOTS.get(tree, (None, None)) if tree else (None, None)
    return (
        bool(recorded)
        and index.bounded
        and index.source_bytes.get(path) is data
        and recorded == digest == index.inventory.get(path)
        and epoch.provider_digests.get(data) == digest
        and getattr(tree, "_oracle_source_sha256", None) == digest
        and root not in names
    )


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
    budget.scan_progress(phase="Python parent analysis")
    rows = [None] * len(jobs)
    for index in sorted(
        range(len(jobs)), key=lambda i: len(retained.get(jobs[i][0]) or b"")
    ):
        job = jobs[index]
        rows[index] = job[0], budget.scan_file_progress(job[0], scan(*job))
    return rows


def _spawn_precomputed_fingerprints(source):
    """Extract (path, sha256) -> structural_ast_fingerprint pairs from a verified model."""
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


def _seed_fresh_worker_epoch(
    audit, model, snapshots, fingerprints, verified_paths=None
):
    """Reuse worker-computed digests only after validation in this batch."""
    from . import import_context

    epoch = import_context._FINGERPRINT_EPOCH.get()
    if (
        epoch
        and epoch.active
        and epoch.index is model
        and import_context._stock_fingerprint_helpers(
            audit, _provider_mod()._STOCK_ORACLE_TREE_FP_CODE
        )
    ):
        paths = snapshots if verified_paths is None else verified_paths
        epoch.verified_seeds = {
            snapshots[p]: fingerprints[p] for p in paths if p in snapshots
        }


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
        return True, None, False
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
    cache_key, model, selected, raw_retained, retained, snapshots, fingerprints, wire
):
    if cache_key is not None and model is not None and selected is not None:
        _WORKER_MODEL_CACHE.clear()
        if _cacheable_replica(raw_retained, retained, wire):
            _WORKER_MODEL_CACHE[cache_key] = (
                retained,
                snapshots,
                fingerprints,
                selected,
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
        return None
    token = audit._SECURITY_ONLY_SCAN.set(bool(security_only))
    try:
        inputs = snapshots, fingerprints, retained
        with ExitStack() as stack:
            if skip_owner:
                stack.enter_context(audit._security_snapshot_analysis_batch(model_out))
                if not cache_hit:
                    _seed_fresh_worker_epoch(
                        audit, model, snapshots, fingerprints, verified_paths
                    )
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
        _store_worker_model_cache(
            cache_key,
            model,
            selected,
            raw_retained,
            retained,
            snapshots,
            fingerprints,
            wire_bytes,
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
    """Stream sub-chunks with <= max_in_flight child futures and parent work-stealing."""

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


# SQLite preparation summaries are hints. Consumers must bind the source digest.
_PREP_TRIGGERS = {
    "builtins": (
        b"builtins",
        b"__builtins__",
        b"eval(",
        b"exec(",
        b"compile(",
        b"__import__",
    ),
    "sql_sink": (
        b".execute(",
        b".executemany(",
        b"text(",
        b"cursor",
        b"SELECT ",
        b"INSERT ",
        b"UPDATE ",
        b"DELETE ",
    ),
    "subprocess": (b"subprocess", b"os.system", b"os.popen", b"Popen("),
    "credential": (
        b"secret",
        b"token",
        b"password",
        b"api_key",
        b"PRIVATE KEY",
        b"Bearer ",
    ),
    "dynamic_import": (b"import_module", b"__import__", b"spec_from_file_location"),
    "concurrency": (
        b"asyncio",
        b"threading",
        b"ProcessPoolExecutor",
        b"ThreadPoolExecutor",
        b"Lock(",
    ),
}
_PREP_BIDI = frozenset("LRE RLE PDF LRO RLO LRI RLI FSI PDI".split())


def _prep_unicode_line(line):
    hits = []
    for col, ch in enumerate(line):
        if ch.isascii():
            continue
        category = unicodedata.category(ch)
        bidi = unicodedata.bidirectional(ch)
        if category == "Cf" or bidi in _PREP_BIDI:
            hits.append((col, f"U+{ord(ch):04X}", category, bidi))
    return tuple(hits)


def _prep_line_cache():
    return lru_cache(maxsize=8192)(_prep_unicode_line)


_prep_cached_line = _prep_line_cache()


def _prep_unicode(raw):
    facts = dict(
        is_ascii=raw.isascii(), has_utf8_bom=False, non_ascii_lines=0, control_hits=[]
    )
    if facts["is_ascii"]:
        return facts
    facts["has_utf8_bom"] = raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig", errors="replace")
    for number, line in enumerate(text.split("\n"), 1):
        if line.isascii():
            continue
        facts["non_ascii_lines"] += 1
        scan = _prep_cached_line if len(line) <= 256 else _prep_unicode_line
        facts["control_hits"].extend([number, *hit] for hit in scan(line))
    return facts


def _prep_relative_module(path, node):
    if not node.level:
        return node.module or ""
    parts = path.replace("\\", "/").split("/")[:-1]
    if node.level > len(parts) + 1:
        return ""
    prefix = parts[: len(parts) - node.level + 1]
    return ".".join(prefix + ([node.module] if node.module else []))


def _prep_import_from(path, node, modules, refs, stars):
    module = _prep_relative_module(path, node)
    if module:
        modules.add(module)
    for alias in node.names:
        if alias.name == "*":
            stars.add(module or ".")
        elif module:
            refs.add(f"{module}:{alias.name}")
        else:
            modules.add(alias.name)


def _prep_dynamic_call(call):
    fn = call.func
    if isinstance(fn, ast.Name):
        return fn.id in ("__import__", "import_module")
    return isinstance(fn, ast.Attribute) and fn.attr in (
        "import_module",
        "spec_from_file_location",
    )


def _prep_imports(path, tree):
    modules, refs, stars = set(), set(), set()
    dynamic = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            _prep_import_from(path, node, modules, refs, stars)
        elif isinstance(node, ast.Call) and _prep_dynamic_call(node):
            dynamic = True
    return dict(
        imports=sorted(modules),
        from_refs=sorted(refs),
        star_imports=sorted(stars),
        has_dynamic_import=dynamic,
    )


def _prep_explicit_exports(value):
    if not isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        return None
    if not all(
        isinstance(item, ast.Constant) and isinstance(item.value, str)
        for item in value.elts
    ):
        return None
    return sorted({item.value for item in value.elts})


def _prep_exports(tree):
    definitions, assigned = set(), set()
    explicit = None
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            definitions.add(stmt.name)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            names = {target.id for target in targets if isinstance(target, ast.Name)}
            assigned.update(names)
            if "__all__" in names:
                explicit = _prep_explicit_exports(stmt.value)
    public = sorted(name for name in definitions | assigned if not name.startswith("_"))
    return dict(
        exports=public if explicit is None else explicit,
        defined_symbols=sorted(definitions),
        has_explicit_all=explicit is not None,
    )


def extract_file_prep_summary(rel_posix, raw_bytes, *, tree=None):
    """Collect non-authoritative syntax facts from bytes or their already parsed AST."""
    triggers = {
        sensor: any(token in raw_bytes for token in tokens)
        for sensor, tokens in _PREP_TRIGGERS.items()
    }
    facts = dict(
        line_count=raw_bytes.count(b"\n") + bool(raw_bytes),
        triggers=triggers,
        unicode=_prep_unicode(raw_bytes),
    )
    if tree is None:
        try:
            tree = ast.parse(raw_bytes, filename=rel_posix)
        except (SyntaxError, ValueError) as exc:
            return dict(
                facts,
                syntax_error=True,
                syntax_error_line=getattr(exc, "lineno", None),
                imports=[],
                from_refs=[],
                star_imports=[],
                has_dynamic_import=triggers["dynamic_import"],
                exports=[],
                defined_symbols=[],
                has_explicit_all=False,
            )
    if not isinstance(tree, ast.Module):
        raise TypeError("Expected an already parsed module")
    return dict(
        facts,
        syntax_error=False,
        syntax_error_line=None,
        **_prep_imports(rel_posix, tree),
        **_prep_exports(tree),
    )


_PREP_SCHEMA_VERSION = "cf.scan_prep.v1"
_PREP_TIMEOUT = 0.25
_PREP_COLUMNS = "rel_posix,mtime_ns,size,sha256,is_ascii,summary_json,checksum"


def _prep_records():
    record = namedtuple(
        "PreparedRecord", "rel_posix mtime_ns size sha256 is_ascii summary"
    )
    stats = namedtuple(
        "PrepSyncStats",
        "db_path total_files stat_hits sha_hits rebuilt pruned elapsed_ms",
    )
    return record, stats


PreparedRecord, PrepSyncStats = _prep_records()


def _prep_relative(raw):
    if not isinstance(raw, str) or not raw or ":" in raw or "\0" in raw:
        raise ValueError("Invalid preparation source path")
    parts = raw.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("Expected a contained repository-relative source")
    return "/".join(parts)


def _prep_safe_path(path):
    path = Path(path).absolute()
    if ".." in path.parts or any(":" in part for part in path.parts[1:]):
        raise ValueError(
            "Preparation path may not traverse parents or alternate streams"
        )
    for part in reversed((path, *path.parents)):
        try:
            info = part.lstat()
        except FileNotFoundError:
            break
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Preparation paths cannot follow links")
    return path


def _prep_db_path(root, db_path):
    path = (
        Path(db_path)
        if db_path is not None
        else Path(".factory/cache/scan_prep.sqlite3")
    )
    path = _prep_safe_path(root / path)
    if not path.is_relative_to(root) or path == root:
        raise ValueError("Preparation database must stay inside the workspace")
    path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm", "-journal"):
        item = _prep_safe_path(str(path) + suffix)
        if item.exists() and (not item.is_file() or item.stat().st_nlink != 1):
            raise ValueError("Preparation database requires independent regular files")
    return path


def _prep_open(path):
    db = sqlite3.connect(str(path), timeout=_PREP_TIMEOUT, isolation_level=None)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute(
            "CREATE TABLE IF NOT EXISTS prep_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS file_prep("
            "rel_posix TEXT PRIMARY KEY,mtime_ns INTEGER,size INTEGER,sha256 TEXT,"
            "is_ascii INTEGER,summary_json TEXT,checksum TEXT)"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_file_prep_key ON "
            "file_prep(rel_posix,mtime_ns,size,sha256)"
        )
        return db
    except BaseException:
        db.close()
        raise


def _prep_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _prep_checksum(row, engine):
    return hashlib.sha256(_prep_json([engine, *row]).encode()).hexdigest()


def _prep_record(row, engine):
    relative, stamp, size, digest, ascii_flag, body, checksum = row
    if checksum != _prep_checksum(row[:-1], engine):
        raise ValueError("Corrupt preparation row")
    if _prep_relative(relative) != relative or ascii_flag not in (0, 1):
        raise ValueError("Invalid preparation binding")
    summary = json.loads(body)
    if not isinstance(summary, dict) or _prep_json(summary) != body:
        raise ValueError("Invalid preparation summary")
    return PreparedRecord(relative, stamp, size, digest, bool(ascii_flag), summary)


def _prep_meta(db):
    meta = dict(db.execute("SELECT key,value FROM prep_meta"))
    meta["_data_version"] = db.execute("PRAGMA data_version").fetchone()[0]
    return meta


def _prep_selected_rows(db, paths):
    query = "SELECT " + _PREP_COLUMNS + " FROM file_prep"
    if paths is None:
        yield from db.execute(query)
        return
    for start in range(0, len(paths), 500):
        batch = paths[start : start + 500]
        marks = ",".join("?" for _ in batch)
        yield from db.execute(query + " WHERE rel_posix IN (" + marks + ")", batch)


def _prep_snapshot(db, engine, paths):
    db.execute("BEGIN")
    meta = _prep_meta(db)
    if (
        meta.get("schema_version") != _PREP_SCHEMA_VERSION
        or meta.get("engine_fingerprint") != engine
    ):
        db.execute("COMMIT")
        return meta, {}
    rows = {}
    for row in _prep_selected_rows(db, paths):
        try:
            _prep_record(row, engine)
        except (TypeError, ValueError, OverflowError, RecursionError):
            continue
        rows[row[0]] = row
    db.execute("COMMIT")
    return meta, rows


def _prep_stamp(path):
    try:
        info = _prep_safe_path(path).lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Preparation sources must be regular files")
    return info.st_mtime_ns, info.st_size, info.st_ino, info.st_ctime_ns


def _prep_extract(relative, raw, stamp, old, extract, engine):
    digest = hashlib.sha256(raw).hexdigest()
    if old and old[3] == digest:
        if old[1:3] == stamp[:2]:
            return "stat_hits", None
        row = (relative, *stamp[:2], *old[3:6])
        kind = "sha_hits"
    else:
        summary = _prep_json(dict(extract(relative, raw)))
        row = (relative, *stamp[:2], digest, int(raw.isascii()), summary)
        kind = "rebuilt"
    return kind, (*row, _prep_checksum(row, engine))


def _prep_source(path, relative, stamp, old, captured, extract, engine):
    if captured is None and old and old[1:3] == stamp[:2]:
        return "stat_hits", None
    raw = path.read_bytes() if captured is None else captured[relative]
    if type(raw) is not bytes or len(raw) != stamp[1]:
        raise ValueError("Preparation bytes do not match the source size")
    return _prep_extract(relative, raw, stamp, old, extract, engine)


def _prep_changes(root, paths, old, captured, extract, engine):
    counts = dict(stat_hits=0, sha_hits=0, rebuilt=0)
    stamps, updates = {}, []
    for relative in paths:
        path = root / relative
        stamp = _prep_stamp(path)
        stamps[relative] = stamp
        if stamp is None:
            if captured is not None:
                raise ValueError("Captured source is no longer present")
            continue
        kind, row = _prep_source(
            path, relative, stamp, old.get(relative), captured, extract, engine
        )
        counts[kind] += 1
        if row is not None:
            updates.append(row)
    if any(_prep_stamp(root / rel) != stamp for rel, stamp in stamps.items()):
        raise ValueError("Preparation sources changed during extraction")
    return counts, updates, {rel for rel, stamp in stamps.items() if stamp is not None}


def _prep_commit(db, meta, engine, updates, stale):
    db.execute("BEGIN IMMEDIATE")
    if _prep_meta(db) != meta:
        raise ValueError("Concurrent preparation changed the database")
    if (
        meta.get("schema_version") != _PREP_SCHEMA_VERSION
        or meta.get("engine_fingerprint") != engine
    ):
        db.execute("DELETE FROM file_prep")
    db.executemany("DELETE FROM file_prep WHERE rel_posix=?", [(rel,) for rel in stale])
    db.executemany(
        "INSERT OR REPLACE INTO file_prep(" + _PREP_COLUMNS + ") VALUES(?,?,?,?,?,?,?)",
        updates,
    )
    db.executemany(
        "INSERT OR REPLACE INTO prep_meta(key,value) VALUES(?,?)",
        [
            ("schema_version", _PREP_SCHEMA_VERSION),
            ("engine_fingerprint", engine),
            ("generation", os.urandom(16).hex()),
        ],
    )
    db.execute("COMMIT")
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def sync_scan_prep(
    repo_root,
    rel_paths,
    extract_fn,
    *,
    engine_fingerprint,
    db_path=None,
    prune_missing=False,
    captured=None,
):
    """Prepare generic summaries, always hashing supplied captured bytes."""

    started = perf_counter()
    root = _prep_safe_path(repo_root)
    if (
        not root.is_dir()
        or not isinstance(engine_fingerprint, str)
        or not engine_fingerprint
    ):
        raise ValueError("Preparation requires a workspace and engine fingerprint")
    paths = list(dict.fromkeys(_prep_relative(raw) for raw in rel_paths))
    if captured is not None and not isinstance(captured, dict):
        raise TypeError("Captured sources must be a mapping of paths to bytes")
    target = _prep_db_path(root, db_path)
    db = _prep_open(target)
    try:
        meta, old = _prep_snapshot(
            db, engine_fingerprint, None if prune_missing else paths
        )
        counts, updates, live = _prep_changes(
            root, paths, old, captured, extract_fn, engine_fingerprint
        )
        stale = old.keys() - live if prune_missing else set()
        if (
            updates
            or stale
            or meta.get("engine_fingerprint") != engine_fingerprint
            or meta.get("schema_version") != _PREP_SCHEMA_VERSION
        ):
            _prep_commit(db, meta, engine_fingerprint, updates, stale)
        elif _prep_meta(db) != meta:
            raise ValueError("Concurrent preparation changed the database")
    finally:
        db.close()
    return PrepSyncStats(
        target,
        len(live),
        **counts,
        pruned=len(stale),
        elapsed_ms=round((perf_counter() - started) * 1000, 2),
    )


class ScanPrepReader:
    """Read current preparation rows without acquiring write authority."""

    def __init__(self, db_path):
        self._db_path = _prep_safe_path(db_path)
        for suffix in ("-wal", "-shm", "-journal"):
            _prep_safe_path(str(self._db_path) + suffix)
        self._conn = sqlite3.connect(
            self._db_path.as_uri() + "?mode=ro", uri=True, timeout=_PREP_TIMEOUT
        )
        self._closed = False
        try:
            self._conn.execute("PRAGMA query_only=ON")
            self._conn.execute("PRAGMA trusted_schema=OFF")
            self._conn.execute("PRAGMA mmap_size=268435456")
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._conn.close()
        self._closed = True

    def get(self, rel_posix):
        return self.get_many([rel_posix]).get(_prep_relative(rel_posix))

    def get_many(self, rel_paths):
        paths = list(dict.fromkeys(_prep_relative(raw) for raw in rel_paths))
        result = {}
        self._conn.execute("BEGIN")
        try:
            meta = _prep_meta(self._conn)
            self.engine = meta.get("engine_fingerprint")
            if meta.get("schema_version") != _PREP_SCHEMA_VERSION:
                raise ValueError("Unknown preparation schema")
            for row in _prep_selected_rows(self._conn, paths):
                record = _prep_record(row, meta["engine_fingerprint"])
                result[record.rel_posix] = record
        finally:
            self._conn.rollback()
        return result

    def load_all_summaries(self):
        paths = [
            row[0] for row in self._conn.execute("SELECT rel_posix FROM file_prep")
        ]
        return {name: rec.summary for name, rec in self.get_many(paths).items()}


_WORKER_READER = None


def _get_worker_reader(prep_db_path):
    global _WORKER_READER

    path = _prep_safe_path(prep_db_path)
    if (
        _WORKER_READER is None
        or _WORKER_READER._closed
        or _WORKER_READER._db_path != path
    ):
        if _WORKER_READER is not None:
            _WORKER_READER.close()
        _WORKER_READER = ScanPrepReader(path)
    return _WORKER_READER


def run_single_job_from_prep(*, rel_posix, record, reader, repo_root, opts):
    """Report prepared facts only. Full issue detection still requires the verified model."""
    raw = _prep_safe_path(Path(repo_root) / rel_posix).read_bytes()
    if hashlib.sha256(raw).hexdigest() != record.sha256:
        raise ValueError("Prepared source has changed")
    return {"file": rel_posix, "sha256": record.sha256, "summary": record.summary}


# ProcessPoolExecutor serializes these strings, never the source graph or syntax trees.
_WORKER_CALLABLES = {}


def _resolve_worker_callable(entry_spec):
    module, _, name = entry_spec.partition(":")
    if not module.startswith("factoryline.") or not name.isidentifier():
        raise ValueError("Invalid scan worker entry")
    if entry_spec not in _WORKER_CALLABLES:
        fn = getattr(import_module(module), name)
        if not callable(fn):
            raise TypeError("Expected a callable scan worker")
        _WORKER_CALLABLES[entry_spec] = fn
    return _WORKER_CALLABLES[entry_spec]


def _close_worker_reader():
    global _WORKER_READER
    if _WORKER_READER is not None:
        _WORKER_READER.close()
        _WORKER_READER = None


def _worker_warmup(entry_spec):
    _resolve_worker_callable(entry_spec)
    return os.getpid()


def _audit_file_worker(rel, db, root, entry, options):
    reader = _get_worker_reader(db)
    record = reader.get(rel)
    opts, engine, expected = json.loads(options)
    if record is None or record.sha256 != expected or reader.engine != engine:
        raise ValueError("Missing or stale preparation data")
    return _resolve_worker_callable(entry)(
        rel_posix=rel, record=record, reader=reader, repo_root=root, opts=opts
    )


def _dispatch_tasks(root, pending, stats, entry, engine, opts):
    with ScanPrepReader(stats.db_path) as reader:
        records = reader.get_many(pending)
        if records.keys() != set(pending) or reader.engine != engine:
            raise ValueError("Preparation does not cover pending files")
    for rel in sorted(pending, key=lambda p: -records[p].size):
        options = _prep_json([opts, engine, records[rel].sha256])
        yield rel, str(stats.db_path), str(root), entry, options


def _dispatch_ready(pool, workers, tasks, deadline):
    todo = iter(tasks)
    active = {}
    try:
        while monotonic() < deadline:
            while (
                monotonic() < deadline
                and len(active) < workers
                and (task := next(todo, None))
            ):
                active[pool.submit(_audit_file_worker, *task)] = task[0]
            if not active:
                return
            ready = as_completed(active, timeout=max(0, deadline - monotonic()))
            try:
                future = next(ready)
            except TimeoutError:
                return
            yield active.pop(future), future.result()
    finally:
        for pending in active:
            pending.cancel()


def _dispatch_serial(tasks, deadline):
    for task in tasks:
        if monotonic() >= deadline:
            break
        yield task[0], _audit_file_worker(*task)


def _wait_for_imports(futures, deadline):
    for future in futures:
        if monotonic() >= deadline:
            return False
        try:
            future.result(timeout=max(0, deadline - monotonic()))
        except TimeoutError:
            if future.done():
                future.result()
            else:
                return False
    return True


atexit.register(_close_worker_reader)
DispatchResult = namedtuple(
    "DispatchResult",
    "completed remaining timed_out used_pool prep_ms dispatch_wait_ms cleanup_confirmed",
)


def dispatch_zero_pickle_scan(
    *,
    repo_root,
    pending_paths,
    prep_paths,
    extract_fn,
    engine_fingerprint,
    entry_spec,
    checkpoint_fn,
    time_budget_s=90.0,
    scan_opts=None,
    db_path=None,
    prune_missing=False,
    max_workers=4,
    min_parallel_budget_s=20.0,
    prepared=None,
):
    """Run trusted summary consumers. The deadline stops admission, then drains running tasks."""

    start = monotonic()
    if not math.isfinite(time_budget_s) or time_budget_s < 0 or max_workers < 1:
        raise ValueError("Invalid worker limits")
    deadline = start + time_budget_s
    pending = dict.fromkeys(map(_prep_relative, pending_paths))
    if not pending or not time_budget_s:
        return DispatchResult([], list(pending), bool(pending), False, 0, 0, True)
    root = _prep_safe_path(repo_root)
    workers = min(4, max_workers, os.cpu_count() or 1, len(pending))
    parallel = len(pending) >= 4 and time_budget_s >= min_parallel_budget_s
    pool = ProcessPoolExecutor(max_workers=workers) if parallel else None
    done = []
    try:
        warm = (
            [pool.submit(_worker_warmup, entry_spec) for _ in range(workers)]
            if pool
            else []
        )
        stats = prepared or sync_scan_prep(
            root,
            prep_paths,
            extract_fn,
            engine_fingerprint=engine_fingerprint,
            db_path=db_path,
            prune_missing=prune_missing,
        )
        wait_start = monotonic()
        ready = _wait_for_imports(warm, deadline)
        waited = round((monotonic() - wait_start) * 1000, 2)
        tasks = _dispatch_tasks(
            root, pending, stats, entry_spec, engine_fingerprint, scan_opts or {}
        )
        if ready:
            stream = (
                _dispatch_ready(pool, workers, tasks, deadline)
                if pool
                else _dispatch_serial(tasks, deadline)
            )
            for rel, row in stream:
                checkpoint_fn(row)
                done.append(row)
                del pending[rel]
    finally:
        if pool:
            pool.shutdown(wait=True, cancel_futures=True)
        else:
            _close_worker_reader()
    return DispatchResult(
        done, list(pending), bool(pending), parallel, stats.elapsed_ms, waited, True
    )
