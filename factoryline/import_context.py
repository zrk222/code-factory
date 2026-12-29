"""Shared bounded native import policy and captured source views."""

from types import MappingProxyType, SimpleNamespace
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
import ast
from .implementation_audit import _push_ast_children, _stock_ast_fields
from .runtime_audit_common import RuntimeAuditError
from .atomic_review_audit import (
    _probe_name,
    _scan_dir_names,
    batch_probe_import_path,
    batch_probes_current,
    cached_utf8_ascii_flags,
    foreign_root_absent_ascii,
)
from . import _replace_with_retry, security_effect_audit as _effects
from .test_callback_closure import (
    _db_plain_sqlite_table,
    _db_sqlite_borrowed,
    _collect_import_bound_names as _collect_import_bound_names,
    _function_annotations as _function_annotations,
    _record_security_scope_call as _record_security_scope_call,
    _security_ast_span_contains as _security_ast_span_contains,
    _security_call_leaf as _security_call_leaf,
    _security_module_scope as _security_module_scope,
    _security_scope_declared_names as _security_scope_declared_names,
    _security_scope_nonlocal_names as _security_scope_nonlocal_names,
)
from .runtime_audit_tenant import (
    _db_sqlite_contracts,
    _db_sqlite_project,
    _db_sqlite_finish,
    _db_sqlite_helpers,
    SQL_EXEC_METHODS,
    SQL_PARAMETERS,
    sql_alias_findings as sql_alias_findings,
)
from .security_effect_audit import (
    _provider_path_conflicts,
    _bind_security_parents as _bind_security_parents,
    _binding_name as _binding_name,
    _declaration_bindings as _declaration_bindings,
    _direct_ast_children as _direct_ast_children,
    _exact_source_call as _exact_source_call,
    _iter_ast_nodes as _iter_ast_nodes,
    _node_subtree_total as _node_subtree_total,
    _queue_unmeasured_children as _queue_unmeasured_children,
    _subtree_ast_sizes as _subtree_ast_sizes,
)
import hashlib
import io
import re
import tokenize
import unicodedata
from copy import deepcopy
from collections import Counter, OrderedDict, defaultdict
from . import database_context_audit as _dca
from .database_context_audit import (
    _DB_EXEC_ATTRS,
    _db_tree_meta,
    _DB_PROJECTION,
    _db_module_nodes,
    _db_python_call as _db_python_call,
    _db_python_sql_literal as _db_python_sql_literal,
    _db_python_is_text_call as _db_python_is_text_call,
    _db_python_contains_text as _db_python_contains_text,
    _db_python_module_name as _db_python_module_name,
    _db_python_import_module as _db_python_import_module,
    _db_python_executed_statement as _db_python_executed_statement,
    _db_python_scoped_query as _db_python_scoped_query,
    _db_python_scoped_create as _db_python_scoped_create,
    _DBPythonWriteCollector as _DBPythonWriteCollector,
    _db_assignment_targets,
    _db_python_argparse_locals_safe as _db_python_argparse_locals_safe,
    _db_python_argparse_option as _db_python_argparse_option,
    _db_python_argparse_origin_safe as _db_python_argparse_origin_safe,
    _db_python_argparse_proven as _db_python_argparse_proven,
    _db_python_argparse_uses_safe as _db_python_argparse_uses_safe,
    _db_python_argument_names,
    _db_python_class_witnesses,
    _db_python_connection_call as _db_python_connection_call,
    _db_python_constructor_arg_safe as _db_python_constructor_arg_safe,
    _db_python_constructor_called_methods,
    _db_python_context_export_stable,
    _db_python_context_name_stable,
    _db_python_context_path_kind as _db_python_context_path_kind,
    _db_python_contextmanagers,
    _db_python_control_flow_branches,
    _db_python_escaped_receivers,
    _db_python_export_identity_functions as _db_python_export_identity_functions,
    _db_python_forget_escaped_schema,
    _db_python_guarded_contextmanagers,
    _db_python_http_stdlib_digest as _db_python_http_stdlib_digest,
    _db_python_import_before_call,
    _db_python_import_names,
    _db_python_invalidate_names,
    _db_python_invalidate_nested_bindings,
    _db_python_plain_path_fields,
    _db_python_private_memory as _db_python_private_memory,
    _db_python_register_assignment,
    _db_python_resolve as _db_python_resolve,
    _db_python_safe_path_default as _db_python_safe_path_default,
    _db_python_self_or_field_mutated,
    _db_python_sqlite_connect as _db_python_sqlite_connect,
    _db_python_sqlite_path_kind as _db_python_sqlite_path_kind,
    _db_python_target_names as _db_python_target_names,
    _db_python_with_bindings,
    _db_python_write_names,
)
from itertools import islice
from .runtime_audit_stateful import ast_disk_entries, write_ast_disk_entries
from .runtime_audit_stateful import remember_import_roots as remember_import_roots
import os
import stat
import sys
import threading


_FINGERPRINT_EPOCH = ContextVar("factory_structural_fingerprint_epoch", default=None)
_STOCK_AST_PARSE = ast.parse
_AST_FP_MAX_ENTRIES = 4096
_AST_FP_MAX_DISK_BYTES = 1024 * 1024
_AST_FP_LOCK = threading.RLock()
_AST_FP_CACHE: OrderedDict[str, str] = OrderedDict()
_AST_FP_DISK_PATH: Path | None = None
_AST_FP_DISK_LOADED = False
_AST_FP_DISK_DIRTY = False
_HEX_CHARS = frozenset("0123456789abcdef")


def _ast_fingerprint_cache_path() -> Path | None:
    raw = os.environ.get("FACTORY_SCAN_CACHE_DIR", "").strip()
    if raw in {"0", "false", "off", "none"}:
        return None
    base = Path(raw) if raw else Path.home() / ".cache" / "factoryline" / "scan-v2"
    if not base.is_absolute() or base.is_symlink():
        return None
    return base / "ast-fingerprints-v3.json"


def _ensure_ast_fingerprint_disk_loaded() -> None:
    global _AST_FP_DISK_PATH, _AST_FP_DISK_LOADED, _AST_FP_DISK_DIRTY
    path = _ast_fingerprint_cache_path()
    if _AST_FP_DISK_LOADED and path == _AST_FP_DISK_PATH:
        return
    _AST_FP_DISK_PATH = path
    _AST_FP_DISK_LOADED = True
    _AST_FP_DISK_DIRTY = False
    if path is None:
        return
    try:
        for key, value in ast_disk_entries(path, _AST_FP_MAX_DISK_BYTES).items():
            if (
                isinstance(key, str)
                and isinstance(value, str)
                and len(value) == 64
                and not (set(value) - _HEX_CHARS)
            ):
                _AST_FP_CACHE[key] = value
                if len(_AST_FP_CACHE) > _AST_FP_MAX_ENTRIES:
                    _AST_FP_CACHE.popitem(last=False)
    except (OSError, ValueError, TypeError, RecursionError):
        return


def flush_captured_ast_fingerprint_cache() -> None:
    """Atomically persist content-addressed initial capture fingerprints to disk."""
    global _AST_FP_DISK_DIRTY
    with _AST_FP_LOCK:
        if not _AST_FP_DISK_DIRTY:
            return
        path = _ast_fingerprint_cache_path()
        if path is None:
            _AST_FP_DISK_DIRTY = False
            return
        snapshot = dict(_AST_FP_CACHE)
        _AST_FP_DISK_DIRTY = False
    write_ast_disk_entries(path, snapshot, _AST_FP_MAX_DISK_BYTES, _replace_with_retry)


def _stock_ast_capture(tree, raw, source_sha256):
    return (
        type(tree) is ast.Module
        and (isinstance(raw, bytes) or raw is True)
        and isinstance(source_sha256, str)
        and getattr(tree, "_oracle_source_sha256", None) == source_sha256
        and ast.parse is _STOCK_AST_PARSE
        and ast.dump is _effects._AST_DUMP
        and structural_ast_fingerprint is _STOCK_STRUCTURAL_AST_FINGERPRINT
    )


def captured_source_ast_fingerprint(tree, raw, source_sha256, *, flush=True):
    """Cache initial capture digests for freshly parsed verified bytes only."""
    global _AST_FP_DISK_DIRTY
    if not _stock_ast_capture(tree, raw, source_sha256):
        return structural_ast_fingerprint(tree)
    ver = sys.version_info
    key = f"{source_sha256}:{ver[0]}.{ver[1]}.{ver[2]}:v3:{int(_effects._SHOW_NONE)}"
    with _AST_FP_LOCK:
        _ensure_ast_fingerprint_disk_loaded()
        cached = _AST_FP_CACHE.get(key)
        if cached is not None:
            _AST_FP_CACHE.move_to_end(key)
            return cached
    digest = structural_ast_fingerprint(tree)
    with _AST_FP_LOCK:
        _AST_FP_CACHE[key] = digest
        _AST_FP_CACHE.move_to_end(key)
        if len(_AST_FP_CACHE) > _AST_FP_MAX_ENTRIES:
            _AST_FP_CACHE.popitem(last=False)
        _AST_FP_DISK_DIRTY = True
    if flush:
        flush_captured_ast_fingerprint_cache()
    return digest


def structural_ast_fingerprint(tree):
    """Reuse whole-module digests only inside their owned, validated batch."""
    epoch = _FINGERPRINT_EPOCH.get()
    if epoch is None or not epoch.active or type(tree) is not ast.Module:
        return _uncached_structural_ast_fingerprint(tree)
    paths = epoch.owned.get(tree)
    if paths is None:
        return _uncached_structural_ast_fingerprint(tree)
    if tree not in epoch.fingerprints:
        if not all(epoch.index.validate(path) for path in paths):
            return _uncached_structural_ast_fingerprint(tree)
        seed = epoch.verified_seeds.get(tree)
        if type(seed) is not str or not all(
            epoch.index.producer_fingerprints.get(path) == seed for path in paths
        ):
            seed = _uncached_structural_ast_fingerprint(tree)
        epoch.fingerprints[tree] = seed
    return epoch.fingerprints[tree]


_STOCK_STRUCTURAL_AST_FINGERPRINT = structural_ast_fingerprint


@contextmanager
def prepared_security_snapshot_batch(audit, workspace, model_out, inputs):
    """Repair stale derived trees before freezing shared source authority."""
    accepted = False
    try:
        source = (model_out or {}).get("source")
        seeds = None
        if source is not None:
            seeds = _prepare_security_snapshot_owner(
                audit, workspace, model_out, source, inputs
            )
        with audit._security_snapshot_analysis_batch(model_out):
            epoch = _FINGERPRINT_EPOCH.get()
            if seeds and epoch is not None and epoch.active and epoch.index is source:
                epoch.verified_seeds = seeds
            yield
        accepted = True
    finally:
        if not accepted and model_out is not None:
            model_out["source"] = None


def _prepare_security_snapshot_owner(audit, workspace, model_out, source, inputs):
    from .credential_role_constructor_provider import (
        _STOCK_ORACLE_TREE_FP_CODE,
        security_snapshot_model,
        verified_security_tree,
    )

    snapshots, fingerprints, retained = inputs
    inventory = _authenticated_snapshot_inventory(
        audit, workspace, source, snapshots, fingerprints, retained
    )
    original_trees, original_bytes = dict(snapshots), dict(source.source_bytes)
    original_fingerprints = dict(fingerprints)
    original_memo = getattr(source, "class_chain_memo", None)
    stale = [
        path
        for path, tree in snapshots.items()
        if getattr(tree, "_oracle_source_sha256", None) != inventory[path]
        or audit._oracle_tree_fingerprint(tree) != original_fingerprints[path]
    ]
    model = source
    if stale:
        audit._verify_security_bindings(
            workspace,
            [
                {
                    "path": path.relative_to(workspace).as_posix(),
                    "sha256": value,
                    "bytes": len(retained[path]),
                }
                for path, value in inventory.items()
            ],
        )
        for path in stale:
            snapshots[path] = verified_security_tree(
                audit,
                workspace,
                path,
                retained[path],
                {"sha256": inventory[path]},
                snapshots[path],
                original_fingerprints[path],
                source_context={"_security_source_model": source},
            )
        model = security_snapshot_model(
            workspace, snapshots, retained, original_fingerprints
        )
    if not (
        model is not None
        and model_out.get("source") is source
        and fingerprints == original_fingerprints
        and source.source_bytes == original_bytes
        and getattr(source, "class_chain_memo", None) is original_memo
        and _authenticated_snapshot_inventory(
            audit, workspace, source, original_trees, original_fingerprints, retained
        )
        == inventory
    ):
        raise audit.RuntimeAuditError("E_INPUT_CHANGED", "Snapshot repair rejected.")
    model_out["source"] = model
    if not stale and _stock_fingerprint_helpers(audit, _STOCK_ORACLE_TREE_FP_CODE):
        return {tree: original_fingerprints[p] for p, tree in original_trees.items()}
    return None


def _stock_fingerprint_helpers(audit, code):
    return (
        getattr(audit._oracle_tree_fingerprint, "__code__", None) is code
        and getattr(audit, "structural_ast_fingerprint", None)
        is _STOCK_STRUCTURAL_AST_FINGERPRINT
        and structural_ast_fingerprint is _STOCK_STRUCTURAL_AST_FINGERPRINT
        and _uncached_structural_ast_fingerprint is _STOCK_UNCACHED_FP
        and _bounded_dump_digest is _STOCK_BOUNDED_DUMP_DIGEST
        and _subtree_ast_sizes is _STOCK_SUBTREE_AST_SIZES
        and _fast_subtree_ast_sizes is _STOCK_FAST_SIZES
        and _measure_ast_branch is _STOCK_MEASURE_BRANCH
        and _fp_is_plain_leaf is _STOCK_PLAIN_LEAF
        and ast.dump is _effects._AST_DUMP
    )


def _authenticated_snapshot_inventory(
    audit, workspace, source, snapshots, fingerprints, retained
):
    from .credential_role_constructor_provider import (
        ClassChainMemo,
        SourceSnapshotIndex,
    )

    selected = {path: retained.get(path) for path in snapshots}
    if not (
        type(source) is SourceSnapshotIndex
        and source.root == workspace
        and source.bounded
        and source.source_bytes == selected
        and set(source.snapshots) == set(snapshots) == set(fingerprints)
        and source.producer_fingerprints == fingerprints
        and all(source.snapshots[path] is tree for path, tree in snapshots.items())
        and all(isinstance(raw, bytes) for raw in selected.values())
    ):
        raise audit.RuntimeAuditError("E_INPUT_CHANGED", "Snapshot owner changed.")
    inventory = {
        path: hashlib.sha256(raw).hexdigest() for path, raw in selected.items()
    }
    memo = getattr(source, "class_chain_memo", None)
    if source.inventory != inventory or (
        memo is not None
        and not (
            type(memo) is ClassChainMemo
            and memo.index is source
            and memo.audit is audit
            and memo.root == workspace
            and memo.inventory == inventory
            and memo.names is audit._name
            and memo._analysis_batch is None
        )
    ):
        raise audit.RuntimeAuditError("E_INPUT_CHANGED", "Snapshot evidence changed.")
    return inventory


@contextmanager
def fingerprint_epoch(memo, state):
    """Retire reuse before the producer independently validates batch exit."""
    from .credential_role_constructor_provider import _helper_snapshot

    if not state.started or memo._analysis_batch is not state:
        raise ValueError("fingerprint epoch requires a validated producer batch")
    index, owned = memo.index, {}
    for path, tree in index.snapshots.items():
        if type(tree) is ast.Module:
            owned.setdefault(tree, []).append(path)
    raws = (v for v in index.source_bytes.values() if type(v) is bytes)
    digests = {raw: hashlib.sha256(raw).hexdigest() for raw in raws}
    epoch = SimpleNamespace(
        index=index,
        state=state,
        owned=owned,
        fingerprints={},
        verified_seeds={},
        active=False,
        query_facts=None,
        provider_walks={},
        provider_parents={},
        provider_imports={},
        registry_syntax={},
        terminal_events={},
        registry_candidates={},
        provider_digests=MappingProxyType(digests),
        provider_inputs={},
    )

    def helpers():
        return (
            *_fingerprint_epoch_helpers(),
            memo.index,
            index.root,
            index.snapshots,
            index.source_bytes,
            index.inventory,
            getattr(index, "class_chain_memo", None),
            *index.snapshots,
            *index.snapshots.values(),
            *index.source_bytes.values(),
            *index.inventory.values(),
        )

    state.helper_epoch[fingerprint_epoch] = (helpers, _helper_snapshot(helpers))
    token = _FINGERPRINT_EPOCH.set(epoch)
    try:
        epoch.active = True
        yield epoch
    finally:
        epoch.active = False
        epoch.verified_seeds = None
        epoch.provider_walks.clear()
        epoch.provider_parents.clear()
        epoch.provider_imports.clear()
        epoch.terminal_events.clear()
        epoch.registry_syntax.clear()
        epoch.registry_candidates.clear()
        epoch.provider_digests = None
        epoch.provider_inputs.clear()
        _FINGERPRINT_EPOCH.reset(token)


def bind_fingerprint_epoch(check_binding):
    """Keep a deferred guard from borrowing another batch's cached digests."""
    epoch = _FINGERPRINT_EPOCH.get()

    def check():
        if epoch is not None:
            if not epoch.active and not epoch.state.accepted:
                return False
            if epoch.active and _FINGERPRINT_EPOCH.get() is epoch:
                return check_binding()
        token = _FINGERPRINT_EPOCH.set(None)
        try:
            return check_binding()
        finally:
            _FINGERPRINT_EPOCH.reset(token)

    if epoch is not None and epoch.active:
        from .credential_role_constructor_provider import _helper_snapshot

        def helpers():
            return check, check_binding

        epoch.state.helper_epoch[check] = (helpers, _helper_snapshot(helpers))
    return check


def _attrs(obj, names):
    return tuple(getattr(obj, n) for n in names.split())


def _fingerprint_epoch_helpers():
    """Use the producer's existing callable identity/code epoch protocol."""
    from . import (
        credential_role_constructor_provider as provider,
        credential_role_identity_effects as effects,
        credential_role_paths as paths,
        review_audits,
    )

    from .audit_action_refs import _query_owner, _valid_owned_roots

    mod = sys.modules[__name__]
    ab = getattr(provider.ClassChainMemo, "analysis_batch", None)
    return (
        *_attrs(
            mod,
            "fingerprint_epoch bind_fingerprint_epoch _fingerprint_epoch_helpers "
            "structural_ast_fingerprint _provider_source_digest _is_plain_const "
            "_uncached_structural_ast_fingerprint _structural_ast_leaf_digest "
            "_bounded_dump_digest _fp_loc_tail _fp_ctx_str _push_ast_children "
            "_stock_ast_fields _subtree_ast_sizes _node_subtree_total "
            "_fast_subtree_ast_sizes _measure_ast_branch _fp_is_plain_leaf "
            "_queue_unmeasured_children _structural_ast_fields _iter_ast_nodes "
            "_direct_ast_children _collect_comp_targets _collect_import_bound_names "
            "_bound_names _bound_names_uncached _walk_bound_names _binding_name "
            "_FUNCTION_NODES _FINGERPRINT_EPOCH epoch_binding_occurrences "
            "binding_walker_epoch _owned_ast_query_facts _owned_ast_query_nodes "
            "_owned_ast_query_covers provider_walk provider_imports _ast_parent_map "
            "provider_inputs provider_registry_possible _captured_import_candidates "
            "_raw_import_candidates _bind_import_parent_mapping "
            "_captured_import_statement _attrs",
        ),
        fingerprint_epoch.__wrapped__,
        _query_owner,
        _valid_owned_roots,
        *_attrs(
            paths,
            "terminal_events registry_helpers_current registry_query_nodes "
            "_registry_root _registry_candidate _registry_aliases",
        ),
        _stock_fingerprint_helpers,
        *_attrs(
            _effects,
            "bounded_ast_text _compact_ast_text _direct_ast_children "
            "_node_subtree_total _queue_unmeasured_children",
        ),
        SimpleNamespace,
        hashlib.sha256,
        OrderedDict,
        *_attrs(ast, "Module AST dump parse iter_child_nodes walk iter_fields"),
        *_attrs(
            provider,
            "SourceSnapshotIndex _ast_matches_source _view copy ast hashlib "
            "ClassChainMemo _helper_snapshot _helper_identity _provider_snapshot "
            "_same_helper_epoch helper_epochs_valid binding_occurrences "
            "_binding_occurrence_events _binds _SCOPES _COMPREHENSIONS",
        ),
        *_attrs(provider.SourceSnapshotIndex, "__init__ validate _matches_snapshot"),
        provider.copy.deepcopy,
        effects.bind_fingerprint_epoch,
        getattr(provider.ClassChainMemo, "valid", None),
        getattr(provider.ClassChainMemo, "matches", None),
        ab,
        getattr(ab, "__wrapped__", None),
        review_audits.provider_imports,
        MappingProxyType,
        *_attrs(
            provider.finite_capture,
            "_provider_alias_bindings _provider_events "
            "_provider_call_argument _PROVIDER_EVENT_TYPES _provider_mutation_for_node",
        ),
    )


def _foreign_source_silent(module, source_path, data, source_hash, root):
    """Prove from text that a parsed file cannot record a path under `root`.

    Every recorded path starts with an imported module name or an identifier, so
    the root must appear in the source. Python reads identifiers in NFKC form, so
    other text is searched in that form. A file that did not parse is never silent.
    """
    if root is None:
        return False
    context = getattr(module, "_security_oracle_context", None)
    model = context.get("_security_source_model") if type(context) is dict else None
    tree = getattr(model, "snapshots", {}).get(source_path)
    if getattr(tree, "_oracle_source_sha256", None) != source_hash:
        return False
    store = (
        context.get("_security_provider_batch_index") if type(context) is dict else None
    )
    if type(store) is dict:
        # Per-source entries must not evict the shared provider inventories.
        store = store.setdefault("_source_encoding", {})
    cached_enc = cached_utf8_ascii_flags(
        data,
        source_hash,
        store,
        _FINGERPRINT_EPOCH.get(),
        tokenize.detect_encoding,
        io.BytesIO,
    )
    if not cached_enc or not cached_enc[0]:
        return False  # Another codec can spell the name with different bytes.
    if cached_enc[1] and root.isascii():
        return foreign_root_absent_ascii(data, root.encode())
    from .source_provenance import normalized_provider_source

    data_nfkc = normalized_provider_source(data, store, unicodedata.normalize)
    return (
        data_nfkc is not None
        and unicodedata.normalize("NFKC", root).encode("utf-8", "surrogatepass")
        not in data_nfkc
    )


def _provider_source_digest(module, data):
    """Share hashes only for exact immutable source bytes in the current owned batch."""
    epoch = _FINGERPRINT_EPOCH.get()
    if (
        epoch is not None
        and epoch.active
        and type(module) is ast.Module
        and module in epoch.owned
        and type(data) is bytes
    ):
        stored = epoch.provider_digests.get(data)
        if stored is not None:
            return stored
    return hashlib.sha256(data).hexdigest()


def provider_walk(index, tree, excluded, callback):
    """Share a module traversal only inside its validated, read-only batch."""
    epoch = _FINGERPRINT_EPOCH.get()
    owned = epoch and epoch.active and epoch.index is index and tree in epoch.owned
    if not owned or excluded or callback is not None:
        return [node for node in ast.walk(tree) if node not in excluded]
    if tree not in epoch.provider_walks:
        epoch.provider_walks[tree] = tuple(ast.walk(tree))
    return epoch.provider_walks[tree]


def provider_imports(nodes):
    """Project only ordered import syntax. Never cache aliases or policy decisions."""
    if type(nodes) is not tuple or not nodes or type(nodes[0]) is not ast.Module:
        return nodes
    epoch = _FINGERPRINT_EPOCH.get()
    tree = nodes[0]
    if not (epoch and epoch.active and epoch.provider_walks.get(tree) is nodes):
        return nodes
    if tree not in epoch.provider_imports:
        epoch.provider_imports[tree] = tuple(
            n for n in nodes if isinstance(n, (ast.Import, ast.ImportFrom))
        )
    return epoch.provider_imports[tree]


def _is_plain_const(node):
    return type(node) is ast.Constant and not isinstance(
        node.__dict__.get("value"), (ast.AST, list)
    )


def _ast_parent_map(nodes, *, by_id=True):
    """Map child AST nodes (or their ids) to parent nodes with stock fast path."""
    parents, stock, ast_cls, list_cls = {}, _stock_ast_fields(), ast.AST, list
    for node in nodes:
        nt, nd = type(node), node.__dict__
        if not stock or "_fields" in nd or nt.__module__ != "ast":
            for child in ast.iter_child_nodes(node):
                parents[id(child) if by_id else child] = node
            continue
        if _is_plain_const(node):
            continue
        for field in nt._fields:
            val = nd.get(field)
            if isinstance(val, list_cls):
                for item in val:
                    if isinstance(item, ast_cls):
                        parents[id(item) if by_id else item] = node
            elif isinstance(val, ast_cls):
                parents[id(val) if by_id else val] = node
    return parents


def _owned_walk_tree(epoch, nodes):
    if epoch and epoch.active and type(nodes) is tuple and nodes:
        if epoch.provider_walks.get(nodes[0]) is nodes:
            return nodes[0]


def provider_inputs(nodes):
    """Reuse syntax indexes for exact owned walks. Re-evaluate all policy decisions."""
    from .finite_capture import _provider_alias_bindings

    epoch = _FINGERPRINT_EPOCH.get()
    tree = _owned_walk_tree(epoch, nodes)
    if tree is not None and tree in epoch.provider_inputs:
        return epoch.provider_inputs[tree]
    parents = epoch.provider_parents.get(tree) if tree is not None else None
    if parents is None:
        parents = _ast_parent_map(nodes, by_id=True)
    bindings = _provider_alias_bindings(nodes)
    if tree is None:
        return parents, bindings
    groups = {name: tuple(values) for name, values in bindings.items()}
    frozen = MappingProxyType(groups)
    epoch.provider_inputs[tree] = MappingProxyType(parents), frozen
    return epoch.provider_inputs[tree]


def provider_registry_possible(nodes, aliases, audit, path_helpers):
    """Exclude registry paths only when a complete owned walk has no matching syntax."""
    values = tuple(value for value in aliases.values() if isinstance(value, str))
    if any(value.startswith("sys.modules") for value in values):
        return True
    if "sys" not in values:
        return False
    epoch = _FINGERPRINT_EPOCH.get()
    from .credential_role_paths import registry_helpers_current

    tree = _owned_walk_tree(epoch, nodes)
    if tree is None or not registry_helpers_current(audit, path_helpers):
        return True
    syntax = epoch.registry_syntax
    if tree not in syntax:
        attrs = (n.attr for n in nodes if isinstance(n, ast.Attribute))
        syntax[tree] = "modules" in attrs
    return syntax[tree]


def _owned_ast_query_nodes(epoch, facts, module):
    """Enroll one owned module after validating every path that owns it."""
    facts.waiting.pop(module)
    if not all(epoch.index.validate(path) for path in epoch.owned[module]):
        return
    nodes, pending = facts.nodes, [module]
    stock = _stock_ast_fields()
    while pending:
        node = pending.pop()
        # AST contexts and operators are shared singletons. One strong reference
        # proves identity without rebuilding an owner tuple on every visit.
        if id(node) in nodes:
            continue
        nodes[id(node)] = (node, module)
        _push_ast_children(node, pending, stock)


def _owned_ast_query_covers(epoch, facts, roots):
    """An unknown owner skips this cache, never the underlying syntax query."""
    from .audit_action_refs import _query_owner, _valid_owned_roots

    if _valid_owned_roots(facts, roots):
        return True
    for root in roots:
        owner = _query_owner(root, facts)
        if owner in facts.waiting:
            _owned_ast_query_nodes(epoch, facts, owner)
    return _valid_owned_roots(facts, roots)


def _owned_ast_query_facts(epoch, roots, *, source=None):
    """Accept exact owned root identities, never foreign source-index authority."""
    if (
        epoch is None
        or not epoch.active
        or source is not None
        and source is not epoch.index
    ):
        return None
    if epoch.query_facts is None:
        epoch.query_facts = SimpleNamespace(
            nodes={},
            top_level={id(stmt): mod for mod in epoch.owned for stmt in mod.body},
            waiting=dict.fromkeys(epoch.owned),
            bindings={},
            imports={},
            bound_names={},
        )
    facts = epoch.query_facts
    return facts if _owned_ast_query_covers(epoch, facts, roots) else None


def binding_walker_epoch():
    """Retain the existing explicit per-pass walker's dependency key semantics."""
    from . import credential_role_constructor_provider as provider

    return tuple(
        (
            helper,
            getattr(helper, "__code__", None),
            id(getattr(helper, "__defaults__", None)),
        )
        for helper in (
            provider.binding_occurrences,
            provider._binding_occurrence_events,
            provider._binds,
            provider.ast.walk,
            provider.ast.iter_child_nodes,
            provider.ast.iter_fields,
        )
    ) + (provider.ast.NamedExpr, provider._SCOPES, provider._COMPREHENSIONS)


def epoch_binding_occurrences(statements, name, per_pass_facts):
    """Share ordered owned roots and immutable name results only for default None."""
    epoch = _FINGERPRINT_EPOCH.get()
    if epoch is None:
        from .audit_action_refs import _verifier_binding_query

        return _verifier_binding_query(statements, name, per_pass_facts)
    if per_pass_facts is not None or type(name) is not str or not epoch.active:
        return statements, None
    roots = tuple(statements)
    facts = _owned_ast_query_facts(epoch, roots)
    if facts is None:
        return roots, None
    from .credential_role_constructor_provider import _binding_occurrence_events

    canonical, events, names = facts.bindings.setdefault(roots, (roots, {}, {}))
    if name not in names:
        names[name] = tuple(
            _binding_occurrence_events(canonical, name, per_pass_facts=events)
        )
    return roots, names[name]


_STOCK_SUBTREE_AST_SIZES = _subtree_ast_sizes
_FP_LEAF_TYPES = frozenset(
    sub
    for cls in ast.AST.__subclasses__()
    for sub in (
        [cls]
        + cls.__subclasses__()
        + [s2 for s1 in cls.__subclasses__() for s2 in s1.__subclasses__()]
    )
    if getattr(sub, "_fields", None) == ()
) | {ast.Constant}
_FP_NAME_TYPE = ast.Name
_FP_LOAD_STORE_DEL = frozenset((ast.Load, ast.Store, ast.Del))
_FP_MISSING = object()
_FP_FAST_META: dict[
    type, tuple[str, str, tuple[tuple[str, str, bool], ...], bool, bool]
] = {}
_FP_EMPTY_EMITTERS = {ast.Load: "Load()", ast.Store: "Store()", ast.Del: "Del()"}


def _fp_is_plain_leaf(
    node, leaf_types=_FP_LEAF_TYPES, name_t=_FP_NAME_TYPE, lsd=_FP_LOAD_STORE_DEL
) -> int:
    """Return exact subtree size (1 or 2) for stdlib leaf AST nodes, else 0."""
    t = type(node)
    if t in leaf_types:
        if t is ast.Constant and not _is_plain_const(node):
            return 0
        return 0 if "_fields" in node.__dict__ else 1
    if t is name_t:
        ndict = node.__dict__
        if "_fields" in ndict or type(ndict.get("id")) is not str:
            return 0
        ctx = ndict.get("ctx")
        if type(ctx) in lsd and "_fields" not in ctx.__dict__:
            return 2
    return 0


def _measure_ast_branch(node, sizes, depth):
    """Visit each branch once. Zero marks an ancestor still being measured."""
    key = id(node)
    previous = sizes.get(key)
    if previous is not None:
        if not previous:
            raise RecursionError("cyclic AST")
        return previous
    if depth >= 128:
        raise RecursionError("deep AST")
    sizes[key] = 0
    total = 1
    for field in node._fields:
        child = getattr(node, field, None)
        if isinstance(child, ast.AST):
            total += _fp_is_plain_leaf(child) or _measure_ast_branch(
                child, sizes, depth + 1
            )
        elif isinstance(child, list):
            for item in child:
                if isinstance(item, ast.AST):
                    total += _fp_is_plain_leaf(item) or _measure_ast_branch(
                        item, sizes, depth + 1
                    )
    # Visit later siblings even at saturation so cycles cannot hide behind a wide prefix.
    sizes[key] = total if total < 129 else 129
    return sizes[key]


def _fast_subtree_ast_sizes(root) -> dict[int, int]:
    """Size common shallow trees without allocating child lists and stack frames."""
    if not isinstance(root, ast.AST):
        return {}
    sizes = {}
    try:
        sizes[id(root)] = _fp_is_plain_leaf(root) or _measure_ast_branch(root, sizes, 0)
    except RecursionError:
        return _subtree_ast_sizes(root)
    return sizes


_STOCK_FAST_SIZES = _fast_subtree_ast_sizes
_STOCK_MEASURE_BRANCH = _measure_ast_branch
_STOCK_PLAIN_LEAF = _fp_is_plain_leaf


def _fp_class_meta(t):
    meta = _FP_FAST_META.get(t)
    if meta is None and t.__module__ in _effects._STDLIB_AST_MODS:
        fields, attrs = t._fields, t._attributes
        defaults = frozenset(f for f in fields if getattr(t, f, _FP_MISSING) is None)
        f_prefixes = tuple((f, f + "=", f in defaults) for f in fields)
        meta = (
            t.__name__ + "(",
            t.__name__ + "()",
            f_prefixes,
            bool(attrs),
            attrs == _effects._LOCATION,
        )
        _FP_FAST_META[t] = meta
    return meta


def _fp_loc_tail(ndict):
    eln = ndict.get("end_lineno")
    eco = ndict.get("end_col_offset")
    if eln is None or eco is None or "lineno" not in ndict or "col_offset" not in ndict:
        return None
    ln, co = ndict["lineno"], ndict["col_offset"]
    return f", lineno={ln!r}, col_offset={co!r}, end_lineno={eln!r}, end_col_offset={eco!r})"


def _fp_ctx_str(ndict):
    ctx_v = ndict.get("ctx")
    if ctx_v is None:
        return None
    ctx_d = ctx_v.__dict__
    if "_fields" in ctx_d or "_attributes" in ctx_d:
        return None
    return _FP_EMPTY_EMITTERS.get(type(ctx_v))


def _fp_emit_name(ndict, emit) -> bool:
    tail, ctx_s = _fp_loc_tail(ndict), _fp_ctx_str(ndict)
    if tail is None or ctx_s is None or type(ndict.get("id")) is not str:
        return False
    emit(f"Name(id={ndict['id']!r}, ctx={ctx_s}{tail}")
    return True


def _fp_emit_constant(ndict, emit) -> bool:
    tail, val = _fp_loc_tail(ndict), ndict.get("value", _FP_MISSING)
    if tail is None or val is _FP_MISSING or isinstance(val, (ast.AST, list)):
        return False
    kind = ndict.get("kind")
    extra = "" if kind is None and not _effects._SHOW_NONE else f", kind={kind!r}"
    emit(f"Constant(value={val!r}{extra}{tail}")
    return True


def _fp_emit_attribute(ndict, emit) -> bool:
    tail, ctx_s = _fp_loc_tail(ndict), _fp_ctx_str(ndict)
    if tail is None or ctx_s is None or "value" not in ndict or "attr" not in ndict:
        return False
    emit("Attribute(value=")
    _fp_emit_compact_node(ndict["value"], emit)
    emit(f", attr={ndict['attr']!r}, ctx={ctx_s}{tail}")
    return True


def _fp_emit_call(ndict, emit) -> bool:
    tail = _fp_loc_tail(ndict)
    if tail is None or not (
        "func" in ndict and "args" in ndict and "keywords" in ndict
    ):
        return False
    emit("Call(func=")
    _fp_emit_compact_node(ndict["func"], emit)
    emit(", args=")
    _fp_emit_compact_node(ndict["args"], emit)
    emit(", keywords=")
    _fp_emit_compact_node(ndict["keywords"], emit)
    emit(tail)
    return True


def _fp_emit_expr(ndict, emit) -> bool:
    tail = _fp_loc_tail(ndict)
    if tail is None or "value" not in ndict:
        return False
    emit("Expr(value=")
    _fp_emit_compact_node(ndict["value"], emit)
    emit(tail)
    return True


def _fp_emit_keyword(ndict, emit) -> bool:
    tail = _fp_loc_tail(ndict)
    if tail is None or "value" not in ndict:
        return False
    arg_v = ndict.get("arg")
    emit(
        "keyword(value="
        if arg_v is None and not _effects._SHOW_NONE
        else f"keyword(arg={arg_v!r}, value="
    )
    _fp_emit_compact_node(ndict["value"], emit)
    emit(tail)
    return True


_FP_EMITTERS = {
    ast.Name: _fp_emit_name,
    ast.Constant: _fp_emit_constant,
    ast.Attribute: _fp_emit_attribute,
    ast.Call: _fp_emit_call,
    ast.Expr: _fp_emit_expr,
    ast.keyword: _fp_emit_keyword,
}


def _fp_emit_standard_node(node, ndict, meta, emit) -> None:
    open_p, empty_r, f_prefixes, has_attrs, is_loc = meta
    if not f_prefixes and not has_attrs:
        emit(empty_r)
        return
    tail = None
    if has_attrs:
        tail = _fp_loc_tail(ndict) if is_loc else None
        if tail is None:
            emit(ast.dump(node, include_attributes=True, **_effects._DUMP_OPTIONS))
            return
    emit(open_p)
    first, show_none = True, _effects._SHOW_NONE
    for name, pref, is_def in f_prefixes:
        val = ndict.get(name, _FP_MISSING)
        if val is _FP_MISSING:
            val = getattr(node, name)
        if val is None and not show_none and is_def:
            continue
        if not first:
            emit(", ")
        first = False
        emit(pref)
        _fp_emit_compact_node(val, emit)
    emit(tail[2:] if (tail is not None and first) else (tail or ")"))


def _fp_emit_compact_node(node, emit) -> None:
    t = type(node)
    if t is str or t is int or node is None or t is bool:
        emit(repr(node))
        return
    if t is list or isinstance(node, list):
        emit("[")
        for i, item in enumerate(node):
            if i:
                emit(", ")
            _fp_emit_compact_node(item, emit)
        emit("]")
        return
    if not isinstance(node, ast.AST):
        emit(repr(node))
        return
    ndict = node.__dict__
    if "_fields" not in ndict and "_attributes" not in ndict:
        empty = _FP_EMPTY_EMITTERS.get(t)
        if empty is not None:
            emit(empty)
            return
        spec = _FP_EMITTERS.get(t)
        if spec is not None and spec(ndict, emit):
            return
        meta = _FP_FAST_META.get(t) or _fp_class_meta(t)
        if meta is not None:
            _fp_emit_standard_node(node, ndict, meta, emit)
            return
    emit(ast.dump(node, include_attributes=True, **_effects._DUMP_OPTIONS))


def _bounded_dump_digest(value):
    if ast.dump is _effects._AST_DUMP:
        out: list[str] = []
        try:
            _fp_emit_compact_node(value, out.append)
            dump = "".join(out)
        except (KeyError, AttributeError):
            dump = ast.dump(value, include_attributes=True, **_effects._DUMP_OPTIONS)
    else:
        dump = _effects.bounded_ast_text(value)
    return hashlib.sha256(
        b"BOUNDED_DUMP\0" + dump.encode("utf-8", "surrogatepass")
    ).digest()


def _uncached_structural_ast_fingerprint(tree):
    """Hash declared syntax with bounded per-call reuse, excluding sidecars."""
    memo, active = {}, set()
    sizes = (
        _fast_subtree_ast_sizes(tree)
        if _subtree_ast_sizes is _STOCK_SUBTREE_AST_SIZES
        else _subtree_ast_sizes(tree)
    )
    frames = [
        (iter((tree,)), hashlib.sha256(b"factory.structural-ast-digest.v3\0"), None)
    ]
    ast_cls, list_cls = ast.AST, list
    leaf_types, name_t, lsd = _FP_LEAF_TYPES, _FP_NAME_TYPE, _FP_LOAD_STORE_DEL
    while frames:
        children, digest, identity = frames[-1]
        value = next(children, StopIteration)
        if value is StopIteration:
            result = digest.digest()
            frames.pop()
            active.discard(identity)
            memo[identity] = result
            if len(memo) > 512:
                memo.pop(next(iter(memo)))
            if frames:
                frames[-1][1].update(result)
            continue
        vt = type(value)
        is_list = vt is list_cls
        is_ast = not is_list and isinstance(value, ast_cls)
        if is_ast or is_list or isinstance(value, list_cls):
            identity = id(value)
            cached = memo.get(identity)
            if cached is not None:
                digest.update(cached)
                continue
            if identity in active:
                raise ValueError("cyclic AST structural fields")
            if is_ast and (
                _fp_is_plain_leaf(value, leaf_types, name_t, lsd)
                or sizes.get(identity, 129) <= 128
            ):
                # Reuse only within this traversal. AST objects may change between calls.
                leaf = _bounded_dump_digest(value)
                memo[identity] = leaf
                if len(memo) > 512:
                    memo.pop(next(iter(memo)))
                digest.update(leaf)
                continue
            active.add(identity)
            children = _structural_ast_fields(value) if is_ast else iter(value)
            frames.append(
                (
                    children,
                    hashlib.sha256(
                        (vt.__name__.encode() if is_ast else b"list") + b"\0"
                    ),
                    identity,
                )
            )
        else:
            encoded = repr(value).encode("utf-8", "surrogatepass")
            digest.update(
                vt.__name__.encode()
                + b":"
                + str(len(encoded)).encode()
                + b":"
                + encoded
            )
    return result.hex()


_STOCK_UNCACHED_FP = _uncached_structural_ast_fingerprint
_STOCK_BOUNDED_DUMP_DIGEST = _bounded_dump_digest


def _structural_ast_leaf_digest(value):
    """Use the compact stdlib encoding only for a bounded syntax subtree."""
    if not isinstance(value, ast.AST):
        return None
    pending = [value]
    remaining = 127  # The root consumes one slot. Count children before queuing.
    while pending:
        for child in _direct_ast_children(pending.pop()):
            if not remaining:
                return None
            remaining -= 1
            pending.append(child)
    return _bounded_dump_digest(value)


def _structural_ast_fields(node):
    """Enumerate canonical syntax fields, excluding mutable scanner sidecars."""
    ndict = node.__dict__
    for name in (*node._fields, *node._attributes):
        if name in ndict:
            yield name
            yield ndict[name]


def _shell_import_aliases(nodes, audit, provider, *, package=None):
    """Retain import ambiguity and canonicalize source-owned relative providers."""
    from .mock_fixture_provenance import _django_import_rows

    origins, relative = defaultdict(set), {}
    for node in provider_imports(nodes):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                origins[alias.asname or root].add(alias.name if alias.asname else root)
        elif isinstance(node, ast.ImportFrom):
            rows = [
                (
                    alias.asname or alias.name,
                    "." * node.level + (node.module or "") + "." + alias.name,
                )
                for alias in node.names
            ]
            if node.level and package is not None:
                selected = _django_import_rows(node, package)
                if selected is not None:
                    rows = selected
                    relative.update(rows)
            for name, canonical in rows:
                origins[name].add(canonical)

    def protected(value):
        return (
            value.split(".")[0] in {"builtins", "importlib", "sys"}
            or value == provider
            or value.startswith(provider + ".")
            or provider.startswith(value + ".")
        )

    if any(
        len(values) > 1 and any(protected(value) for value in values)
        for values in origins.values()
    ):
        return None
    return {**audit._security_aliases(nodes), **relative}


def application_configuration_names(paths=()):
    """Select the same canonical configuration inputs at every proof boundary."""
    from . import pytest_collection_audit as collection

    names = {"requirements.txt", *collection.captured_test_configuration_names(paths)}
    names.update(collection._MAKE_DESCRIPTORS.intersection(paths))
    if isinstance(paths, (dict, list, tuple, set, frozenset)):
        names.update(
            name
            for name in paths
            if isinstance(name, str)
            and re.fullmatch(r"\.github/workflows/[^/\\:\x00]+\.ya?ml", name)
        )
    from .captured_security_audit import is_launch_configuration

    names.update(filter(is_launch_configuration, paths))
    return frozenset(names)


def application_profile_configuration(root, read_source, limit):
    """Capture unparsed selector bytes; neither presence nor content grants authority."""
    from .context_efficiency import _has_reparse_ancestor
    from .review_audits import MAX_SECURITY_SOURCE_FILES

    bindings, identities, valid = [], {}, True
    total_bytes = 0
    directory = Path(root) / ".github" / "workflows"
    try:
        if _has_reparse_ancestor(directory):
            raise ValueError("linked_workflow_configuration")
        paths = (
            [
                p.relative_to(root).as_posix()
                for p in islice(directory.iterdir(), MAX_SECURITY_SOURCE_FILES + 1)
            ]
            if directory.exists()
            else []
        )
        if len(paths) > MAX_SECURITY_SOURCE_FILES:
            raise ValueError("workflow_inventory_exceeds_capture_profile")
    except (OSError, ValueError) as exc:
        return [], {"workflow_inventory": {"state": str(exc)}}, False
    from .captured_security_audit import capture_launch_configuration
    from . import pytest_collection_audit as collection

    paths.extend(collection.unmodeled_test_workflow_paths(root))
    paths.extend(collection.captured_makefile_names(root))
    paths, read_source = capture_launch_configuration(root, read_source, limit, paths)
    for name in sorted(application_configuration_names(paths), key=read_source.order):
        identity = {"path": name}
        try:
            raw = read_source(root, name)
        except (OSError, ValueError, RuntimeError) as exc:
            code = getattr(exc, "code", type(exc).__name__)
            missing = any(
                (isinstance(exc, FileNotFoundError), code == "E_SOURCE_MISSING")
            )
            identity["state"] = "missing" if missing else code
            valid = all((valid, missing))
        else:
            total_bytes += len(raw)
            if total_bytes > 32 * 1024 * 1024:
                identities[name] = {
                    **identity,
                    "state": "configuration_capture_byte_budget",
                }
                valid = False
                break
            if len(raw) > limit:
                identity.update(state="oversized", bytes=len(raw))
                valid = False
            else:
                binding = {
                    "path": name,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                }
                bindings.append(binding)
                identity.update(binding, state="read")
        identities[name] = identity
    # Type-check capture owns these two bindings; share all capture identities.
    bindings.sort(key=lambda row: row["path"])
    return (
        [row for row in bindings if row["path"] not in {"pyproject.toml", "tox.ini"}],
        dict(sorted(identities.items())),
        valid,
    )


@dataclass(frozen=True)
class CapturedImportInventory:
    """Own immutable lexical paths; source bytes and no-link capture are separate."""

    root: Path
    paths: object

    def __post_init__(self):
        """Copy a bounded canonical inventory without filesystem probes."""
        if (
            not isinstance(self.root, Path)
            or ".." in self.root.parts
            or not isinstance(self.paths, (list, tuple, set, frozenset))
            or len(self.paths) > 2000
        ):
            raise ValueError("invalid captured import inventory")
        owned = {}
        for path in self.paths:
            if not captured_import_path(self.root, path) or path in owned:
                raise ValueError("noncanonical captured import path")
            owned[path] = path
        object.__setattr__(self, "paths", MappingProxyType(owned))

    def __deepcopy__(self, memo):
        """Reuse this immutable path inventory when annotated syntax is copied."""
        memo[id(self)] = self
        return self


def captured_import_path(root, path):
    """Check lexical containment; no CWD resolution or source authority is added."""
    return (
        isinstance(path, Path)
        and path.is_relative_to(root)
        and path != root
        and ".." not in path.parts
        and ":" not in path.relative_to(root).as_posix()
    )


def import_source_choices(
    root, path, node, module, imported, *, captured_inventory=None
):
    """Generate the existing bounded live/captured candidates in one place."""
    parts = module.split(".") if module else []
    if any(not part.isidentifier() for part in parts):
        return []
    choices = []
    for base in import_source_bases(
        root, path, node, captured_inventory=captured_inventory
    ):
        target = base.joinpath(*parts)
        children = import_child_source_choices(target, node, imported)
        if children is None:
            return []
        choices.extend(children)
        values = (
            (target.with_suffix(".py"), target / "__init__.py")
            if parts
            else (target / "__init__.py",)
        )
        choices.extend((value, "package") for value in values)
    return choices


def _context_shadow(node):
    if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
        return node.id
    if isinstance(node, ast.arg):
        return node.arg
    if isinstance(
        node,
        (
            ast.FunctionDef,
            ast.AsyncFunctionDef,
            ast.ClassDef,
            ast.ExceptHandler,
            ast.MatchAs,
            ast.MatchStar,
        ),
    ):
        return node.name
    if isinstance(node, ast.MatchMapping):
        return node.rest
    return None


def _context_statement_lists(node):
    for _, children in ast.iter_fields(node):
        if (
            isinstance(children, list)
            and children
            and isinstance(children[0], ast.stmt)
        ):
            yield children


def _context_bindings(tree):
    """Match calls only inside the lexical suite following their import."""
    bindings, calls = defaultdict(set), defaultdict(set)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            calls[node.func.id].add(node.lineno)
        elif isinstance(node, ast.Import):
            for item in node.names:
                bindings[item.asname or item.name.split(".")[0]].add(None)
        elif shadow := _context_shadow(node):
            bindings[shadow].add(None)
        for body in _context_statement_lists(node):
            _context_from_bindings(body, bindings)
    return bindings, calls


def _context_from_bindings(body, bindings):
    for statement in body:
        if isinstance(statement, ast.ImportFrom):
            for alias in statement.names:
                bindings[alias.asname or alias.name].add(
                    (statement, alias.name, body[-1].end_lineno)
                )


def _module_bindings(nodes):
    """Walk conditional bindings without entering nested lexical scopes."""
    pending = list(nodes)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                yield alias.asname or alias.name.split(".")[0]
        elif name := _context_shadow(node):
            yield name
        if not isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            pending.extend(ast.iter_child_nodes(node))


def _context_exports(tree):
    """Exclude duplicate definitions and module-level replacement bindings."""
    result, rest = {}, []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            result[node.name] = None if node.name in result else node.lineno
        else:
            rest.append(node)
    blocked = set(_module_bindings(rest))
    if "*" in blocked:
        return {}
    return {name: line for name, line in result.items() if line and name not in blocked}


def context_call_evidence(path, tree, changed):
    """Keep routing hints private to this bounded selection snapshot."""
    exports = _context_exports(tree)
    if not changed:
        return exports, [], set()
    bindings, calls = _context_bindings(tree)
    if "*" in bindings:
        return exports, [], set()
    direct = []
    for local in sorted(calls.keys() & bindings.keys()):
        match = _context_module_call(Path(path), bindings[local], calls[local])
        if match:
            direct.append(match)
    return exports, direct, calls.keys() - bindings.keys()


def _context_module_call(path, bindings, lines):
    if (
        None in bindings
        or len({(node.level, node.module, name) for node, name, _ in bindings}) != 1
    ):
        return None
    for node, name, end in sorted(bindings, key=lambda b: b[0].lineno):
        if not node.module or node.level >= len(path.parts):
            continue
        line = min((n for n in lines if node.end_lineno < n <= end), default=None)
        if line:
            choices = import_source_choices(Path("."), path, node, node.module, None)
            return (
                name,
                {candidate.as_posix() for candidate, _ in choices},
                node.lineno,
                line,
            )
    return None


def _context_call_targets(rows, changed):
    declared = {row["path"]: row for row in rows}
    direct, calls, owners = {}, set(), {}
    for path in sorted(declared):
        row = declared[path]
        if not row["route"]:
            continue
        exports, references, names = row["route"]["symbols"]
        for name in exports:
            owners[name] = None if name in owners else path
        if path in changed:
            calls.update(names)
            for target, trace in _declared_call_targets(declared, row, references):
                direct.setdefault(target, trace)
    return direct, {owners[name] for name in calls if owners.get(name)}


def _declared_call_targets(declared, caller, references):
    for name, choices, imported, called in references:
        matches = choices & declared.keys()
        if len(matches) != 1:
            continue
        target = declared[matches.pop()]
        if not target["route"]:
            continue
        line = target["route"]["symbols"][0].get(name)
        if line:
            yield (
                target["path"],
                {
                    "caller": caller["path"],
                    "caller_sha256": caller["sha256"],
                    "import_line": imported,
                    "call_line": called,
                    "target": target["path"],
                    "target_sha256": target["sha256"],
                    "definition_line": line,
                },
            )


def order_context_candidates(rows, changed, required) -> None:
    """Keep required and changed sources ahead of advisory import and lexical matches."""
    direct, targets = _context_call_targets(rows, changed)
    for row in rows:
        path, score = row["path"], row["score"]
        row["required"] = path in required
        if row["required"]:
            stage, priority, reason = 0, 100, "required_evidence"
        elif path in changed:
            stage, priority, reason = 1, 80 + min(score, 19), "changed_path"
        elif path in direct:
            stage, priority, reason = 2, 79, "changed_import_call"
        elif score:
            stage, priority, reason = (
                2,
                50 + min(score, 28),
                "task_terms:" + ",".join(row["matched_terms"]),
            )
        else:
            stage, priority, reason = 3, 0, "bounded_fallback"
        row.pop("trace", None)
        if reason == "changed_import_call":
            row["trace"] = direct[path]
        elif stage >= 2 and path in targets:
            reason = "changed_call_name:" + reason
        row.update(stage=stage, priority=priority, why_selected=reason)
    rows.sort(
        key=lambda row: (
            -row["priority"],
            -row["score"],
            not row["why_selected"].startswith("changed_call_name"),
            row["path"],
        )
    )


def import_source_bases(root, path, node, *, captured_inventory=None):
    """Share legacy bases and, for captured sources, their exact package root."""
    if isinstance(node, ast.ImportFrom) and node.level:
        base = path.parent
        for _ in range(node.level - 1):
            base = base.parent
        return [base]
    bases = [path.parent, root, root / "src"]
    if captured_inventory is None:
        return bases
    package_root = _captured_regular_package_root(root, path, captured_inventory)
    if package_root is not None:
        bases.append(package_root)
        # A captured application may be launched from an inner regular package
        # directory. Keep every lexical package root as a candidate; the existing
        # unique-source resolver still rejects competing modules or shadows.
        paths = _captured_path_set(root, captured_inventory)
        directory = path.parent
        while directory != root and directory / "__init__.py" in paths:
            bases.append(directory)
            directory = directory.parent
    return list(
        dict.fromkeys(base for base in bases if _captured_import_base(root, base))
    )


def _captured_import_base(root, path):
    return path == root or captured_import_path(root, path)


def _captured_regular_package_root(root, path, inventory):
    """Return the outer root of the caller's contiguous captured regular package."""
    paths = _captured_path_set(root, inventory)
    if paths is None or path not in paths:
        return None
    directory = path.parent
    package_root = None
    while directory != root and directory / "__init__.py" in paths:
        package_root = directory.parent
        directory = directory.parent
    return package_root


def _script_statements(statements):
    """Ignore standalone string expressions when matching a startup script."""
    return [
        node
        for node in statements
        if not (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        )
    ]


def _script_import_layout(program, plain_imports, provider_import):
    imported = tuple(sorted(ast.dump(node) for node in program))
    plain = tuple(sorted(plain_imports))
    with_provider = tuple(sorted((*plain_imports, provider_import)))
    if imported not in (plain, with_provider):
        return None
    return imported == with_provider


def _script_main_guard_matches(function, guard, empty_args):
    signature = (
        function.name,
        ast.dump(function.args),
        bool(function.decorator_list),
        function.returns is None,
        bool(getattr(function, "type_params", ())),
    )
    return signature == ("main", empty_args, False, True, False) and ast.dump(
        guard
    ) == ast.dump(
        ast.parse(f'if __name__ == "__main__":\n    {function.name}()').body[0]
    )


def _script_entry_setting(body):
    try:
        setting = body[0].value.args[1].value
    except (AttributeError, IndexError):
        return None
    return setting if isinstance(setting, str) else None


def _script_body_matches(body, module_provider, setting, provider):
    messages = [
        node.value
        for node in ast.walk(body[1])
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    statements = [f'os.environ.setdefault("DJANGO_SETTINGS_MODULE", {setting!r})']
    if not module_provider:
        statements.append(
            f"try:\n    {provider}\nexcept ImportError as exc:\n    raise ImportError({messages[0]!r}) from exc"
            if isinstance(body[1], ast.Try) and len(messages) == 1
            else provider
        )
    statements.append("execute_from_command_line(sys.argv)")
    expected = ast.parse("\n".join(statements)).body
    return [ast.dump(node) for node in body] == [ast.dump(node) for node in expected]


def _management_script_contract(
    tree, plain_imports, provider_import, empty_args, provider
):
    program = _script_statements(tree.body)
    if len(program) not in (4, 5):
        return None
    function, guard = program[-2:]
    if not isinstance(function, ast.FunctionDef):
        return None
    module_provider = _script_import_layout(
        program[:-2], plain_imports, provider_import
    )
    if module_provider is None:
        return None
    if not _script_main_guard_matches(function, guard, empty_args):
        return None
    body = _script_statements(function.body)
    if len(body) != (2 if module_provider else 3):
        return None
    setting = _script_entry_setting(body)
    if setting is None:
        return None
    return (
        (setting, body, module_provider)
        if _script_body_matches(body, module_provider, setting, provider)
        else None
    )


def _script_import_resolution_closed(context, resolved_ast_name):
    index = context["index"]
    return not any(
        isinstance(node, (ast.Name, ast.Attribute))
        and resolved_ast_name(node, context["aliases"][owner]).startswith(
            ("sys.path", "sys.modules", "importlib.")
        )
        for owner, source in index.snapshots.items()
        for node in ast.walk(source)
    )


def _captured_script_imports_safe(
    context, path, tree, builtin_identity_closed, signing_provider_clear
):
    index = context["index"]
    closure = eager_import_closure(index, (path,), {"django"})
    script_sources = {path, *(parent / "__init__.py" for parent in path.parents)}
    aliases = context["aliases"][path]
    return (
        index.validate(path)
        and builtin_identity_closed(tree, aliases, {"__name__", "ImportError"})
        and signing_provider_clear(tree, aliases, "django", context=context)
        and closure["closed"]
        and all(Path(row["path"]) in script_sources for row in closure["sources"])
    )


def _script_initializers(index, sources):
    return {
        parent / "__init__.py"
        for source in sources
        for parent in source.parents
        if parent / "__init__.py" in index.snapshots
    }


def _captured_initializer_is_safe(index, path):
    return index.validate(path) and all(
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
        for node in index.snapshots[path].body
    )


def _captured_script_target(context, path, parts, origin, setting):
    index = context["index"]
    prefix = setting.split(".")
    settings = path.parent.joinpath(*prefix).with_suffix(".py")
    candidate = path.parent.joinpath(*parts).with_suffix(".py")
    selected_settings = context.get("selected_settings_path")
    if not (
        settings in index.snapshots
        and candidate in index.snapshots
        and (
            settings == selected_settings
            if selected_settings is not None
            else parts == prefix
        )
        and Path(origin).parent == settings.parent
    ):
        return None
    if not all(index.validate(item) for item in (settings, candidate)):
        return None
    initializers = _script_initializers(index, (path, settings, candidate))
    if not all(_captured_initializer_is_safe(index, item) for item in initializers):
        return None
    return candidate


def captured_django_management_contract(context, path):
    """Bind only a closed, invoked management bootstrap to its settings value."""
    from .semantic_credential_sensor import (
        _security_builtin_identity_closed,
        _signing_provider_clear,
    )

    tree = context["index"].snapshots[path]
    provider = "from django.core.management import execute_from_command_line"
    contract = _management_script_contract(
        tree,
        [ast.dump(ast.parse(s).body[0]) for s in ("import os", "import sys")],
        ast.dump(ast.parse(provider).body[0]),
        ast.dump(ast.parse("def main(): pass").body[0].args),
        provider,
    )
    if contract is not None and _captured_script_imports_safe(
        context, path, tree, _security_builtin_identity_closed, _signing_provider_clear
    ):
        setting, body, _module_provider = contract
        return {
            "settings": setting,
            "statements": [
                *_script_statements(tree.body)[:-2],
                *(
                    child
                    for node in body
                    for child in (node.body if isinstance(node, ast.Try) else [node])
                ),
            ],
        }
    return None


def captured_django_startup_statements(context, path):
    """Use the same invocation proof for consumer and settings-owner analysis."""
    from .captured_security_audit import captured_django_startup_body

    contract = captured_django_management_contract(context, path)
    if contract is not None:
        return contract["statements"]
    tree = context["index"].snapshots[path]
    return [child for node in tree.body for child in captured_django_startup_body(node)]


def captured_script_module(context, parts, origin):
    """Resolve ambiguity only for a closed, ordered default management startup."""
    from .review_audits import _resolved_ast_name
    from .semantic_credential_sensor import (
        _security_builtin_identity_closed,
        _signing_provider_clear,
    )

    index = context["index"]
    if not _script_import_resolution_closed(context, _resolved_ast_name):
        return None
    plain_imports = [
        ast.dump(ast.parse(text).body[0]) for text in ("import os", "import sys")
    ]
    provider = "from django.core.management import execute_from_command_line"
    provider_import = ast.dump(ast.parse(provider).body[0])
    empty_args = ast.dump(ast.parse("def main(): pass").body[0].args)
    selected = set()
    for path, tree in index.snapshots.items():
        contract = _management_script_contract(
            tree, plain_imports, provider_import, empty_args, provider
        )
        if contract is None:
            continue
        setting, _body, _module_provider = contract
        if not _captured_script_imports_safe(
            context,
            path,
            tree,
            _security_builtin_identity_closed,
            _signing_provider_clear,
        ):
            continue
        candidate = _captured_script_target(context, path, parts, origin, setting)
        if candidate is not None:
            selected.add(candidate)
    return next(iter(selected)) if len(selected) == 1 else None


def _captured_path_set(root, inventory):
    if type(inventory) is CapturedImportInventory:
        return inventory.paths if inventory.root == root else None
    elif type(inventory) in (set, frozenset, tuple, list):
        paths = inventory
    else:
        return None
    try:
        if any(not captured_import_path(root, path) for path in paths):
            return None
        return frozenset(paths)
    except (TypeError, ValueError):
        return None


def import_child_source_choices(target, node, imported):
    """Generate an optional from-import child without accepting invalid names."""
    if not isinstance(node, ast.ImportFrom) or not imported or imported == "*":
        return []
    if not imported.isidentifier():
        return None
    child = target / imported
    return [(child.with_suffix(".py"), "child"), (child / "__init__.py", "child")]


def import_source_symbol(
    root, path, node, module, imported, source, *, captured, captured_inventory=None
):
    """Distinguish a captured child module from a symbol exported by a module."""
    if imported is None:
        return None
    if not captured:
        return imported
    children = {
        choice
        for choice, kind in import_source_choices(
            root,
            path,
            node,
            module,
            imported,
            captured_inventory=captured_inventory if captured else None,
        )
        if kind == "child"
    }
    return None if source in children else imported


def _captured_import_statement(node, name):
    if isinstance(node, ast.ImportFrom):
        return not node.level and node.module == name
    return isinstance(node, ast.Import) and any(
        alias.name == name for alias in node.names
    )


def captured_import_module(source, path, name):
    """Native absolute module lookup ignores aliases. Custom resolvers may differ."""
    tree = source.snapshots.get(path)
    if not isinstance(tree, ast.Module) or not source.validate(path):
        return False, None
    statements = _captured_import_candidates(source, path, tree, name)
    if not statements:
        return False, None
    inventory = captured_import_inventory(source)
    resolver = resolve_import_source
    if resolver is _NATIVE_RESOLVE and resolver.__code__ is _RESOLVE_CODE:
        statements = statements[:1]
    targets = {
        resolver(
            source.root, path, node, name, inventory, captured=True, source_index=source
        )
        for node in statements
    }
    if len(targets) != 1 or None in targets:
        return True, None
    target = next(iter(targets))
    return True, target if source.validate(target) else None


def _raw_import_candidates(source, path, tree, name):
    """Keep the original parent-map or AST-walk candidate selection semantics."""
    parents = getattr(source, "parents", {}).get(path)
    nodes = (
        ast.walk(tree)
        if parents is None
        else {
            parent
            for parent in parents.values()
            if isinstance(parent, (ast.Import, ast.ImportFrom))
        }
    )
    return tuple(node for node in nodes if _captured_import_statement(node, name))


def _bind_import_parent_mapping(epoch, source, path):
    """Reject cached candidate publication after parent-map sidecar drift."""
    from .credential_role_constructor_provider import _helper_snapshot

    key = (_bind_import_parent_mapping, source, path)
    if key not in epoch.state.helper_epoch:

        def parents():
            mapping = source.parents.get(path)
            return source.parents, mapping, *mapping, *mapping.values()

        epoch.state.helper_epoch[key] = (parents, _helper_snapshot(parents))


def _captured_import_candidates(source, path, tree, name):
    """Cache exact matcher candidates while resolving and validating targets fresh."""
    parents = getattr(source, "parents", None)
    if (
        type(name) is not str
        or type(parents) is not dict
        or type(parents.get(path)) is not dict
    ):
        return _raw_import_candidates(source, path, tree, name)
    epoch = _FINGERPRINT_EPOCH.get()
    facts = _owned_ast_query_facts(epoch, (tree,), source=source)
    if facts is None:
        return _raw_import_candidates(source, path, tree, name)
    key = tree, path, name
    if key not in facts.imports:
        _bind_import_parent_mapping(epoch, source, path)
        facts.imports[key] = _raw_import_candidates(source, path, tree, name)
    return facts.imports[key]


def captured_import_inventory(source):
    """Reuse immutable path validation while checking the exact current keyset."""
    paths = frozenset(source.snapshots)
    key = source.root, paths
    cached = getattr(source, "_captured_symbol_import_inventory", None)
    if cached is None or cached[0] != key:
        cached = key, CapturedImportInventory(source.root, paths)
        source._captured_symbol_import_inventory = cached
    return cached[1]


def captured_symbol_imports(source, audit):
    """Resolve a validated snapshot's symbols without consulting the verifier CWD."""
    if not source.bounded or not all(
        source.validate(path) for path in source.snapshots
    ):
        return None
    inventory = captured_import_inventory(source)
    return {
        path: audit._oracle_imports(source.root, path, tree, inventory, captured=True)
        for path, tree in source.snapshots.items()
    }


def presentation_role_helpers():
    """Bind data-role caches to their shared origin, transfer and consumer machinery."""
    from . import (
        credential_role_constructor_provider as roles,
        credential_role_paths as paths,
        finite_capture as transfer,
    )
    from .pytest_collection_audit import captured_pytest_helpers

    keep = {
        "_captured_field_successors",
        "captured_call_scalar",
        "_captured_unique_scalar_assignment",
        "_INVALID_CAPTURED_SUCCESSORS",
    }
    return (
        presentation_role_helpers,
        *captured_pytest_helpers(),
        *(
            h
            for n, h in vars(paths).items()
            if n.startswith("_presentation_local_api_url_")
        ),
        *(
            h
            for n, h in vars(transfer).items()
            if n.startswith(
                ("captured_value_use_", "_captured_value_", "_captured_call_scalar")
            )
            or n in keep
        ),
        *_attrs(
            roles,
            "binding_dominates _binding_precedes_sibling module_literal_binding "
            "import_is_stable _valid_literal_assignment _target_member "
            "_declaration_role _fact",
        ),
    )


def _clear_resolve_op(op):
    def wrapped(self, *args, **kwargs):
        self._resolve_cache.clear()
        return op(self, *args, **kwargs)

    wrapped.__qualname__ = f"_ImportProbeBatch.{op.__name__}"
    return wrapped


def _batch_dir_cf(batch, pkey, root):
    entry = batch._dir_cache.get(pkey)
    if entry is None:
        if len(batch._dir_cache) >= 2048:
            return None, None
        cur = root if pkey == batch._root_str else Path(pkey)
        entry = batch._dir_cache[pkey] = (cur, _scan_dir_names(cur, root))
    if entry[1] is None:
        return None, None
    cf = batch._dir_cf.get(pkey)
    if cf is None:
        cf = batch._dir_cf[pkey] = frozenset(n.casefold() for n in entry[1])
    return entry[1], cf


def _batch_ancestor_miss(batch, path: Path, root: Path) -> bool:
    """Short-circuit non-existent parent chains while recording dir misses for current()."""
    if (
        getattr(batch.helper, "__code__", None) is not _STOCK_LIVE_IMPORT_CODE
        or root != batch.resolved
        or len(batch.probes) + len(batch._fast_misses) >= 16384
        or path == root
        or ".." in path.parts
    ):
        return False
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        return False
    pkey, sep = batch._root_str, os.sep
    for part in parts:
        names, cf = _batch_dir_cf(batch, pkey, root)
        if cf is None:
            return False
        folded = part.casefold()
        if folded not in cf:
            batch._cf_misses.setdefault(pkey, set()).add(folded)
            batch._fast_misses.add(str(path))
            return True
        if _probe_name(part) not in names:
            return False
        pkey = (pkey + part) if pkey.endswith(sep) else (pkey + sep + part)
    return False


class _ImportProbeBatch(dict):
    """One producer capture. Recheck cached paths, including misses, at commit."""

    def __init__(self, root, eligible):
        super().__init__(eligible)
        self.root, self.resolved = root, root.resolve()
        self._root_str, self.probes = str(self.resolved), {}
        self._dir_cache, self._dir_misses = {}, {}
        self._dir_cf, self._cf_misses = {}, {}
        self._fast_misses, self._resolve_cache = set(), {}
        self.helper = live_import_path
        self.code = getattr(self.helper, "__code__", None)

    __setitem__ = _clear_resolve_op(dict.__setitem__)
    __delitem__ = _clear_resolve_op(dict.__delitem__)
    clear = _clear_resolve_op(dict.clear)
    pop = _clear_resolve_op(dict.pop)
    popitem = _clear_resolve_op(dict.popitem)
    setdefault = _clear_resolve_op(dict.setdefault)
    update = _clear_resolve_op(dict.update)
    __ior__ = _clear_resolve_op(dict.__ior__)

    def probe(self, path, root):
        key = str(path)
        if key in self.probes:
            return self.probes[key][1]
        if (
            getattr(self.helper, "__code__", None) is _STOCK_LIVE_IMPORT_CODE
            and root == self.resolved
            and (key in self._fast_misses or _batch_ancestor_miss(self, path, root))
        ):
            return None
        return batch_probe_import_path(self, path, root, _STOCK_LIVE_IMPORT_CODE)

    def _stable(self):
        return (
            self.root.resolve() == self.resolved
            and live_import_path is self.helper
            and getattr(self.helper, "__code__", None) is self.code
        )

    def current(self):
        if self._fast_misses and (
            getattr(self.helper, "__code__", None) is not _STOCK_LIVE_IMPORT_CODE
            or any(
                (live := _scan_dir_names(self._dir_cache[pk][0], self.resolved)) is None
                or any(n.casefold() in miss for n in live)
                for pk, miss in self._cf_misses.items()
            )
        ):
            return False
        return batch_probes_current(self, _STOCK_LIVE_IMPORT_CODE)


def _batch_resolve_stock(eligible, root):
    return (
        type(eligible) is _ImportProbeBatch
        and root == eligible.root
        and live_import_path is eligible.helper
        and getattr(eligible.helper, "__code__", None) is _STOCK_LIVE_IMPORT_CODE
        and (
            import_source_choices,
            import_source_bases,
            import_child_source_choices,
            _matching_import_sources,
            _select_resolved_import,
            captured_import_path,
            unique_import_source,
        )
        == _STOCK_IMPORT_FNS
    )


def _import_resolution_key(path, node, module, imported):
    is_from = isinstance(node, ast.ImportFrom)
    return path.parent, is_from, (node.level or 0) if is_from else 0, module, imported


def _cache_resolution(eligible, key, result):
    if (
        len(eligible._resolve_cache) < 8192
        and len(eligible.probes) + len(eligible._fast_misses) < 16384
    ):
        eligible._resolve_cache[key] = result


def resolve_import_source(
    root,
    path,
    node,
    module,
    eligible,
    imported=None,
    *,
    captured=False,
    source_index=None,
    package_binding_exclude=None,
):
    """Honor captured sibling-package priority and preserve cross-root ambiguity."""
    rkey = None
    if captured:
        if not captured_import_inventory_matches(root, path, node, module, eligible):
            return None
        root_abs, sources = root, eligible.paths
    else:
        if _batch_resolve_stock(eligible, root):
            rkey = _import_resolution_key(path, node, module, imported)
            if rkey in eligible._resolve_cache:
                return eligible._resolve_cache[rkey]
        sources = eligible
        root_abs = (
            eligible.resolved if type(eligible) is _ImportProbeBatch else root.resolve()
        )
        if not isinstance(eligible, dict):
            sources = {p.resolve(): p for p in eligible}
    choices = import_source_choices(
        root,
        path,
        node,
        module,
        imported,
        captured_inventory=eligible if captured else None,
    )
    matches = _matching_import_sources(choices, root_abs, sources, captured=captured)
    result = _select_resolved_import(
        matches, captured, imported, source_index, eligible, package_binding_exclude
    )
    if rkey is not None:
        _cache_resolution(eligible, rkey, result)
    return result


_NATIVE_RESOLVE, _RESOLVE_CODE = resolve_import_source, resolve_import_source.__code__


def _matching_import_sources(choices, root_abs, sources, *, captured):
    """Group in-root candidates after captured sibling packages shadow modules."""
    matches = {"child": set(), "package": set()}
    probe = sources.probe if type(sources) is _ImportProbeBatch else live_import_path
    for choice, kind in choices:
        selected = choice if captured else probe(choice, root_abs)
        if captured and choice.name != "__init__.py":
            if choice.with_suffix("") / "__init__.py" in sources:
                continue
        if selected in sources and captured_import_path(root_abs, selected):
            matches[kind].add(sources[selected])
    return matches


def _select_resolved_import(
    matches, captured, imported, source_index, inventory, exclude
):
    """Keep legacy selection separate from captured package-attribute checks."""
    if not captured:
        return unique_import_source(matches, strict=False)
    if not imported or source_index is None:
        return unique_import_source(matches, strict=True)
    return _captured_import_choice(matches, imported, source_index, inventory, exclude)


def _captured_import_choice(matches, imported, source_index, inventory, exclude):
    """Resolve one captured package binding without weakening ambiguity checks."""
    package = next(iter(matches["package"])) if len(matches["package"]) == 1 else None
    if package is None or package.name != "__init__.py":
        return unique_import_source(matches, strict=True)
    if len(matches["child"]) == 1:
        child = next(iter(matches["child"]))
        if _captured_child_module_matches(
            source_index, package, child, imported, inventory=inventory, exclude=exclude
        ):
            return child
    if matches["child"] or not source_index:
        return unique_import_source(matches, strict=True)
    binding = _captured_package_binding(
        source_index, package, imported, inventory, exclude=exclude
    )
    if not isinstance(binding, ast.stmt):
        return None
    return None if isinstance(binding, (ast.Import, ast.ImportFrom)) else package


def _captured_child_module_matches(
    source_index, package, child, imported, *, inventory, exclude=None
):
    """Select a child only when its package initializer has no conflicting export."""
    binding = _captured_package_binding(
        source_index, package, imported, inventory, exclude=exclude
    )
    if not source_index.validate(child) or not _captured_child_module_identity_stable(
        source_index, child
    ):
        return False
    if binding is False:
        return True
    if not isinstance(binding, ast.stmt):
        return False
    statement = binding
    if isinstance(statement, ast.Import):
        aliases = [
            alias
            for alias in statement.names
            if (alias.asname or alias.name.split(".")[0]) == imported
        ]
        if len(aliases) != 1:
            return False
        target = resolve_import_source(
            source_index.root,
            package,
            statement,
            aliases[0].name,
            inventory,
            captured=True,
            source_index=source_index,
            package_binding_exclude=statement,
        )
        return target == child
    if not isinstance(statement, ast.ImportFrom):
        return False
    aliases = [
        alias
        for alias in statement.names
        if alias.name != "*" and (alias.asname or alias.name) == imported
    ]
    if len(aliases) != 1:
        return False
    alias = aliases[0]
    target = resolve_import_source(
        source_index.root,
        package,
        statement,
        statement.module or "",
        inventory,
        alias.name,
        captured=True,
        source_index=source_index,
        package_binding_exclude=statement,
    )
    return (
        target == child
        and import_source_symbol(
            source_index.root,
            package,
            statement,
            statement.module or "",
            alias.name,
            target,
            captured=True,
            captured_inventory=inventory,
        )
        is None
    )


def _captured_package_binding(source_index, package, imported, inventory, *, exclude):
    """Return one finite initializer binding, False for none, or None if uncertain."""
    from .credential_role_constructor_provider import (
        SourceSnapshotIndex,
        binding_statements,
    )
    from .credential_role_identity_effects import source_symbol_index

    if not isinstance(source_index, SourceSnapshotIndex):
        return None
    snapshots = source_index.snapshots
    paths = set(snapshots)
    if (
        source_index.root != inventory.root
        or paths != set(source_index.source_bytes)
        or paths != set(source_index.inventory)
        or set(inventory.paths) != paths
        or package not in paths
        or not source_index.bounded
    ):
        return None
    symbols = source_symbol_index(source_index)
    if (
        not isinstance(symbols, dict)
        or symbols.get("source") is not source_index
        or symbols.get("modules") is not snapshots
        or symbols.get("module_paths") != source_index.module_paths()
        or not source_index.validate(package)
    ):
        return None
    tree = snapshots[package]
    if not isinstance(tree, ast.Module) or package.name != "__init__.py":
        return None
    bindings = [
        statement
        for statement in binding_statements(tree.body, imported)
        if statement is not exclude
    ]
    if len(bindings) > 1:
        return None
    statement = bindings[0] if bindings else None
    all_bindings = binding_statements(tree.body, imported)
    allowed_import = None
    if (
        isinstance(exclude, (ast.Import, ast.ImportFrom))
        and exclude in tree.body
        and all_bindings == [exclude]
    ):
        allowed_import = exclude
    elif isinstance(statement, (ast.Import, ast.ImportFrom)):
        allowed_import = statement
    if _captured_package_namespace_dynamic(tree, allowed_import=allowed_import):
        return None
    if not bindings:
        return False
    return statement


def _captured_package_namespace_dynamic(tree, *, allowed_import=None):
    """Reject initializer effects outside literal declarations and one checked re-export."""
    from .credential_role_identity_effects import (
        _definition_effects_unknown,
        _immutable_default,
    )

    return not isinstance(tree, ast.Module) or any(
        not _captured_package_statement_safe(
            statement,
            allowed_import,
            _definition_effects_unknown,
            _immutable_default,
        )
        for statement in tree.body
    )


def _captured_package_statement_safe(
    statement, allowed_import, definition_unknown, immutable_default
):
    protected = frozenset(
        (
            "__build_class__",
            "__builtins__",
            "__dir__",
            "__file__",
            "__getattr__",
            "__getattribute__",
            "__loader__",
            "__name__",
            "__package__",
            "__path__",
            "__spec__",
        )
    )
    protected_set = set(protected)
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return statement.name not in protected and not definition_unknown(statement)
    if isinstance(statement, (ast.Import, ast.ImportFrom)):
        if statement is allowed_import:
            if len(statement.names) != 1:
                return False
            names = (
                [item.asname or item.name.split(".")[0] for item in statement.names]
                if isinstance(statement, ast.Import)
                else [item.asname or item.name for item in statement.names]
            )
            return "*" not in names and not (set(names) & protected_set)
        return (
            isinstance(statement, ast.ImportFrom)
            and statement.level == 0
            and statement.module == "__future__"
            and all(item.name != "*" for item in statement.names)
            and not (
                {item.asname or item.name for item in statement.names} & protected_set
            )
        )
    if isinstance(statement, ast.Pass):
        return True
    if isinstance(statement, ast.Expr):
        return (
            isinstance(statement.value, ast.Constant)
            and type(statement.value.value) is str
        )
    if isinstance(statement, ast.Assign):
        return (
            bool(statement.targets)
            and all(
                isinstance(target, ast.Name) and target.id not in protected
                for target in statement.targets
            )
            and _captured_package_literal(statement.value, immutable_default)
        )
    return False


def _captured_package_literal(node, immutable_default):
    pending = [node]
    while pending:
        current = pending.pop()
        if immutable_default(current) or _captured_package_unary_literal(current):
            continue
        if isinstance(current, ast.Constant):
            if type(current.value) not in {
                type(None),
                bool,
                int,
                float,
                complex,
                str,
                bytes,
                type(Ellipsis),
            }:
                return False
        elif isinstance(current, (ast.List, ast.Tuple, ast.Set)):
            if isinstance(current, ast.Set) and any(
                not _captured_package_hashable(item, immutable_default)
                for item in current.elts
            ):
                return False
            pending.extend(current.elts)
        elif isinstance(current, ast.Dict):
            if any(
                key is None or not _captured_package_hashable(key, immutable_default)
                for key in current.keys
            ):
                return False
            pending.extend(current.values)
        else:
            return False
    return True


def _captured_package_hashable(node, immutable_default):
    pending = [node]
    while pending:
        current = pending.pop()
        if immutable_default(current) or _captured_package_unary_literal(current):
            continue
        if isinstance(current, ast.Constant) and type(current.value) in {
            type(None),
            bool,
            int,
            float,
            complex,
            str,
            bytes,
            type(Ellipsis),
        }:
            continue
        if isinstance(current, ast.Tuple):
            pending.extend(current.elts)
            continue
        return False
    return True


def _captured_package_unary_literal(node):
    if not isinstance(node, ast.UnaryOp) or not isinstance(node.operand, ast.Constant):
        return False
    value = node.operand.value
    return (
        isinstance(node.op, ast.Not)
        and type(value)
        in {type(None), bool, int, float, complex, str, bytes, type(Ellipsis)}
        or isinstance(node.op, (ast.UAdd, ast.USub))
        and type(value) in {int, float, complex}
        or isinstance(node.op, ast.Invert)
        and type(value) in {bool, int}
    )


def _captured_child_module_identity_stable(source_index, child):
    """Reject captured child modules that replace their own import identity."""
    from . import finite_capture, review_audits

    tree = source_index.snapshots[child]
    nodes = tuple(ast.walk(tree))
    parents = {
        id(node): parent for parent in nodes for node in ast.iter_child_nodes(parent)
    }
    try:
        mutations = finite_capture.finite_provider_mutation_index(
            nodes,
            review_audits._security_aliases(nodes),
            review_audits,
            parents,
        )
    except (RecursionError, TypeError, ValueError):
        return False
    return not any(
        _provider_path_conflicts(path, attribute, "sys.modules")
        for path, attribute in mutations
    )


def captured_import_inventory_matches(root, path, node, module, inventory):
    """Require the captured caller and reject relative package-root underflow."""
    return (
        type(inventory) is CapturedImportInventory
        and inventory.root == root
        and path in inventory.paths
        and captured_relative_import(root, path, node)
        and captured_import_parent_modules(root, path, node, module, inventory)
    )


def captured_import_parent_modules(root, path, node, module, inventory):
    """Reject dotted imports whose ancestor resolves to a non-package module."""
    parts = module.split(".") if module else []
    for base in import_source_bases(root, path, node, captured_inventory=inventory):
        for length in range(1, len(parts)):
            if base.joinpath(*parts[:length]).with_suffix(".py") in inventory.paths:
                return False
    return True


def captured_relative_import(root, path, node):
    """Reject a relative import that leaves its lexical source/package root."""
    if not captured_import_path(root, path):
        return False
    if not isinstance(node, ast.ImportFrom) or not node.level:
        return True
    boundary = root / "src" if path.is_relative_to(root / "src") else root
    base = path.parent
    for _ in range(node.level - 1):
        base = base.parent
        if not base.is_relative_to(boundary) or base == boundary:
            return False
    return base != boundary


def live_import_path(choice, root):
    """Retain the existing bounded regular-file checks for live resolution."""
    try:
        if not stat.S_ISREG(os.lstat(choice).st_mode):
            return None
        resolved = choice.resolve()
        regular = stat.S_ISREG(os.lstat(choice).st_mode)
        return resolved if regular and resolved.is_relative_to(root) else None
    except OSError:
        return None


_STOCK_LIVE_IMPORT_CODE = live_import_path.__code__


def unique_import_source(matches, *, strict):
    """Reject ambiguity and cross-root child/package contradictions."""
    children, packages = matches["child"], matches["package"]
    if strict and children and packages:
        return None
    candidates = children or packages
    return next(iter(candidates)) if len(candidates) == 1 else None


_STOCK_IMPORT_FNS = (
    import_source_choices,
    import_source_bases,
    import_child_source_choices,
    _matching_import_sources,
    _select_resolved_import,
    captured_import_path,
    unique_import_source,
)


def import_resolution_helpers():
    """Expose current resolver bindings/code to the existing native cache epoch."""
    from .captured_security_audit import captured_django_startup_body
    from .pytest_collection_audit import captured_pytest_helpers
    from . import (
        credential_role_constructor_provider as cp,
        credential_role_identity_effects as ie,
        finite_capture as fc,
        review_audits as ra,
    )

    mod = sys.modules[__name__]
    return (
        *(
            h
            for h in _fingerprint_epoch_helpers()
            if callable(h) and hasattr(h, "__name__")
        ),
        *captured_pytest_helpers(),
        *_attrs(
            mod,
            "prepared_security_snapshot_batch _prepare_security_snapshot_owner _authenticated_snapshot_inventory "
            "application_configuration_names application_profile_configuration captured_import_module "
            "_captured_import_statement captured_import_inventory captured_script_module "
            "captured_django_management_contract captured_django_startup_statements _script_statements "
            "_script_import_layout _script_main_guard_matches _script_entry_setting _script_body_matches "
            "_management_script_contract _script_import_resolution_closed _captured_script_imports_safe "
            "_script_initializers _captured_initializer_is_safe _captured_script_target "
            "_full_repository_workspace_cached_source_entry _full_repository_workspace_cache_load_source "
            "_workspace_security_configuration _full_repository_workspace_security_context _shell_import_aliases "
            "CapturedImportInventory captured_import_path _captured_import_base _captured_path_set "
            "_captured_regular_package_root import_source_choices import_source_bases import_child_source_choices "
            "import_source_symbol _captured_child_module_matches _captured_package_binding "
            "_captured_package_namespace_dynamic _captured_package_statement_safe _captured_package_literal "
            "_captured_package_hashable _captured_package_unary_literal _captured_child_module_identity_stable "
            "_foreign_source_silent _provider_path_conflicts resolve_import_source _clear_resolve_op "
            "_batch_dir_cf _batch_ancestor_miss _batch_resolve_stock _import_resolution_key _cache_resolution _probe_name _scan_dir_names "
            "batch_probe_import_path batch_probes_current _matching_import_sources _select_resolved_import "
            "_captured_import_choice captured_import_inventory_matches captured_symbol_imports "
            "captured_import_parent_modules live_import_path captured_relative_import unique_import_source "
            "finite_key_reflection_reads _finite_loop_reflection_reads _finite_dictionary_key_domain "
            "_finite_dictionary_key_use_closed _finite_key_reflection_call _finite_table_peers_closed "
            "close_selected_import_sources eager_import_closure _eager_import_model_roots _eager_import_edges "
            "_eager_import_target import_resolution_helpers",
        ),
        getattr(
            prepared_security_snapshot_batch,
            "__wrapped__",
            prepared_security_snapshot_batch,
        ),
        captured_django_startup_body,
        *_attrs(
            cp,
            "security_snapshot_model verified_security_tree binding_occurrences binding_statements _binds",
        ),
        *_attrs(
            ie, "source_symbol_index _definition_effects_unknown _immutable_default"
        ),
        *_attrs(
            fc,
            "finite_provider_mutation_index _provider_alias_bindings _provider_call_argument "
            "_record_provider_capture _provider_mutation_facts _provider_mutation_for_node _provider_paths "
            "_record_provider_paths _reflective_provider_write _foreign_provider_mutation_facts "
            "_foreign_provider_inputs _project_provider_inventory _foreign_provider_source_bytes "
            "_foreign_provider_source_mutations",
        ),
        *_attrs(CapturedImportInventory, "__init__ __post_init__ __deepcopy__"),
        *_attrs(
            _ImportProbeBatch,
            "__init__ __setitem__ __delitem__ clear pop popitem setdefault update __ior__ probe _stable current",
        ),
        ra._resolved_ast_name,
        ra._security_aliases,
        ast.walk,
        ast.iter_child_nodes,
        *(
            getattr(v, "__func__", v)
            for v in vars(cp.SourceSnapshotIndex).values()
            if callable(v)
        ),
    )


def finite_key_reflection_reads(
    tree, aliases, roots, builtin_guard, *, index=None, path=None, evidence=None
):
    """Project only proved disjoint finite reflected fields; retain value effects."""
    if (
        index is None
        or not index.validate(path)
        or index.snapshots[path] is not tree
        or not builtin_guard(tree, aliases, {"list", "getattr", "hasattr", "setattr"})
    ):
        return set()
    parents = {
        id(child): node
        for node in ast.walk(tree)
        for child in ast.iter_child_nodes(node)
    }
    reads = set()
    for loop in (node for node in tree.body if isinstance(node, ast.For)):
        domain = _finite_dictionary_key_domain(tree, loop, parents, aliases)
        if domain is None:
            continue
        key, fields, declaration = domain
        if not _finite_table_peers_closed(index, path, declaration.targets[0].id):
            continue
        reads.update(
            _finite_loop_reflection_reads(
                loop, parents, aliases, roots, domain, index, path, evidence
            )
        )
    return reads


def _finite_loop_reflection_reads(
    loop, parents, aliases, roots, domain, index, path, evidence
):
    from .review_audits import _resolved_ast_name

    key, fields, declaration = domain
    reads = set()
    for node in ast.walk(loop):
        if not _finite_key_reflection_call(node, loop, parents, aliases, key):
            continue
        receiver = _resolved_ast_name(node.args[0], aliases)
        if not receiver or any(
            _provider_path_conflicts(receiver + "." + field, "*", root)
            for field in fields
            for root in roots
        ):
            continue
        reads.add(id(node))
        reads.update(id(child) for child in ast.walk(node.args[0]))
        if evidence is not None:
            evidence.append(
                {
                    "path": path.as_posix(),
                    "sha256": index.inventory[path],
                    "span": [
                        node.lineno,
                        node.col_offset,
                        node.end_lineno,
                        node.end_col_offset,
                    ],
                    "declaration_span": [
                        declaration.lineno,
                        declaration.col_offset,
                        declaration.end_lineno,
                        declaration.end_col_offset,
                    ],
                    "fields": sorted(fields),
                }
            )
    return reads


def _finite_dictionary_key_domain(tree, loop, parents, aliases):
    from .credential_role_constructor_provider import binding_occurrences
    from .review_audits import _resolved_ast_name

    if (
        not isinstance(loop.target, ast.Tuple)
        or len(loop.target.elts) != 2
        or not all(isinstance(n, ast.Name) for n in loop.target.elts)
    ):
        return None
    iterator = loop.iter
    if (
        not isinstance(iterator, ast.Call)
        or _resolved_ast_name(iterator.func, aliases) not in {"list", "builtins.list"}
        or len(iterator.args) != 1
        or iterator.keywords
    ):
        return None
    items = iterator.args[0]
    if (
        not isinstance(items, ast.Call)
        or items.args
        or items.keywords
        or not isinstance(items.func, ast.Attribute)
        or items.func.attr != "items"
        or not isinstance(items.func.value, ast.Name)
    ):
        return None
    name, key = items.func.value.id, loop.target.elts[0].id
    rows = binding_occurrences(tree.body, name)
    declaration = parents.get(id(rows[0])) if len(rows) == 1 else None
    if (
        not isinstance(declaration, ast.Assign)
        or len(declaration.targets) != 1
        or declaration not in tree.body
        or tree.body.index(loop) != tree.body.index(declaration) + 1
        or not isinstance(declaration.value, ast.Dict)
    ):
        return None
    fields = declaration.value.keys
    if not fields or not all(
        isinstance(field, ast.Constant)
        and isinstance(field.value, str)
        and not field.value.startswith("_")
        for field in fields
    ):
        return None
    if binding_occurrences(loop.body, key) or not _finite_dictionary_key_use_closed(
        tree, name, rows[0], items.func.value
    ):
        return None
    return key, frozenset(field.value for field in fields), declaration


def _finite_dictionary_key_use_closed(tree, name, declaration, receiver):
    """A unique literal table may have only the certified iterator receiver use."""
    return all(
        node is declaration or node is receiver
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and node.id == name
    )


def _finite_table_peers_closed(index, owner, name):
    from .mock_fixture_provenance import _django_name, _django_import_rows
    from .credential_role_identity_effects import source_symbol_index
    from .finite_capture import _provider_paths, _provider_alias_bindings
    from .semantic_credential_sensor import _provider_identity_uncertain
    from . import review_audits as audit

    symbols = source_symbol_index(index)
    canonical = _django_name(symbols, owner) + "." + name
    for path, tree in index.snapshots.items():
        if not index.validate(path):
            return False
        nodes, aliases = list(ast.walk(tree)), {}
        package = _django_name(symbols, path).rpartition(".")[0]
        for node in nodes:
            rows = _django_import_rows(node, package)
            if rows is not None:
                aliases.update(rows)
            elif isinstance(node, ast.ImportFrom):
                selected = resolve_import_source(
                    index.root,
                    path,
                    node,
                    node.module or "",
                    captured_import_inventory(index),
                    captured=True,
                )
                if selected == owner:
                    return False
        if _provider_identity_uncertain(
            tree, aliases, roots=("builtins",), selected_paths=True
        ):
            return False
        if path != owner:
            bindings = _provider_alias_bindings(nodes)
            if (
                canonical in aliases.values()
                or _provider_identity_uncertain(
                    tree, aliases, roots=(canonical,), selected_paths=True
                )
                or any(
                    canonical in _provider_paths(node, aliases, audit, bindings)[0]
                    for node in nodes
                    if isinstance(node, (ast.Name, ast.Attribute))
                )
            ):
                return False
    return True


def _finite_key_reflection_call(node, loop, parents, aliases, key):
    from .review_audits import _resolved_ast_name

    if not isinstance(node, ast.Call) or node.keywords:
        return False
    name = _resolved_ast_name(node.func, aliases).removeprefix("builtins.")
    if name not in {"getattr", "hasattr", "setattr"} or len(node.args) not in (
        {3} if name == "setattr" else {2, 3} if name == "getattr" else {2}
    ):
        return False
    if not isinstance(node.args[1], ast.Name) or node.args[1].id != key:
        return False
    current = node
    while (parent := parents.get(id(current))) is not loop:
        if parent is None or isinstance(
            parent,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.For,
                ast.While,
                ast.Lambda,
            ),
        ):
            return False
        current = parent
    return True


def close_selected_import_sources(context, selection, sites, modeled_roots):
    """Record a captured import closure and retain sources only when it is complete."""
    if not sites:
        return sites
    proof = eager_import_closure(context["index"], sites, modeled_roots)
    context.setdefault("selected_import_closures", {})[selection.as_posix()] = proof
    return sites if proof["closed"] else None


def eager_import_closure(index, entries, modeled_roots):
    """Close captured import effects; external nonmodels remain explicit premises."""
    inventory = captured_import_inventory(index)
    pending, seen, unresolved, modeled = list(entries), set(), [], []
    standard = _eager_import_model_roots()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        if not index.validate(path):
            unresolved.append(
                {"path": path.as_posix(), "reason": "stale_import_source"}
            )
            continue
        seen.add(path)
        pending.extend(
            parent / "__init__.py"
            for parent in path.parents
            if parent / "__init__.py" in index.snapshots
        )
        for node in ast.walk(index.snapshots[path]):
            for module, imported in _eager_import_edges(node):
                result = _eager_import_target(
                    index,
                    inventory,
                    path,
                    node,
                    module,
                    imported,
                    standard,
                    modeled_roots,
                )
                event = {
                    "path": path.as_posix(),
                    "sha256": index.inventory[path],
                    "span": [
                        node.lineno,
                        node.col_offset,
                        node.end_lineno,
                        node.end_col_offset,
                    ],
                    "module": "." * getattr(node, "level", 0) + module,
                }
                if result.get("source") is not None:
                    pending.append(result["source"])
                elif result.get("model") is not None:
                    modeled.append({**event, "model": result["model"]})
                else:
                    unresolved.append({**event, "reason": result["reason"]})
    return {
        "closed": not unresolved,
        "unresolved": unresolved,
        "modeled": modeled,
        "sources": [
            {"path": p.as_posix(), "sha256": index.inventory[p]} for p in sorted(seen)
        ],
    }


def _eager_import_model_roots():
    return frozenset(sys.stdlib_module_names) | frozenset(sys.builtin_module_names)


def _eager_import_edges(node):
    if isinstance(node, ast.Import):
        return [(alias.name, None) for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        return [
            (node.module or "", alias.name if alias.name != "*" else None)
            for alias in node.names
        ]
    return []


def _eager_import_target(
    index, inventory, path, node, module, imported, standard, models
):
    target = resolve_import_source(
        index.root,
        path,
        node,
        module,
        inventory,
        imported=imported,
        captured=True,
        source_index=index,
    )
    if target is not None:
        return {"source": target}
    choices = import_source_choices(
        index.root, path, node, module, imported, captured_inventory=inventory
    )
    if any(candidate in index.snapshots for candidate, _ in choices):
        return {"reason": "ambiguous_eager_import_source"}
    if getattr(node, "level", 0):
        return {"reason": "uncaptured_relative_import_effects"}
    prefixes = [
        module.split(".")[:length] for length in range(1, len(module.split(".")))
    ]
    if any(
        base.joinpath(*parts).with_suffix(".py") in index.snapshots
        or base.joinpath(*parts, "__init__.py") in index.snapshots
        for base in import_source_bases(
            index.root, path, node, captured_inventory=inventory
        )
        for parts in prefixes
    ):
        return {"reason": "captured_eager_import_parent_shadow"}
    root = module.partition(".")[0]
    if root in models:
        return {"model": "existing_framework_api_model"}
    if root in (standard or ()):
        return {"model": "python_standard_library_model"}
    return {"reason": "unmodeled_eager_import_effects"}


def native_import_profile(file_count):
    """Select a bounded static import profile or return an unsupported profile for invalid file counts."""
    if type(file_count) is not int or not 0 <= file_count <= 2000:
        return {"id": "unsupported", "bindings": 0, "characters": 0}
    expanded = file_count > 460
    return {
        "id": "expanded-static-v1" if expanded else "standard-static-v1",
        "bindings": 8192 if expanded else 4096,
        "characters": 2097152 if expanded else 1048576,
    }


def new_import_views(file_count):
    """Create an empty resolved-import view with counters and the profile selected for the source inventory size."""
    return {
        "resolved": {},
        "bindings": 0,
        "characters": 0,
        "profile": native_import_profile(file_count),
    }


def import_configuration(identity, collection, file_count):
    """Combine import identity and collection metadata with the selected native import-context profile."""
    return {
        **identity,
        "pytest_collection": collection or {"state": "default"},
        "native_import_context": native_import_profile(file_count),
    }


def import_context_metadata(files, edges, configuration):
    """Describe the one-hop AST import model, resolved edges, configuration sources, and inventory-sized profile."""
    return {
        "mode": "one_local_import_hop_ast_only",
        "resolved_edges": edges,
        "edge_count": len(edges),
        "configuration_sources": configuration,
        "import_context_profile": native_import_profile(len(files)),
    }


def capture_project_imports(views, path, imports, eligible):
    """Retain the whole immutable view or discard it on either hard limit."""
    if not views:
        return
    profile = views.get("profile", native_import_profile(0))
    if profile not in [native_import_profile(n) for n in (0, 461)]:
        views.clear()
        return
    views.setdefault("eligible", MappingProxyType(eligible))
    views["bindings"] += len(imports)
    views["characters"] += sum(
        len(alias) + len(str(source)) + len(symbol or "")
        for alias, (source, symbol) in imports.items()
    )
    if (
        views["bindings"] > profile["bindings"]
        or views["characters"] > profile["characters"]
    ):
        views.clear()
        return
    views["resolved"][path] = MappingProxyType(dict(imports))


def project_import_views(views, snapshots):
    """Require exactly the original complete resolver inventory."""
    if (
        views
        and views.get("profile", native_import_profile(0))
        == native_import_profile(len(snapshots))
        and views.get("eligible") == {p.resolve(): p for p in snapshots}
        and views["resolved"].keys() == snapshots.keys()
    ):
        return MappingProxyType(dict(views["resolved"]))
    return None


def _full_repository_workspace_cached_source_entry(generation):
    from . import context_efficiency as engine

    cached, key = (
        engine._FULL_REPOSITORY_WORKSPACE_PREFIX_CACHE,
        generation.get("workspace_prefix_cache_key"),
    )
    valid_size = False
    if type(cached) is tuple and len(cached) == 8:
        try:
            valid_size = cached[7] == engine._full_repository_workspace_cache_size(
                cached
            )
        except Exception:
            pass
    if (
        not valid_size
        or key is None
        or type(key) is not tuple
        or len(key) != 3
        or cached[0] != key
        or cached[5] is None
        or cached[7] > engine.FULL_REPOSITORY_WORKSPACE_CACHE_MAX_BYTES
    ) or (
        cached[6] != engine._full_repository_workspace_cache_identity(generation, key)
    ):
        return None
    if not isinstance(cached[5], tuple) or len(cached[5]) != 2:
        return None
    return cached


def _full_repository_workspace_cache_load_source(generation):
    cached = _full_repository_workspace_cached_source_entry(generation)
    if cached is None:
        return None
    source_bytes, bindings = cached[5]
    if not isinstance(source_bytes, dict) or not isinstance(bindings, list):
        return None
    inventory = {row["path"]: row for row in generation["inventory"]}
    names = [item.get("path") for item in bindings if isinstance(item, dict)]
    if (
        len(names) != len(inventory)
        or set(names) != set(inventory)
        or set(source_bytes) != set(inventory)
    ):
        return None
    file_by_name = {
        path.relative_to(generation["root"]).as_posix(): path
        for path in generation["files"]
    }
    if (
        set(file_by_name) != set(inventory)
        or any(not isinstance(value, bytes) for value in source_bytes.values())
        or sum(map(len, source_bytes.values()))
        > generation["source_retention_limit_bytes"]
    ):
        return None
    captured = {}
    for binding in bindings:
        name, data = binding["path"], source_bytes.get(binding["path"])
        row = inventory[name]
        if (
            not isinstance(data, bytes)
            or len(data) != binding.get("bytes")
            or binding.get("sha256") != row.get("sha256")
            or hashlib.sha256(data).hexdigest() != row.get("sha256")
            or file_by_name[name].is_symlink()
        ):
            return None
        captured[file_by_name[name]] = data
    if len(captured) != len(generation["files"]):
        return None
    generation["workspace_source_capture_reuse"] = {
        "files": len(captured),
        "bytes": sum(map(len, captured.values())),
        "cache_accounted_bytes": cached[7],
    }
    return captured, deepcopy(bindings)


def _workspace_security_configuration(engine, generation, audit):
    root = generation["root"]
    config_bindings = []
    config_bytes = {}
    names = {row["path"] for row in generation["frame"]["candidates"]}
    names.add("requirements.txt")
    config_identity = []
    for name in sorted(names):
        row = engine._full_repository_configuration_binding(root, name)
        config_identity.append(row)
        if row.get("state") != "read":
            if row.get("state") != "absent":
                raise RuntimeAuditError(
                    "E_CONTEXT_CONFIG", "security config unavailable"
                )
            continue
        raw = audit._security_source_bytes(root, name)
        if len(raw) > audit.MAX_BYTES or engine.sha256_bytes(raw) != row["sha256"]:
            raise RuntimeAuditError("SOURCE_DRIFT", "captured security config changed")
        config_bytes[name] = raw
        config_bindings.append(
            {"path": name, "sha256": row["sha256"], "bytes": len(raw)}
        )

    return config_bindings, config_bytes, config_identity


def _full_repository_workspace_security_context(engine, generation, audit):
    from .context_efficiency import (
        _full_repository_workspace_cache_load_source,
        bind_application_fixture_context,
    )

    root, files = generation["root"], generation["files"]
    retention_limit = generation.get("source_retention_limit_bytes")
    capture_options = (
        {} if retention_limit is None else {"retention_limit": retention_limit}
    )
    reused = _full_repository_workspace_cache_load_source(generation)
    if reused is None:
        generation["workspace_source_capture_reuse"] = {"files": 0, "bytes": 0}
        captured, bindings, _manifest, _cacheable = audit._oracle_source_inputs(
            root, files, **capture_options
        )
    else:
        captured, bindings = reused
    inventory = {row["path"]: row for row in generation.get("inventory", ())}
    for binding in bindings:
        prior = inventory.get(binding["path"])
        if prior is not None and prior.get("sha256") != binding.get("sha256"):
            raise RuntimeAuditError(
                "SOURCE_DRIFT", "source changed between inventory and context capture"
            )
    if len(captured) < len(bindings):
        raise RuntimeAuditError(
            "E_SOURCE_RETENTION", "workspace source retention budget exhausted"
        )
    if len(captured) == len(files) == len(bindings):
        generation["workspace_source_capture_for_cache"] = (
            {
                path.relative_to(root).as_posix(): data
                for path, data in captured.items()
            },
            bindings,
        )
    snapshots = audit.contracts.bound_snapshots(root, files, captured, bindings)
    hashes = {root / row["path"]: row["sha256"] for row in bindings}
    contexts = {path: {} for path in snapshots}

    config_bindings, config_bytes, config_identity = _workspace_security_configuration(
        engine, generation, audit
    )

    def captured_config(_root, name):
        if name not in config_bytes:
            raise FileNotFoundError(name)
        return config_bytes[name]

    symbolic_imports = {}
    source_paths = set(snapshots)
    binding_paths = [root / row["path"] for row in bindings]
    symbolic_inputs_complete = (
        callable(getattr(audit, "_oracle_imports", None))
        and source_paths == set(captured) == set(hashes)
        and len(binding_paths) == len(set(binding_paths)) == len(source_paths)
        and all(
            isinstance(hashes[path], str)
            and len(hashes[path]) == 64
            and hashes[path] == hashlib.sha256(captured[path]).hexdigest()
            for path in source_paths
        )
    )
    if symbolic_inputs_complete:
        eligible = CapturedImportInventory(root, tuple(snapshots))
        symbolic_imports = {
            path: audit._oracle_imports(root, path, tree, eligible, captured=True)
            for path, tree in snapshots.items()
        }
        symbolic_inputs_complete = set(symbolic_imports) == source_paths
    if symbolic_inputs_complete:
        from .source_provenance import bind_credential_consumers

        bind_credential_consumers(
            audit.integrity,
            root,
            snapshots,
            symbolic_imports,
            contexts,
            captured,
            inventory=hashes,
        )
    bind_application_fixture_context(
        root,
        snapshots,
        contexts,
        config_bindings,
        captured_config,
        audit.MAX_BYTES,
        source_bytes=captured,
        source_inventory=hashes,
        imports=symbolic_imports if symbolic_inputs_complete else None,
    )
    audit.integrity.bind_fixed_program_workspace(
        root, contexts, snapshots, files, captured
    )
    return {
        "contexts": contexts,
        "source_bytes": captured,
        "bindings": bindings + config_bindings,
        "snapshots": snapshots,
        "symbolic_imports": symbolic_imports if symbolic_inputs_complete else {},
        "fingerprints": {},
        "config_identity": config_identity,
    }


_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)


_STRUCTURAL_SET_FIELDS = (
    "module_rebindings",
    "dynamic_getattr_modules",
    "source_classes",
) + ("implementation_contract_lines",)
_STRUCTURAL_MAP_FIELDS = ("module_imports", "class_imports", "benchmark_constants")


def encode_structural_context(context):
    """Encode all structural oracle bindings for the bounded in-memory cache."""
    return {
        **{key: sorted(context.get(key, set())) for key in _STRUCTURAL_SET_FIELDS},
        **{key: context.get(key, {}) for key in _STRUCTURAL_MAP_FIELDS},
    }


def decode_structural_context(payload):
    """Restore structural oracle bindings without weakening their source identity."""
    return {
        **{key: set(payload.get(key, [])) for key in _STRUCTURAL_SET_FIELDS},
        **{key: payload.get(key, {}) for key in _STRUCTURAL_MAP_FIELDS},
    }


def bind_security_call_scopes(tree: ast.AST, nodes=None) -> None:
    """Retain lexical parameter shadowing for nested security call readers."""
    source_sha = getattr(tree, "_oracle_source_sha256", None)
    if (
        source_sha
        and getattr(tree, "_security_scopes_bound_sha256", None) == source_sha
        and getattr(tree, "_security_scope_kind", None) == "module"
    ):
        vars(tree).update(
            _security_sanitizer_provider_cache={},
            _security_builtin_identity_cache={},
            _security_tree_index=None,
        )
        return
    vars(tree).update(
        _security_sanitizer_provider_cache={},
        _security_builtin_identity_cache={},
        _security_tree_index=None,
        _security_parent_scope=None,
        _security_scope_kind="module",
        _security_local_names=set(),
        _security_nonlocal_names=set(),
        _security_calls_by_statement={},
    )
    _bind_security_parents(tree, nodes)
    # Enroll this module first, so its statements never pull in the others.
    _owned_ast_query_facts(_FINGERPRINT_EPOCH.get(), (tree,))
    _bind_security_scope_node(tree, tree, set(), tree)
    if source_sha:
        tree._security_scopes_bound_sha256 = source_sha


def _bind_security_scope_node(node, scope, shadowed, tree, flow_statement=None):
    scope_expr = (ast.Assign, ast.AnnAssign, ast.expr)
    func_types = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
    stack = [(node, flow_statement)]
    while stack:
        cur, fstmt = stack.pop()
        kind = type(cur)
        if kind in func_types:
            _bind_security_function(cur, scope, shadowed, tree, fstmt)
        elif kind is ast.ClassDef:
            _bind_security_class(cur, scope, shadowed, tree, fstmt)
        else:
            if kind is ast.Call:
                _record_security_scope_call(cur, scope, shadowed, fstmt)
            if isinstance(cur, scope_expr):
                cur._security_lexical_scope = scope
            if kind is ast.Attribute:
                cur._security_lexical_scope, cur._security_flow_statement = scope, fstmt
            is_scope, ndict = cur is scope, cur.__dict__
            for val in (ndict.get(f) for f in reversed(cur._fields)):
                for c in reversed(val) if type(val) is list else (val,):
                    if isinstance(c, ast.AST):
                        stack.append((c, c if is_scope else fstmt))


def _bind_security_function(node, scope, shadowed, tree, flow_statement):
    arguments = node.args
    body = node.body if isinstance(node.body, list) else [node.body]
    definition_statement = flow_statement or node
    for decorator in getattr(node, "decorator_list", []):
        _bind_security_scope_node(
            decorator, scope, shadowed, tree, definition_statement
        )
    for default in [*arguments.defaults, *arguments.kw_defaults]:
        if default is not None:
            _bind_security_scope_node(
                default, scope, shadowed, tree, definition_statement
            )
    for annotation in _function_annotations(node):
        _bind_security_scope_node(
            annotation, scope, shadowed, tree, definition_statement
        )
    lexical_parent = (
        getattr(scope, "_security_parent_scope", tree)
        if isinstance(scope, ast.ClassDef)
        else scope
    )
    node._security_parent_scope = lexical_parent
    node._security_class_scope = scope if isinstance(scope, ast.ClassDef) else None
    arguments_names = {
        argument.arg
        for argument in [
            *arguments.posonlyargs,
            *arguments.args,
            *arguments.kwonlyargs,
            *[arg for arg in (arguments.vararg, arguments.kwarg) if arg],
        ]
    }
    node._security_parameter_names = arguments_names
    local_names, nonlocal_names = _security_scope_local_and_nonlocal_names(node)
    node._security_local_names = local_names
    node._security_nonlocal_names = nonlocal_names
    node._security_scope_kind = "function"
    node._security_calls_by_statement = {}
    child_shadowed = shadowed | arguments_names | local_names
    for child in body:
        _bind_security_scope_node(child, node, child_shadowed, tree, child)


def _bind_security_class(node, scope, shadowed, tree, flow_statement):
    for child in [*node.decorator_list, *node.bases]:
        _bind_security_scope_node(child, scope, shadowed, tree, flow_statement or node)
    for keyword in node.keywords:
        _bind_security_scope_node(
            keyword.value, scope, shadowed, tree, flow_statement or node
        )
    node._security_parent_scope = scope
    node._security_scope_kind = "class"
    local_names, nonlocal_names = _security_scope_local_and_nonlocal_names(node)
    node._security_local_names = local_names
    node._security_nonlocal_names = nonlocal_names
    node._security_calls_by_statement = {}
    for child in node.body:
        _bind_security_scope_node(child, node, shadowed, tree, child)


def _security_scope_local_and_nonlocal_names(scope):
    """Collect local and nonlocal bindings in a single walk of the lexical scope."""
    body = getattr(scope, "body", [])
    statements = body if isinstance(body, list) else [body]
    bound, globals_declared, nonlocals_declared = set(), set(), set()
    nested = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    pending = [s for s in statements if isinstance(s, ast.AST)]
    for statement in pending:
        bound.update(_bound_names(statement))
    stack, stock = list(pending), _stock_ast_fields()
    while stack:
        node = stack.pop()
        if isinstance(node, nested):
            continue
        if isinstance(node, ast.Global):
            globals_declared.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            nonlocals_declared.update(node.names)
        else:
            _push_ast_children(node, stack, stock)
    return bound - globals_declared - nonlocals_declared, nonlocals_declared


def _security_scope_local_names(scope):
    return _security_scope_local_and_nonlocal_names(scope)[0]


def _security_apply_import_bindings(body, resolved, stop, audit):
    for statement in body:
        if statement is stop:
            break
        imported = audit._security_aliases([statement])
        for name in audit._bound_names(statement):
            resolved.pop(name, None)
            if name in imported:
                resolved[name] = imported[name]
    return resolved


def _bound_names(statement: ast.AST) -> set[str]:
    epoch = _FINGERPRINT_EPOCH.get()
    if epoch is not None and epoch.active and epoch.query_facts is not None:
        cached = epoch.query_facts.bound_names.get(id(statement))
        if cached is not None and cached[0] is statement:
            return set(cached[1])
        if id(statement) not in epoch.query_facts.nodes and epoch.query_facts.nodes:
            # Synthetic statements are never owned. A miss only skips this cache.
            return _bound_names_uncached(statement)
    facts = _owned_ast_query_facts(epoch, (statement,))
    if facts is None:
        return _bound_names_uncached(statement)
    names = _bound_names_uncached(statement)
    facts.bound_names[id(statement)] = (statement, frozenset(names))
    return names


def _collect_comp_targets(node: ast.AST, targets: set[int]) -> None:
    for generator in node.generators:
        for target in _iter_ast_nodes(generator.target):
            if isinstance(target, ast.Name):
                targets.add(id(target))


def _bound_names_uncached(statement: ast.AST) -> set[str]:
    skip = (*_FUNCTION_NODES, ast.ClassDef, ast.Lambda)
    st = type(statement)
    if st in (ast.Pass, ast.Break, ast.Continue, ast.Global, ast.Nonlocal):
        return set()
    if isinstance(statement, skip):
        return {statement.name} if hasattr(statement, "name") else set()
    if st in (ast.Import, ast.ImportFrom) and "_fields" not in statement.__dict__:
        names: set[str] = set()
        _collect_import_bound_names(statement, names)
        return names
    sidecars = _FINGERPRINT_EPOCH.get() is None
    if sidecars and (c := getattr(statement, "_scan_bound_names", None)) is not None:
        return set(c)
    names = _walk_bound_names(statement, skip)
    if sidecars and hasattr(statement, "_scan_bound_names"):
        statement._scan_bound_names = frozenset(names)
    return names


def _walk_bound_names(statement, skip):
    comp_targets, names, pending = set(), set(), [statement]
    comp = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
    inert, store_del = (ast.Load, ast.Store, ast.Del), (ast.Store, ast.Del)
    name_t, imp_t, stock = ast.Name, (ast.Import, ast.ImportFrom), _stock_ast_fields()
    while pending:
        child = pending.pop()
        if stock and "_fields" not in child.__dict__:
            ct = type(child)
            if ct in inert or _is_plain_const(child):
                continue
            if ct is name_t:
                if (
                    child.id
                    and isinstance(child.ctx, store_del)
                    and (not comp_targets or id(child) not in comp_targets)
                ):
                    names.add(child.id)
                continue
        if isinstance(child, skip):
            continue
        if isinstance(child, comp):
            _collect_comp_targets(child, comp_targets)
        _push_ast_children(child, pending, stock)
        if isinstance(child, imp_t):
            _collect_import_bound_names(child, names)
        elif (not comp_targets or id(child) not in comp_targets) and (
            n := _binding_name(child)
        ):
            names.add(n)
    return names


_STRUCTURAL_VALUE_REPEATS = 4096
_STRUCTURAL_VALUE_DEPTH = 64
_STRUCTURAL_WIDEN_PASS = 4
_STRUCTURAL_OVERSIZED = ("VALUE_SIZE_BUDGET", (), "")


def _security_structural_bounded(value):
    """Collapse a value that repeats or nests itself too often to its origins.

    `a = {"x": a, "y": a}` doubles the value each time, so comparing or joining it
    never finishes. A large literal repeats nothing and keeps full detail.
    """
    pending, visited, repeats = [(value, 0)], set(), 0
    while pending:
        item, depth = pending.pop()
        repeats += id(item) in visited
        if repeats > _STRUCTURAL_VALUE_REPEATS or depth > _STRUCTURAL_VALUE_DEPTH:
            return _security_structural_origins(value, (_STRUCTURAL_OVERSIZED,))
        visited.add(id(item))
        pending.extend((child, depth + 1) for _, child in item.items)
    return value


def _security_structural_oversized(value):
    """Whether a collapsed value, or a read from one, still carries an origin."""
    return bool(value.roots) and _STRUCTURAL_OVERSIZED in value.trace


def _security_structural_origins(value, trace=()):
    roots, visited, pending = set(), set(), [value]
    while pending:
        item = pending.pop()
        if id(item) not in visited:
            visited.add(id(item))
            roots.update(item.roots, item.class_roots)
            pending.extend(child for _, child in item.items)
    return type(value)(
        roots=frozenset(roots),
        class_roots=value.class_roots,
        unknown=True,
        content_unknown=True,
        trace=trace,
    )


def _security_structural_widen(state, previous):
    """Reduce values that still change after many passes to their origins.

    Origins can only be added, so a loop that keeps nesting a value settles.
    """
    before = getattr(previous, "values", {})
    for name, value in getattr(state, "values", {}).items():
        if value != before.get(name):
            kept = tuple(step for step in value.trace if step == _STRUCTURAL_OVERSIZED)
            state.values[name] = _security_structural_origins(value, kept)


class _SecurityFlowState(set):
    """Possible origins, proved origins and definite bindings on one captured path."""

    def __init__(
        self, tags=(), values=None, bound=(), proven=None, path_supported=True
    ):
        super().__init__(tags)
        self.values, self.bound = dict(values or {}), set(bound)
        self.proven = set(self if proven is None else proven)
        self.path_supported = path_supported

    def copy(self):
        """Clone possible and proven origins without sharing mutable containers."""
        return type(self)(
            self, self.values, self.bound, self.proven, self.path_supported
        )

    def unresolved(self):
        """Retain possible observations while withdrawing unproved path authority."""
        result = self.copy()
        result.path_supported = False
        result.proven.clear()
        return result

    def supported_view(self):
        """Project only origins supported by a proven continuing source path."""
        if not self.path_supported:
            return None
        if self.proven == set(self):
            return self
        values = {
            name: value
            for name, value in self.values.items()
            if name not in self or name in self.proven
        }
        return type(self)(self.proven, values, self.bound)

    def assign(self, statement, aliases, other_states, helpers, transfer):
        """Apply the canonical assignment transfer to possible and proven origins."""
        same = self.path_supported and self.proven == set(self)
        proven = set(self.proven)
        if self.path_supported and not same:
            transfer(
                statement,
                aliases,
                proven,
                *(values.copy() for values in other_states),
                helpers,
            )
        transfer(statement, aliases, self, *other_states, helpers)
        self.proven = set(self) if same else proven if self.path_supported else set()
        self.bound.update(_bound_names(statement))

    def difference_update(self, names):
        """Remove invalidated bindings from tags, proofs and captured values."""
        names = tuple(names)
        super().difference_update(names)
        self.proven.difference_update(names)
        for name in names:
            self.values.pop(name, None)

    def discard(self, name):
        """Discard one binding consistently across the captured flow state."""
        super().discard(name)
        self.proven.discard(name)
        self.values.pop(name, None)


def security_literal_branch_blocks(
    statement, values=None, *, singleton_identity=False, expression_values=None
):
    """Select only bounded, side-effect-free literal guards; unknown keeps both arms."""
    from .review_audits import _constant_truth_value

    from .credential_role_identity_effects import _validated_exact_scalar

    nodes = tuple(islice(ast.walk(statement.test), 129))
    if len(nodes) > 128:
        return statement.body, statement.orelse
    known = {
        name: scalar[0]
        for kind, env in ((ast.Name, values), (ast.Attribute, expression_values))
        for node in nodes
        if isinstance(node, kind)
        for name in (node.id if kind is ast.Name else ast.dump(node),)
        for value in ((env or {}).get(name),)
        if value is not None
        for scalar in (_validated_exact_scalar(value),)
        if all((scalar, not value.unknown, not value.content_unknown, not value.roots))
    }
    projected = {
        id(child)
        for node in nodes
        if isinstance(node, ast.Attribute)
        if ast.dump(node) in known
        for child in ast.walk(node.value)
    }
    allowed = (
        ast.Constant,
        ast.Name,
        ast.Attribute,
        ast.List,
        ast.Tuple,
        ast.Set,
        ast.Dict,
        ast.Load,
        ast.UnaryOp,
        ast.Not,
        ast.BoolOp,
        ast.And,
        ast.Or,
        ast.Compare,
        ast.Eq,
        ast.NotEq,
        *((ast.Is,) if singleton_identity else ()),
        ast.Lt,
        ast.LtE,
        ast.Gt,
        ast.GtE,
        ast.In,
        ast.NotIn,
    )
    literal_budgets = {
        str: (len, 4096),
        bytes: (len, 4096),
        int: (int.bit_length, 1024),
    }
    measured_literals = (
        (node.value, literal_budgets[type(node.value)])
        for node in nodes
        if isinstance(node, ast.Constant)
        if type(node.value) in literal_budgets
    )
    invalid_nodes = any(not isinstance(node, allowed) for node in nodes)
    unbound_reads = any(
        (node.id if isinstance(node, ast.Name) else ast.dump(node)) not in known
        for node in nodes
        if isinstance(node, (ast.Name, ast.Attribute))
        if id(node) not in projected
    )
    oversized_literals = any(
        measure(value) > limit for value, (measure, limit) in measured_literals
    )
    if any((invalid_nodes, unbound_reads, oversized_literals)):
        return statement.body, statement.orelse
    truth = _constant_truth_value(statement.test, known)
    return {True: (statement.body,), False: (statement.orelse,)}.get(
        truth, (statement.body, statement.orelse)
    )


def _security_loop_block_findings(statement, flow, walk, inspect, bind_targets):
    from . import review_audits as audit

    expression = statement.test if isinstance(statement, ast.While) else statement.iter
    findings = inspect(expression, flow)
    if statement.body and audit._unreachable_constant_branch(
        statement, statement.body[0]
    ):
        emitted, exits = walk(statement.orelse, flow)
        return [*findings, *emitted], exits
    endless = (
        isinstance(statement, ast.While)
        and isinstance(statement.test, ast.Constant)
        and bool(statement.test.value)
    )
    targets = (
        audit._bound_names(statement.target)
        if isinstance(statement, (ast.For, ast.AsyncFor))
        else set()
    )
    # Exact inert ordered literals are walked once per element, not to a fixed point.
    items = None
    if isinstance(statement, ast.For) and isinstance(
        statement.iter, (ast.Tuple, ast.List)
    ):
        elements = statement.iter.elts
        if len(elements) <= 64 and all(
            isinstance(item, ast.Constant)
            and type(item.value) in {str, bytes, int, float, bool, type(None)}
            for item in elements
        ):
            items = elements
    runner = (
        _security_literal_loop_findings
        if items is not None
        else _security_fixpoint_loop_findings
    )
    emitted, exits = runner(
        statement,
        flow,
        walk,
        inspect,
        bind_targets,
        items,
        endless,
        expression,
        targets,
    )
    return [*findings, *emitted], exits


def _security_loop_outcomes(outgoing, exits):
    """Consume loop-local break/continue while preserving nonlocal abrupt exits."""
    from .finite_capture import _security_merge_exit_states

    _security_merge_exit_states(
        exits,
        {key: value for key, value in outgoing.items() if key in {"return", "raise"}},
    )
    if "break" in outgoing:
        _security_merge_exit_states(exits, {"normal": outgoing["break"]})
    feedback = {}
    for kind in ("normal", "continue"):
        if kind in outgoing:
            _security_merge_exit_states(feedback, {"normal": outgoing[kind]})
    return feedback


def _security_literal_loop_findings(
    statement, flow, walk, inspect, bind_targets, items, endless, expression, targets
):
    """Execute only the captured ordered literal's actual iteration predecessors."""
    from .finite_capture import _security_merge_exit_states

    findings, exits = [], {}
    head = [values.copy() for values in flow]
    for item in items:
        assignment = ast.copy_location(
            ast.Assign(targets=[statement.target], value=item), statement
        )
        emitted, outgoing = walk([assignment, *statement.body], head)
        findings.extend(emitted)
        feedback = _security_loop_outcomes(outgoing, exits)
        if not feedback:
            return findings, exits
        head = feedback["normal"]
    emitted, outgoing = walk(statement.orelse, head)
    findings.extend(emitted)
    _security_merge_exit_states(exits, outgoing)
    return findings, exits


_SECURITY_OBSERVED_LEAVES = SQL_EXEC_METHODS | frozenset(
    "open save debug info warning error critical exception log".split()
)


def _security_observable_scopes(nodes, aliases):
    """Ids of scopes whose flow walk can emit a finding or bind evidence; None walks all.

    The walk reports only at a sink call, a password comparison or an exhausted loop,
    and later readers use only the values it leaves on sink, shell and log calls.
    Those gates do not depend on flow state, so any other scope is provably silent.
    """
    observable, forwards = set(), {}
    for node in nodes:
        if isinstance(node, ast.Call):
            scope = getattr(node, "_security_lexical_scope", None)
            if scope is None:
                return None
            if id(scope) not in observable and _security_call_observable(
                node, aliases, forwards
            ):
                observable.add(id(scope))
        elif isinstance(node, ast.Constant):
            if isinstance(node.value, str) and node.value.casefold() == "password":
                scope = getattr(node, "_security_lexical_scope", None)
                if scope is None:
                    return None
                observable.add(id(scope))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            scope = getattr(
                getattr(node, "iter", None) or node.test,
                "_security_lexical_scope",
                None,
            )
            if scope is None:
                return None
            observable.add(id(scope))
    return observable


def _security_call_observable(call, aliases, forwards):
    """Whether any flow state could make this call report or carry evidence."""
    flow = sys.modules["factoryline.review_integrity"]
    name = flow.security_call_name(call, aliases)
    leaf = getattr(call.func, "attr", None) or getattr(call.func, "id", "")
    if (
        leaf in _SECURITY_OBSERVED_LEAVES
        or name.rpartition(".")[2] in _SECURITY_OBSERVED_LEAVES
        or _security_primitive_call(call, aliases, name)
    ):
        return True
    fn = flow._security_local_helper_definition(call)
    if fn is None:
        return False
    if id(fn) not in forwards:
        forwards[id(fn)] = any(
            isinstance(n, ast.Call)
            and (
                _security_primitive_call(n, aliases)
                or getattr(n.func, "attr", None) in SQL_EXEC_METHODS
            )
            for n in _iter_ast_nodes(fn)
        )
    return forwards[id(fn)]


def _security_primitive_call(call, aliases, name=None):
    flow = sys.modules["factoryline.review_integrity"]
    name = flow.security_call_name(call, aliases) if name is None else name
    return (
        name.startswith("requests.")
        or name in _effects.SHELL_EXECUTION_CALLS
        or (
            name in _effects.SECURITY_CALL_NAMES
            and flow._mod("review_audits")._security_call_finding(name, "", call)
            is not None
        )
    )


def _security_fixpoint_loop_findings(
    statement, flow, walk, inspect, bind_targets, items, endless, expression, targets
):
    """Unknown iteration counts converge in the existing bounded abstract domain."""
    from . import review_audits as audit
    from .finite_capture import (
        _security_merge_branch_states,
        _security_merge_exit_states,
    )

    findings = []
    head = [values.copy() for values in flow]
    exits, exhausted = {}, {}
    if not endless:
        _security_merge_exit_states(exhausted, {"normal": flow})
    for passes in range(64):
        iteration = [values.copy() for values in head]
        if targets:
            bind_targets(expression, targets, iteration)
        emitted, outgoing = walk(statement.body, iteration)
        findings.extend(emitted)
        feedback = _security_loop_outcomes(outgoing, exits)
        if not feedback:
            break
        if not endless:
            _security_merge_exit_states(exhausted, feedback)
        next_head = [values.copy() for values in flow]
        _security_merge_branch_states(next_head, [head, feedback["normal"]])
        if passes >= _STRUCTURAL_WIDEN_PASS:
            _security_structural_widen(next_head[0], head[0])
        if all(
            left == right
            and getattr(left, "values", {}) == getattr(right, "values", {})
            and getattr(left, "bound", set()) == getattr(right, "bound", set())
            and getattr(left, "proven", set(left))
            == getattr(right, "proven", set(right))
            for left, right in zip(head, next_head)
        ):
            break
        head = next_head
    else:
        findings.append(
            audit._security_finding(
                "SECURITY_AUDIT_INCOMPLETE",
                "<control-flow>",
                statement,
                "Loop source-flow fixed point exceeded its bounded state iterations.",
                "HIGH",
                reason="loop_fixed_point_exhausted",
            )
        )
    if "normal" in exhausted:
        emitted, outgoing = walk(statement.orelse, exhausted["normal"])
        findings.extend(emitted)
        _security_merge_exit_states(exits, outgoing)
    return findings, exits


# Native database import, context and receiver proof helpers.


def _db_python_collect_bounds(nodes, symbols):
    bound, mutated_modules, star_import = set(), set(), False
    effects = (ast.Attribute, ast.Call, ast.Subscript, ast.Assign, ast.AnnAssign)
    store_del = (ast.Store, ast.Del)
    defs = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    skip = (ast.Load, *store_del, ast.Constant)
    for node in nodes:
        nt = type(node)
        if nt in skip or (nt is ast.Attribute and type(node.ctx) is ast.Load):
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, store_del):
            bound.add(node.id)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, (*defs, ast.MatchAs, ast.MatchStar, ast.ExceptHandler)):
            bound.add(node.name)
        elif isinstance(node, ast.MatchMapping):
            bound.add(node.rest)
        elif isinstance(node, ast.ImportFrom):
            star_import = star_import or any(a.name == "*" for a in node.names)
        elif isinstance(node, effects) and not _db_python_direct_module_effect(
            node, symbols, bound, mutated_modules
        ):
            _db_python_reflective_module_effect(node, symbols, mutated_modules)
    if star_import:
        bound.update(symbols)
    return bound, mutated_modules


_DB_DRIVER_MODULES = frozenset({"sqlite3", "contextlib", "psycopg", "psycopg2"})


def _db_python_symbols(tree):
    scope = _DB_PROJECTION.get()
    if scope is not None and tree in scope.symbols:
        symbols, shadowed = scope.symbols[tree]
        return dict(symbols), set(shadowed)
    if not any(
        isinstance(s, (ast.Import, ast.ImportFrom)) and _db_import_bindings(s)
        for s in tree.body
    ):
        if scope is not None and isinstance(tree, ast.Module) and scope.remaining > 0:
            scope.symbols[tree] = ({}, frozenset())
        return {}, set()
    nodes = _db_module_nodes(tree)
    symbols, seen, import_counts = _db_python_initial_symbols(tree, nodes)
    bound, mutated_modules = _db_python_collect_bounds(nodes, symbols)
    imports = {
        n: stmt.lineno
        for stmt in tree.body
        for n, q in _db_import_bindings(stmt)
        if q.startswith("psycopg")
    }
    if imports:
        bound.update(
            n.id
            for n in nodes
            if isinstance(n, ast.Name) and imports.get(n.id, 0) > n.lineno
        )
    bound.update(n for n, q in symbols.items() if q.split(".")[0] in mutated_modules)
    mutated = (
        bound
        | {n for n, c in seen.items() if c > 1}
        | {n for n, c in import_counts.items() if c > 1}
    ) & symbols.keys()
    if scope is not None and tree in scope.nodes:
        scope.symbols[tree] = dict(symbols), frozenset(mutated)
    return symbols, mutated


def _db_python_initial_symbols(tree, nodes):
    symbols, seen, import_counts = {}, {}, {}
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for local, qualified in _db_import_bindings(node):
                seen[local] = seen.get(local, 0) + 1
                symbols[local] = qualified
    for node in _db_tree_meta(tree, nodes=nodes)[2]:
        for local in _db_python_import_names(node):
            import_counts[local] = import_counts.get(local, 0) + 1
    return symbols, seen, import_counts


def _db_python_mutation_target(node):
    """Identify direct, reflective, or aliased writes to a driver or receiver."""
    match node:
        case ast.Attribute(owner, _, ast.Store() | ast.Del()) | ast.Call(
            ast.Attribute(_, "object"), [owner, *_]
        ):
            while isinstance(owner, ast.Attribute):
                owner = owner.value
            return getattr(owner, "id", None)
        case ast.Call(ast.Attribute(ast.Name(name), "close")) | ast.Call(
            ast.Attribute(ast.Attribute(ast.Name(name), "__dict__"), _)
        ):
            return name
        case ast.Call(
            ast.Name("setattr" | "delattr" | "vars")
            | ast.Attribute(_, "setattr" | "delattr"),
            [ast.Name(name), *_],
        ):
            return name
        case ast.Subscript(
            ast.Attribute(ast.Name(name), "__dict__"), _, ast.Store() | ast.Del()
        ):
            return name
        case ast.Assign(value=ast.Name(name)) | ast.AnnAssign(value=ast.Name(name)):
            return name
    return None


def _db_python_direct_module_effect(node, symbols, bound, mutated_modules):
    name = _db_python_mutation_target(node)
    if symbols.get(name) not in _DB_DRIVER_MODULES:
        return False
    if isinstance(node, ast.Attribute) and symbols[name] not in {"psycopg", "psycopg2"}:
        if node.attr not in {"connect", "Row", "contextmanager", "closing"}:
            return False
    bound.add(name)
    mutated_modules.add(symbols[name])
    return True


def _db_python_reflective_module_effect(node, symbols, mutated_modules):
    match node:
        case ast.Call(
            ast.Name("exec" | "eval" | "globals" | "locals" | "__import__")
        ) | ast.Call(ast.Name("vars"), []):
            mutated_modules.update(_DB_DRIVER_MODULES)
        case ast.Call(
            ast.Name("patch") | ast.Attribute(_, "patch"),
            [ast.Constant(str() as target), *_],
        ):
            module = target.partition(".")[0]
            if module in {"psycopg", "psycopg2"}:
                mutated_modules.add(module)
        case ast.Call(ast.Name("vars"), [ast.Name(name), *_]) if (
            symbols.get(name) in _DB_DRIVER_MODULES
        ):
            mutated_modules.add(symbols[name])
        case ast.Subscript(
            ast.Attribute(ast.Name("sys"), "modules"), ast.Constant(name)
        ) if name in _DB_DRIVER_MODULES:
            mutated_modules.add(name)


def _db_python_pg_imports(tree):
    """Check module effects even for function-local driver imports."""
    imports = {
        (n, q)
        for stmt in _db_tree_meta(tree)[2]
        for n, q in _db_import_bindings(stmt)
        if q.split(".")[0] in {"psycopg", "psycopg2"}
    }
    if not imports or len(dict(imports)) != len(imports):
        return frozenset()
    nodes = _db_module_nodes(tree)
    bound, mutated = _db_python_collect_bounds(nodes, dict(imports))
    return frozenset(
        (n, q) for n, q in imports if n not in bound and q.split(".")[0] not in mutated
    )


def _db_python_pg_effects(statement, connections):
    """Drop only live PostgreSQL handles touched or passed to an opaque call."""
    if not connections:
        return
    drivers = {d for d in connections.values() if d.startswith("psycopg")}
    if not drivers:
        return
    if isinstance(statement, _FUNCTION_NODES):
        statement = ast.Module(
            body=[statement.args, *statement.decorator_list], type_ignores=[]
        )
    for node in _dca._db_python_export_scope_nodes(statement):
        name = _db_python_mutation_target(node)
        if connections.get(name) in drivers:
            connections.pop(name)
        if isinstance(node, ast.Call):
            for arg in (*node.args, *(kw.value for kw in node.keywords)):
                for escaped in _db_python_escaped_receivers(arg, connections, drivers):
                    connections.pop(escaped)


def _db_import_bindings(node):
    if isinstance(node, ast.Import):
        return [
            (
                alias.asname or alias.name.split(".")[0],
                alias.name if alias.asname else alias.name.split(".")[0],
            )
            for alias in node.names
            if alias.name in _DB_DRIVER_MODULES
            or alias.name.split(".")[0] == "sqlalchemy"
        ]
    if not isinstance(node, ast.ImportFrom) or not node.module or node.level:
        return []
    if (
        node.module in _DB_DRIVER_MODULES
        or node.module == "flask_sqlalchemy"
        or node.module.startswith("sqlalchemy")
    ):
        return [
            (alias.asname or alias.name, node.module + "." + alias.name)
            for alias in node.names
        ]
    if node.module in {"typing", "typing_extensions"}:
        return [
            (alias.asname or alias.name, "typing.Annotated")
            for alias in node.names
            if alias.name == "Annotated"
        ]
    return []


def _db_context_traversal_refactor_helpers():
    """Bind all context traversal extraction helpers into database cache identity."""
    return (
        *_attrs(
            sys.modules[__name__],
            "_db_context_traversal_refactor_helpers _attrs _ast_parent_map "
            "_is_plain_const _fp_is_plain_leaf _push_ast_children _stock_ast_fields "
            "_db_python_mutation_target _db_python_pg_imports _db_python_pg_effects "
            "_db_python_context_name_stable _db_python_scope_assignment "
            "_db_python_nested_scope _db_python_nested_class_scope "
            "_db_python_sqlite_module_safety _db_python_sqlite_attr_mutation "
            "_db_python_local_sqlite_bindings _db_python_apply_local_import "
            "_db_python_is_sqlite_connection_class _db_python_execute_receiver_name "
            "_db_node_has_db_activity _db_python_comprehension_scope "
            "_db_python_call_effects _db_python_call_target "
            "_db_python_apply_evaluated_call _db_python_evaluated_argument_escapes",
        ),
        *_attrs(
            _dca,
            "_db_python_contextmanager_descriptor _db_python_contextmanager_argument "
            "_db_python_context_body _db_python_guard_stable "
            "_db_python_guard_passthrough _db_python_guard_descriptor "
            "_db_python_guard_mode _db_python_pg_driver",
        ),
    )


def _db_python_context_exports(unique, import_module):
    """Bind direct context imports only to unique, unmodified captured sources."""
    scope = _DB_PROJECTION.get()
    cm_cache = getattr(scope, "cm_cache", None)
    candidates = []
    for module, (path, tree, shadowed, exports) in unique.items():
        if scope is not None and hasattr(scope, "unique_paths"):
            scope.unique_paths.add(path)
        symbols, local_shadowed = _db_python_symbols(tree)
        if any(
            v in {"contextlib", "contextlib.contextmanager"} for v in symbols.values()
        ):
            cm = _db_python_contextmanagers(tree, symbols, local_shadowed)
            symbols.update(cm)
            gcm = _db_python_guarded_contextmanagers(tree, symbols, local_shadowed)
        else:
            cm, gcm = {}, {}
        if cm_cache is not None:
            cm_cache[tree] = (cm, gcm)
        summaries = {**cm, **gcm}
        for name, marker in summaries.items():
            if name not in shadowed:
                candidates.append((module, name, marker, exports))
    trees = [(module, row[1]) for module, row in unique.items()]
    for provider, name, marker, exports in candidates:
        if not _db_python_context_export_stable(trees, provider, name, import_module):
            continue
        fields = marker.split(":")
        fields[1] = "0"  # A verified imported binding is available at module entry.
        exports[name] = ("symbol", ":".join(fields))
    _db_python_witnessed_field_contexts(unique, import_module)
    _dca._db_python_server_field_contexts(unique, import_module)
    _db_python_call_contexts(unique, import_module)
    if scope is not None and hasattr(scope, "exports_scanned"):
        scope.exports_scanned = True


def _db_python_witnessed_field_contexts(unique, import_module):
    return _dca._db_python_witnessed_field_contexts_impl(
        unique,
        import_module,
        _db_python_plain_path_fields,
        _db_python_context_export_stable,
        _db_python_class_witnesses,
        _db_python_constructor_called_methods,
        _db_python_self_or_field_mutated,
    )


def _db_python_call_contexts(unique, import_module):
    """Bind direct, unshadowed calls to captured resource-bearing functions."""

    rows = [(module, *row[:2]) for module, row in unique.items()]
    functions = _dca._db_collect_call_functions(
        rows,
        _db_python_symbols,
        _db_python_returned_sqlite_connect,
        _db_python_resource_function,
    )
    if not functions:
        return
    trees = [(module, tree) for module, _, tree in rows]
    owners = {m for m, _ in functions}
    for module, path, tree in rows:
        digest = getattr(tree, "_db_source_sha256", None)
        if isinstance(digest, str):
            _db_python_bind_tree_calls(
                module, path, tree, digest, functions, trees, import_module, owners
            )


def _db_python_bind_tree_calls(
    module, path, tree, digest, functions, trees, import_module, owners=None
):
    import_froms = _db_tree_meta(tree)[1]
    # Resolve only matching imports, preserving duplicates and lexical order.
    imports = defaultdict(list)
    for node in import_froms:
        provider = import_module(module, node)
        for local in {
            a.asname or a.name for a in node.names if (provider, a.name) in functions
        }:
            imports[local].append(node)
    if not imports and (owners is not None and module not in owners):
        return
    nodes = _db_module_nodes(tree)
    parents = None
    stability = {}
    for call in nodes:
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
            continue
        local = call.func.id
        if local not in imports and (module, local) not in functions:
            continue
        if parents is None:
            parents = _ast_parent_map(nodes, by_id=False) if imports else {}
        options = _db_python_call_options(
            module,
            local,
            call,
            imports.get(local, ()),
            parents,
            functions,
            import_module,
        )
        if len(options) != 1:
            continue
        function, source, source_hash, provider_tree, provider_module, connect = (
            options[0]
        )
        if not _db_python_call_stable(
            tree,
            nodes,
            module,
            local,
            function,
            provider_module,
            trees,
            import_module,
            stability,
        ):
            continue
        provider_symbols, provider_shadowed = _db_python_symbols(provider_tree)
        call._db_callee_context = {
            "function": function,
            "source": source,
            "source_sha256": source_hash,
            "callsite": path,
            "callsite_sha256": digest,
            "line": call.lineno,
            "symbols": provider_symbols,
            "shadowed": provider_shadowed,
            "returned_sqlite_connect": connect,
        }
        _dca._db_mark_callee_context(path, tree)


def _db_python_call_stable(
    tree,
    nodes,
    module,
    local,
    function,
    provider_module,
    project_trees,
    import_module,
    stability,
):
    # The node snapshot and memo belong to one caller tree, never to another scan.
    caller_key = (module, local)
    if caller_key not in stability:
        stability[caller_key] = not any(
            isinstance(n, ast.Name)
            and n.id == local
            and isinstance(n.ctx, (ast.Store, ast.Del))
            or isinstance(n, ast.arg)
            and n.arg == local
            for n in nodes
        ) and _db_python_context_export_stable(
            [(module, tree)], module, local, import_module
        )
    if not stability[caller_key]:
        return False
    provider_key = (provider_module, function.name)
    if provider_key not in stability:
        stability[provider_key] = _db_python_context_export_stable(
            project_trees, provider_module, function.name, import_module
        )
    return stability[provider_key]


def _db_python_resource_function(node, tree, counts):
    parameters = _db_python_argument_names(node.args)
    if not parameters or not any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "execute"
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id in parameters
        for n in _iter_ast_nodes(node)
    ):
        return False
    if not counts:
        kinds = (ast.FunctionDef, ast.ClassDef)
        counts.update(
            Counter(n.name for n in _db_module_nodes(tree) if isinstance(n, kinds))
        )
    return counts.get(node.name) == 1


def _db_python_returned_sqlite_connect(function, symbols, shadowed, nodes):
    """Identify a fresh SQLite connection returned without rebinding or escaping."""
    final = function.body[-1]
    if not isinstance(final, ast.Return) or not isinstance(final.value, ast.Name):
        return None
    name = final.value.id
    if name in _db_python_argument_names(function.args):
        return None
    assignments = [
        statement
        for statement in function.body[:-1]
        if isinstance(statement, ast.Assign)
        and len(statement.targets) == 1
        and isinstance(statement.targets[0], ast.Name)
        and statement.targets[0].id == name
        and _db_python_sqlite_connect(statement.value, symbols, shadowed)
    ]
    if len(assignments) != 1:
        return None
    assignment = assignments[0]
    other_body = ast.Module(
        body=[statement for statement in function.body if statement is not assignment],
        type_ignores=[],
    )
    written, wildcard = _db_python_write_names(other_body)
    if wildcard or name in written:
        return None
    parents = {
        child: parent
        for parent in ast.walk(function)
        for child in ast.iter_child_nodes(parent)
    }
    if any(
        isinstance(node, (ast.Yield, ast.YieldFrom, ast.Global, ast.Nonlocal))
        or isinstance(node, ast.Return)
        and node is not final
        for node in parents
    ):
        return None
    shadowed = shadowed | written | _db_python_argument_names(function.args)
    if any(
        not _db_python_return_receiver_use(node, parents, symbols, shadowed)
        for node in parents
        if isinstance(node, ast.Name)
        and node.id == name
        and node is not final.value
        and node is not assignment.targets[0]
    ):
        return None
    return (
        assignment.value
        if _db_python_context_name_stable(function.name, nodes)
        else None
    )


def _db_python_return_receiver_use(node, parents, symbols, shadowed):
    attribute = parents[node]
    call = parents.get(attribute)
    if isinstance(call, ast.Assign) and call.targets == [attribute]:
        return (
            attribute.attr == "row_factory"
            and _db_python_resolve(call.value, symbols, shadowed) == "sqlite3.Row"
        )
    if not (
        isinstance(node.ctx, ast.Load)
        and isinstance(attribute, ast.Attribute)
        and attribute.attr in {"execute", "commit", "rollback"}
        and isinstance(call, ast.Call)
        and call.func is attribute
    ):
        return False
    consumer = parents[call]
    if isinstance(consumer, ast.Expr):
        return True
    fetch = parents.get(consumer)
    return (
        attribute.attr == "execute"
        and isinstance(consumer, ast.Attribute)
        and consumer.attr in {"fetchone", "fetchall"}
        and isinstance(fetch, ast.Call)
        and fetch.func is consumer
    )


_SQL_HANDLE_TYPES = {
    name: ("sql-" + kind, driver) for name, (kind, driver) in SQL_PARAMETERS.items()
}


def sqlite_parameter_bindings(scope, module, aliases, resolve_imports):
    """Recognize explicitly imported SQL driver types at a top-level function signature."""
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return set(), set()
    if module is None or scope not in module.body:
        return set(), set()
    imports = resolve_imports(module, aliases, scope)
    connections, cursors = set(), set()
    arguments = scope.args
    for arg in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs):
        annotation = arg.annotation
        if isinstance(annotation, ast.Name):
            name = imports.get(annotation.id)
        elif isinstance(annotation, ast.Attribute) and isinstance(
            annotation.value, ast.Name
        ):
            name = f"{imports.get(annotation.value.id)}.{annotation.attr}"
        else:
            continue
        if name in _SQL_HANDLE_TYPES:
            kind, driver = _SQL_HANDLE_TYPES[name]
            bindings = connections if kind == "sql-connection" else cursors
            bindings.add((kind, driver, arg.arg))
    return connections, cursors


def record_sql_parameter_call(flow, call, aliases, connections, cursors, helpers):
    """Retain driver provenance at a proven direct local caller boundary."""
    if not isinstance(call.func, ast.Name):
        return
    operands = [*call.args, *(keyword.value for keyword in call.keywords)]
    origins = {
        value: origin
        for value in operands
        if (
            origin := _security_sql_argument_origin(
                flow, value, aliases, connections, cursors, helpers
            )
        )
    }
    if not origins:
        return
    definition = _security_sql_direct_call_definition(flow, call)
    if definition is None:
        return
    try:
        arguments = flow.bind_source_call(call, definition, apply_defaults=False)
    except (TypeError, ValueError):
        return
    if arguments:
        tags = tuple(
            sorted(
                (*origins[value], name)
                for name, value in arguments.items()
                if isinstance(value, ast.AST) and value in origins
            )
        )
        if tags:
            helpers.setdefault(definition, set()).add(tags)


def _security_sql_direct_call_definition(flow, call):
    """Exclude uncertain binding and argument evaluation before replaying a callee."""
    scope = getattr(call, "_security_lexical_scope", None)
    declared = _security_scope_declared_names(scope, ast.Global) | getattr(
        scope, "_security_nonlocal_names", set()
    )
    if call.func.id in declared:
        if any(call.func.id in _bound_names(stmt) for stmt in scope.body):
            return None
    if any(isinstance(node, ast.NamedExpr) for node in ast.walk(call)):
        return None
    definition = flow._security_local_helper_definition(call)
    if definition is None or definition.decorator_list:
        return None
    if isinstance(definition, ast.AsyncFunctionDef) and not isinstance(
        getattr(call, "_security_parent", None), ast.Await
    ):
        return None
    return (
        definition
        if any(
            isinstance(node, ast.Call)
            and getattr(node.func, "attr", None) in SQL_EXEC_METHODS
            for node in flow._lexical_nodes(definition)
        )
        else None
    )


def _security_sql_argument_origin(flow, value, aliases, connections, cursors, helpers):
    if not isinstance(value, (ast.Call, ast.Name)):
        return None
    driver = flow._security_sql_connection_driver(value, aliases, connections)
    driver = driver or flow._security_helper_call(value, "connection", aliases, helpers)
    if driver:
        return "sql-connection", driver
    cursor = flow._security_sql_cursor_driver(
        value, aliases, connections, cursors, helpers
    )
    return ("sql-cursor", cursor) if cursor else None


def sql_scope_source_sink_findings(
    flow, relative, scope, aliases, helpers, injected=()
):
    """Evaluate this scope with annotated or demonstrated database handle bindings."""
    connections, cursors = sqlite_parameter_bindings(
        scope,
        flow._security_module_scope(scope),
        aliases,
        flow._security_scope_request_aliases,
    )
    if injected:
        flow._mod("intent_quality").clear_sql_provenance(
            connections, cursors, {tag[2] for tag in injected}
        )
        for tag in injected:
            (connections if tag[0] == "sql-connection" else cursors).add(tag)
    states = (
        flow._SecurityFlowState(bound=getattr(scope, "_security_parameter_names", ())),
        set(),
        set(getattr(scope, "_security_parameter_names", ())),
        connections,
        cursors,
    )
    return flow._security_analyze_source_sink_block(
        relative, scope.body, scope, aliases, *states, helpers
    )


def replay_sql_parameter_calls(relative, aliases, helpers, analyze):
    """Analyze the initial caller bindings once, excluding transitive inferences."""
    findings = []
    for scope, bindings in tuple(helpers.items()):
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for injected in sorted(bindings):
                findings.extend(analyze(relative, scope, aliases, helpers, injected))
    return findings


def _db_python_return_driver(call, assignment_target=None):
    context = getattr(call, "_db_callee_context", {})
    connect = context.get("returned_sqlite_connect")
    if connect is None:
        return None
    if assignment_target and any(
        isinstance(node, ast.Name) and node.id == assignment_target
        for node in ast.walk(call)
    ):
        return None
    from . import _bind_source_call

    try:
        _bind_source_call(call, context["function"])
    except ValueError:
        return None
    # The connection type is proven. Setup effects and database path do not
    # supply schema facts at the call site.
    return "sqlite_uncertain"


def _db_python_call_options(
    module, local, call, imports, parents, functions, import_module
):
    options = []
    if (module, local) in functions:
        options.append(functions[module, local])
    for node in imports:
        if not _db_python_import_before_call(node, call, parents):
            continue
        provider = import_module(module, node)
        for alias in node.names:
            if (alias.asname or alias.name) == local and (
                provider,
                alias.name,
            ) in functions:
                options.append(functions[provider, alias.name])
    return options


def _db_python_transfer_call(
    call,
    dialect,
    sqlglot,
    exp,
    engines,
    connections,
    sql_bindings,
    queries,
    gaps,
    execute,
):
    """Analyze one captured callee with only caller-proven receiver bindings."""
    from . import _bind_source_call

    context = getattr(call, "_db_callee_context", None)
    if not isinstance(context, dict):
        return False, False
    # Sibling argument expressions run before the callee. Until their effects
    # are modeled in order, do not transfer a pre-evaluation receiver state.
    values = list(call.args) + [keyword.value for keyword in call.keywords]
    if any(not isinstance(value, (ast.Name, ast.Constant)) for value in values):
        return False, False
    try:
        bound = _bind_source_call(call, context["function"], apply_defaults=False)
    except ValueError:
        return False, False
    actuals = {
        formal: value.id
        for formal, value in bound.items()
        if isinstance(value, ast.Name)
        and connections.get(value.id) in {"sqlite", "sqlite_memory", "sqlite_uncertain"}
    }
    if not actuals:
        return False, False
    if len(set(actuals.values())) != len(actuals):
        gaps.append("python_resource_alias_unresolved:" + context["callsite"])
        return False, False
    key = (context["source"], context["source_sha256"], context["function"].lineno)
    stack = tuple(sql_bindings.get(("sqlite_context_stack",), ()))
    budget = sql_bindings.setdefault(("sqlite_context_budget",), [0])
    if key in stack or len(stack) >= 16 or budget[0] >= 64:
        gaps.append("python_resource_context_limit:" + context["callsite"])
        return False, False
    budget[0] += 1
    local = dict(sql_bindings)
    local[("sqlite_context_stack",)] = stack + (key,)
    local[("sqlite_closed_calls",)] = closed = set()
    schemas = sql_bindings.get(("sqlite_receiver_schemas",), {})
    local[("sqlite_receiver_schemas",)] = {
        formal: deepcopy(schemas[actual])
        for formal, actual in actuals.items()
        if actual in schemas
    }
    escaped = sql_bindings.get(("sqlite_escaped_receivers",), set())
    local[("sqlite_escaped_receivers",)] = {
        formal for formal, actual in actuals.items() if actual in escaped
    }
    start = len(queries)
    _db_python_scope_native(
        context["function"].body,
        context["source"],
        context["source_sha256"],
        context["symbols"],
        context["shadowed"],
        dialect,
        sqlglot,
        exp,
        {},
        {formal: connections[actual] for formal, actual in actuals.items()},
        queries,
        gaps,
        local,
        execute=execute,
    )
    for query in queries[start:]:
        previous = query.get("source_context")
        query["source_context"] = {
            "source_path": context["source"],
            "source_sha256": context["source_sha256"],
            "callable": context["function"].name,
            "callsite_path": context["callsite"],
            "callsite_sha256": context["callsite_sha256"],
            "callsite_line": context["line"],
        }
        if previous:
            query["source_context"]["callee"] = previous
    table = _db_python_closed_select(context["function"], set(actuals))
    readonly = table == "<constant>" or bool(
        table and all(table in schemas.get(actual, {}) for actual in actuals.values())
    )
    contracts = sql_bindings.get(("sqlite_contracts",))
    stable = readonly or _db_sqlite_borrowed(call, set(actuals.values()), contracts)
    if stable or _db_guarded_borrow(context, actuals, local, closed):
        # Invalidate column evidence unless every use preserves the schema.
        sql_bindings["sqlite_receiver_schemas",] = {
            k: v for k, v in schemas.items() if stable or k not in actuals.values()
        }
        return True, True
    _db_python_forget_escaped_schema(actuals.values(), sql_bindings)
    return True, False


def _db_guarded_borrow(context, actuals, local, closed):
    fn = context["function"]
    if context["source"] != context["callsite"] or fn.decorator_list:
        return False
    checked = {}
    guard = next((s for s in fn.body if not isinstance(s, ast.Expr)), None)
    if isinstance(guard, ast.If):
        _dca._db_sqlite_guard(guard, checked, local)
    if checked.keys() != actuals.keys():
        return False
    parents = {c: n for n in ast.walk(fn) for c in ast.iter_child_nodes(n)}
    deferred = (
        ast.Lambda,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.Yield,
        ast.YieldFrom,
    )
    if not isinstance(fn, ast.FunctionDef) or any(
        isinstance(n, deferred) for n in parents
    ):
        return False
    uses = (n for n in parents if isinstance(n, ast.Name) and n.id in actuals)
    return all(_db_consumed_receiver(n, parents, closed) for n in uses)


def _db_consumed_receiver(node, parents, closed):
    parent = parents[node]
    if parent in closed:
        return True
    call = parents.get(parent)
    match call:
        case ast.Call(
            ast.Attribute(_, "execute") as method, [ast.Constant(str() as sql), *_], []
        ) if method is parent:
            result = parents.get(call)
        case _:
            return False
    if isinstance(result, ast.Expr):
        return sql.startswith(("INSERT ", "DELETE ", "UPDATE ", "CREATE ", "PRAGMA "))
    if isinstance(result, ast.comprehension):
        return sql.startswith("PRAGMA table_info(") and isinstance(
            parents[result], ast.SetComp
        )
    match result:
        case ast.Attribute(_, "rowcount", ast.Load()):
            return True
        case ast.Attribute(_, "fetchone" | "fetchall"):
            return getattr(parents.get(result), "func", None) is result
    return False


def _db_python_closed_select(function, receiver_names):
    """Recognize only a single direct, literal SELECT with no resource escape."""
    match function.body:
        case [ast.Return(value)] if len(receiver_names) == 1:
            pass
        case _:
            return None
    match value:
        case ast.Call(ast.Attribute(call, "fetchone" | "fetchall"), [], []):
            value = call
        case _:
            return None
    match value:
        case ast.Call(
            ast.Attribute(ast.Name(name), "execute"), [ast.Constant(str() as sql)], []
        ) if name in receiver_names:
            words = sql.split()
        case _:
            return None
    if len(words) == 2 and words[0].upper() == "SELECT" and words[1].isdigit():
        return "<constant>"
    if len(words) == 4 and words[0].upper() == "SELECT" and words[2].upper() == "FROM":
        if words[1].isidentifier() and words[3].isidentifier():
            return words[3].lower()
    return None


_SQLITE_SUPER_RECEIVER = ("__sqlite_super__",)
_ATTR_MUTATORS = frozenset({"setattr", "delattr"})
_SQLITE_DRIVERS = frozenset({"sqlite", "sqlite_memory", "sqlite_uncertain"})
_EMPTY_SQLITE_BINDINGS = {
    ("sqlite_safety",): (True, True, True),
    ("sqlite_conn_modules",): frozenset(),
    ("sqlite_conn_classes",): frozenset(),
    ("sqlite_local_safe",): frozenset(),
}


def _db_python_sqlite_attr_mutation(node, sqlite_names):
    """Return (connect_mutated, connection_mutated, module_unsafe) for one node."""
    match node:
        case ast.Attribute(ast.Name(name), attr, ast.Store() | ast.Del()) if (
            name in sqlite_names
        ):
            return attr in {"connect", "Row"}, attr == "Connection", False
        case ast.Call(ast.Name(fn) | ast.Attribute(_, fn), [ast.Name(name), *args]) if (
            fn in _ATTR_MUTATORS and name in sqlite_names
        ):
            if (
                args
                and isinstance(args[0], ast.Constant)
                and isinstance(args[0].value, str)
            ):
                attr = args[0].value
                return attr in {"connect", "Row"}, attr == "Connection", False
            return True, True, True
        case (
            ast.Subscript(
                ast.Attribute(ast.Name(name), "__dict__"), _, ast.Store() | ast.Del()
            )
            | ast.Assign(value=ast.Name(name))
            | ast.AnnAssign(value=ast.Name(name))
        ):
            return (name in sqlite_names,) * 3
    return False, False, False


def _db_python_sqlite_module_safety(tree):
    """Compute (connect_mutated, connection_mutated, super_shadowed) module-wide."""
    _ex, import_froms, all_imports, _mg, _rf, _attrs = _db_tree_meta(tree)
    sqlite_imports = [
        (loc, q)
        for n in all_imports
        for loc, q in _db_import_bindings(n)
        if q in {"sqlite3", "sqlite3.connect", "sqlite3.Connection"}
    ]
    if not sqlite_imports or any(a.name == "*" for n in import_froms for a in n.names):
        return (True, True, True)
    sqlite_names = {loc for loc, q in sqlite_imports if q == "sqlite3"}
    sym_map, mutated_modules = {n: "sqlite3" for n in sqlite_names}, set()
    sup_shad = any("super" in _db_python_import_names(n) for n in all_imports)
    c_mut = cls_mut = False
    effects = (ast.Attribute, ast.Call, ast.Subscript, ast.Assign, ast.AnnAssign)
    store_del = (ast.Store, ast.Del)
    defs = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    for node in _db_module_nodes(tree):
        if isinstance(node, effects):
            _db_python_reflective_module_effect(node, sym_map, mutated_modules)
            cm, clm, uns = _db_python_sqlite_attr_mutation(node, sqlite_names)
            c_mut |= cm or uns
            cls_mut |= clm or uns
        elif (
            (
                isinstance(node, ast.Name)
                and node.id == "super"
                and isinstance(node.ctx, store_del)
            )
            or (isinstance(node, ast.arg) and node.arg == "super")
            or (isinstance(node, defs) and node.name == "super")
        ):
            sup_shad = True
    return (
        (True, True, True)
        if "sqlite3" in mutated_modules
        else (c_mut, cls_mut, sup_shad)
    )


def _db_python_local_sqlite_bindings(statements, params, base_sql):
    """Prepare scope-local SQLite metadata without mutating parent bindings."""
    safety = base_sql.get(("sqlite_safety",), (True, True, True))
    pg = base_sql.get(("pg_imports",), ())
    if safety == (True, True, True) and not pg:
        return dict(_EMPTY_SQLITE_BINDINGS)
    written, counts = set(params), {}
    for stmt in statements:
        for node in _iter_ast_nodes(stmt):
            if isinstance(node, ast.Name) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                written.add(node.id)
            elif isinstance(node, ast.arg):
                written.add(node.arg)
            elif isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                written.add(node.name)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for loc in _db_python_import_names(node):
                    counts[loc] = counts.get(loc, 0) + 1
    safe = frozenset(k for k, v in counts.items() if v == 1 and k not in written)
    return {
        ("sqlite_safety",): safety,
        ("pg_imports",): pg,
        ("sqlite_contracts",): base_sql.get(("sqlite_contracts",)),
        ("sqlite_guard_safe",): base_sql.get(("sqlite_guard_safe",), False),
        ("sqlite_conn_modules",): frozenset(base_sql.get(("sqlite_conn_modules",), ()))
        - written,
        ("sqlite_conn_classes",): frozenset(base_sql.get(("sqlite_conn_classes",), ()))
        - written,
        ("sqlite_local_safe",): safe,
    }


def _db_python_apply_local_import(statement, symbols, shadowed, sql_bindings):
    """Activate a verified local driver import at its statement point."""
    safe = sql_bindings.get(("sqlite_local_safe",), ())
    c_mut, cls_mut, _ = sql_bindings.get(("sqlite_safety",), (True, True, True))
    for loc, qual in _db_import_bindings(statement):
        if loc not in safe:
            continue
        if (loc, qual) in sql_bindings.get(("pg_imports",), ()) or (
            qual in {"sqlite3", "sqlite3.connect"} and not c_mut
        ):
            symbols[loc] = qual
            shadowed.discard(loc)
        if qual == "sqlite3" and not cls_mut:
            sql_bindings[("sqlite_conn_modules",)] = sql_bindings.get(
                ("sqlite_conn_modules",), frozenset()
            ) | {loc}
        elif qual == "sqlite3.Connection" and not cls_mut:
            sql_bindings[("sqlite_conn_classes",)] = sql_bindings.get(
                ("sqlite_conn_classes",), frozenset()
            ) | {loc}


def _db_python_is_sqlite_connection_class(cls, sql_bindings):
    """Verify a direct, single-base, unmutated sqlite3.Connection subclass."""
    if (
        not isinstance(cls, ast.ClassDef)
        or cls.decorator_list
        or cls.keywords
        or len(cls.bases) != 1
    ):
        return False
    _, cls_mut, sup_shad = sql_bindings.get(("sqlite_safety",), (True, True, True))
    if cls_mut or sup_shad:
        return False
    b = cls.bases[0]
    return (
        isinstance(b, ast.Attribute)
        and b.attr == "Connection"
        and isinstance(b.value, ast.Name)
        and b.value.id in sql_bindings.get(("sqlite_conn_modules",), ())
    ) or (
        isinstance(b, ast.Name)
        and b.id in sql_bindings.get(("sqlite_conn_classes",), ())
    )


def _db_python_execute_receiver_name(receiver, connections):
    """Resolve an execute receiver to a local name or verified super() sentinel."""
    if isinstance(receiver, ast.Name):
        return receiver.id
    if (
        isinstance(receiver, ast.Call)
        and isinstance(receiver.func, ast.Name)
        and receiver.func.id == "super"
        and not receiver.args
        and not receiver.keywords
        and _SQLITE_SUPER_RECEIVER in connections
    ):
        return _SQLITE_SUPER_RECEIVER
    return None


def _db_node_has_db_activity(node, symbols):
    """Return True if a top-level def/class can possibly emit DB queries or gaps."""
    pending, stock = [node], _stock_ast_fields()
    while pending:
        n = pending.pop()
        if (
            (isinstance(n, ast.Attribute) and n.attr in _DB_EXEC_ATTRS)
            or (symbols and isinstance(n, ast.Name) and n.id in symbols)
            or (isinstance(n, ast.Call) and getattr(n, "_db_callee_context", None))
            or (isinstance(n, _FUNCTION_NODES) and getattr(n, "_db_field_contexts", 0))
            or (isinstance(n, (ast.Import, ast.ImportFrom)) and _db_import_bindings(n))
        ):
            return True
        if not stock or not _fp_is_plain_leaf(n):
            _push_ast_children(n, pending, stock)
    return False


def _db_python_query_native(
    tree,
    path,
    digest,
    symbols,
    shadowed,
    dialect,
    sqlglot,
    exp,
    queries,
    gaps,
    *,
    execute,
    provider=None,
):
    engines, connections = {}, {}
    pg = _db_python_pg_imports(tree)
    shadowed = shadowed | {
        n
        for n, q in symbols.items()
        if str(q).startswith("psycopg") and (n, q) not in pg
    }
    common = (path, digest, symbols, shadowed, dialect, sqlglot, exp)
    safety = _db_python_sqlite_module_safety(tree)
    contracts = None
    if not any(safety[:2]):
        contracts = _db_sqlite_contracts(
            tree, symbols, shadowed, provider, sys.modules[__name__]
        )
    safe = {} if safety[1] else {n: q for n, q in symbols.items() if n not in shadowed}
    base_sql = {
        ("pg_imports",): pg,
        ("sqlite_contracts",): contracts,
        ("sqlite_safety",): safety,
        ("sqlite_guard_safe",): not safety[1]
        and _dca._db_sqlite_guard_safe(tree, symbols, shadowed),
        ("sqlite_conn_modules",): frozenset(
            n for n, q in safe.items() if q == "sqlite3"
        ),
        ("sqlite_conn_classes",): frozenset(
            n for n, q in safe.items() if q == "sqlite3.Connection"
        ),
    }
    state = engines, connections, queries, gaps, dict(base_sql)
    _db_python_scope_native(
        tree.body, *common, *state, nested_scope_checks=False, execute=execute
    )
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                not engines
                and not connections
                and not _db_node_has_db_activity(node, symbols)
            ):
                continue
            local_names = _db_python_argument_names(node.args)
            _db_python_scope_native(
                node.body,
                *common,
                {k: v for k, v in engines.items() if k not in local_names},
                {k: v for k, v in connections.items() if k not in local_names},
                queries,
                gaps,
                _db_python_local_sqlite_bindings(node.body, local_names, base_sql),
                execute=execute,
            )
        elif isinstance(node, ast.ClassDef):
            if not _db_python_is_sqlite_connection_class(
                node, base_sql
            ) and not _db_node_has_db_activity(node, symbols):
                continue
            _db_python_query_class(node, *common, queries, gaps, execute, base_sql)
    _db_sqlite_finish(contracts, _dca._db_validate_references, gaps)


def _db_python_query_class(
    node,
    path,
    digest,
    symbols,
    shadowed,
    dialect,
    sqlglot,
    exp,
    queries,
    gaps,
    execute,
    base_sql=None,
):
    base_sql = base_sql or {}
    common = (path, digest, symbols, shadowed, dialect, sqlglot, exp)
    is_sqlite_sub = _db_python_is_sqlite_connection_class(node, base_sql)
    for method in node.body:
        if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
            method_conns = (
                {_SQLITE_SUPER_RECEIVER: "sqlite"}
                if is_sqlite_sub
                and not method.decorator_list
                and (method.args.posonlyargs or method.args.args)
                else {}
            )
            method_sql = _db_python_local_sqlite_bindings(
                method.body, _db_python_argument_names(method.args), base_sql
            )
            _db_python_scope_native(
                method.body,
                *common,
                {},
                method_conns,
                queries,
                gaps,
                method_sql,
                execute=execute,
            )
            contexts = getattr(method, "_db_field_contexts", ())
            if len(contexts) > 64:
                gaps.append("python_resource_context_limit:" + path)
            for context in contexts[:64]:
                contextual = deepcopy(method)
                fields = set(context["plain_fields"])
                chains = {tuple(chain) for chain in context.get("plain_chains", ())}
                _db_python_mark_plain_fields(
                    contextual,
                    fields,
                    chains,
                    context.get("plain_before_line", 1 << 30),
                )
                first = len(queries)
                _db_python_scope_native(
                    contextual.body, *common, {}, {}, queries, gaps, execute=execute
                )
                for query in queries[first:]:
                    previous = query.get("source_context")
                    query["source_context"] = {
                        k: v for k, v in context.items() if k != "plain_fields"
                    }
                    if previous:
                        query["source_context"]["callee"] = previous


def _db_python_mark_plain_fields(contextual, fields, chains, before):
    for node in ast.walk(contextual):
        if not isinstance(node, ast.Attribute) or not isinstance(node.ctx, ast.Load):
            continue
        if (
            isinstance(node.value, ast.Name)
            and node.value.id == "self"
            and node.attr in fields
        ):
            node._db_proven_plain_field = True
        elif (
            isinstance(node.value, ast.Attribute)
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id == "self"
            and (node.value.attr, node.attr) in chains
            and node.lineno < before
        ):
            node._db_proven_plain_field = True


def _db_python_local_refactor_identity_functions():
    return (
        _db_guarded_borrow,
        _db_consumed_receiver,
        _db_python_call_effects,
        _db_statement_batch,
        _dca._db_sqlite_control,
        *_db_sqlite_helpers(),
        *_dca._db_witness_identity_functions(),
        *_dca._db_server_graph_identity_functions(),
        _dca._db_python_class_witness_accepted,
        *_attrs(
            sys.modules[__name__],
            "_db_python_local_refactor_identity_functions _db_python_bind_tree_calls "
            "_db_python_call_stable _db_python_resource_function "
            "_db_python_returned_sqlite_connect _db_python_return_receiver_use "
            "_db_python_return_driver _db_python_call_options "
            "_db_python_query_class _db_python_mark_plain_fields _db_python_execute_driver",
        ),
    )


def _db_python_scope_native(
    statements,
    path,
    digest,
    symbols,
    shadowed,
    dialect,
    sqlglot,
    exp,
    engines,
    connections,
    queries,
    gaps,
    sql_bindings=None,
    nested_scope_checks=True,
    *,
    execute,
):
    if sql_bindings is None:
        sql_bindings = {}
    symbols, shadowed = dict(symbols), set(shadowed)
    common = path, digest, symbols, shadowed, dialect, sqlglot, exp
    call_ctx = (*common, engines, connections, sql_bindings, queries, gaps)
    for statement in statements:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            _db_python_apply_local_import(statement, symbols, shadowed, sql_bindings)
        value = (
            statement.value
            if isinstance(statement, (ast.Assign, ast.AnnAssign))
            else None
        )
        escaped = _db_python_escaped_receivers(value, connections)
        if escaped:
            _db_python_forget_escaped_schema(escaped, sql_bindings)
            gaps.append("python_connection_alias_unsupported:" + path)
        if not isinstance(statement, (ast.With, ast.AsyncWith)):
            if _db_python_control_flow_branches(statement) is None:
                _db_python_pg_effects(statement, connections)
            _db_python_invalidate_nested_bindings(
                statement, engines, connections, sql_bindings
            )
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if nested_scope_checks:
                _db_python_scope_calls_native(statement, *call_ctx, execute=execute)
            continue
        _db_python_scope_assignment(
            statement, symbols, shadowed, engines, connections, sql_bindings
        )
        _db_python_scope_calls_native(statement, *call_ctx, execute=execute)
        if isinstance(statement, ast.If):
            _dca._db_sqlite_guard(statement, connections, sql_bindings)


def _db_python_scope_assignment(
    statement, symbols, shadowed, engines, connections, sql_bindings
):
    destructured = (
        isinstance(statement, ast.Assign)
        and not all(isinstance(target, ast.Name) for target in statement.targets)
        or isinstance(statement, ast.AnnAssign)
        and not isinstance(statement.target, ast.Name)
    )
    names = _db_assignment_targets(statement)
    for name in names:
        if destructured:
            _db_python_invalidate_names((name,), engines, connections, sql_bindings)
            continue
        _db_python_register_assignment(
            statement, name, symbols, shadowed, engines, connections
        )
        if isinstance(statement, ast.AugAssign):
            sql_bindings.pop(name, None)
            continue
        value = statement.value
        driver = _db_python_return_driver(value, name) if len(names) == 1 else None
        if driver:
            connections[name] = driver
        literal = _db_python_sql_literal(value, symbols, shadowed, sql_bindings)
        if literal is not None:
            sql_bindings[name] = (
                literal,
                _db_python_contains_text(value, symbols, shadowed, sql_bindings),
            )
        else:
            sql_bindings.pop(name, None)


def _db_python_scope_calls_native(node, *ctx, execute):
    """Visit execute calls and nested manager scopes without crossing functions."""
    connections, sql_bindings, queries, gaps = ctx[8:]
    pending = [(node, False, None)]
    while pending:
        current, evaluated, target = pending.pop()
        if evaluated:
            _db_python_apply_evaluated_call(current, target, *ctx, execute)
            continue
        if isinstance(
            current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            _db_python_nested_scope(current, *ctx, execute)
            continue
        if _db_python_control_flow_branches(current) is not None:
            _db_python_isolated_control_flow_calls_native(
                current, *ctx, execute=execute
            )
            continue
        if isinstance(current, (ast.With, ast.AsyncWith)):
            _db_python_with_scope_native(current, *ctx, execute=execute)
            continue
        if isinstance(
            current, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
        ):
            _db_python_comprehension_scope(current, *ctx, execute)
            continue
        if isinstance(current, ast.Call):
            pending.append(
                (current, True, _db_python_call_target(current, connections))
            )
        pending.extend(
            (child, False, None)
            for child in reversed(list(_direct_ast_children(current)))
        )


def _db_python_call_target(call, connections):
    """Capture a direct execute receiver before evaluating its arguments."""
    target = None
    if isinstance(call.func, ast.Attribute) and call.func.attr == "execute":
        name = _db_python_execute_receiver_name(call.func.value, connections)
        if name is not None:
            target = name, connections.get(name)
    return target, dict(connections)


def _db_python_evaluated_argument_escapes(
    call, before, connections, bindings, gaps, path
):
    """Retain escaped argument provenance without reviving a closed receiver."""
    if not before:
        return
    arguments = call.args + [keyword.value for keyword in call.keywords]
    escaped = set().union(
        *(_db_python_escaped_receivers(argument, before) for argument in arguments)
    )
    lost = escaped - connections.keys()
    if lost:
        _db_python_forget_escaped_schema(lost, bindings)
        gaps.append("python_connection_escape_schema_unknown:" + path)


def _db_statement_batch(text, dialect, driver, script, sqlglot, exp, parse_sql):
    try:
        statements = parse_sql(sqlglot, text, dialect)
    except (sqlglot.errors.ParseError, sqlglot.errors.TokenError):
        return (), "python_sql_parse_error"
    if script and not all(
        _db_plain_sqlite_table(stmt, exp)
        or (
            isinstance(stmt, exp.Create)
            and stmt.kind == "INDEX"
            and isinstance(stmt.this, exp.Index)
            and not stmt.args.get("exists")
        )
        for stmt in statements
    ):
        return (), "python_connection_method_unsupported"
    if not script and driver in _SQLITE_DRIVERS and len(statements) != 1:
        return (), "python_sqlite_multiple_statements_unsupported"
    return statements, None


def _db_literal_sqlite_script(call, connections):
    return (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "executescript"
        and isinstance(call.func.value, ast.Name)
        and connections.get(call.func.value.id) in _SQLITE_DRIVERS
        and len(call.args) == 1
        and not call.keywords
        and isinstance(call.args[0], ast.Constant)
        and isinstance(call.args[0].value, str)
    )


def _db_python_apply_evaluated_call(call, target, *rest):
    """Apply a call once, after its callee and argument expressions were visited."""
    path, connections, sql_bindings, queries, gaps, execute = (rest[0], *rest[8:])
    target, before = target
    _db_python_evaluated_argument_escapes(
        call, before, connections, sql_bindings, gaps, path
    )
    contracts = sql_bindings.get(("sqlite_contracts",))
    if contracts and call in contracts["helpers"]:
        return
    if contracts and call in contracts["receivers"]:
        execute(call, *rest[:7], connections, sql_bindings, queries, gaps)
        return
    if _db_literal_sqlite_script(call, connections):
        execute(call, *rest[:7], connections, sql_bindings, queries, gaps)
        return
    _db_python_call_effects(call, path, *rest[4:])
    if not isinstance(call.func, ast.Attribute) or call.func.attr != "execute":
        return
    if target is not None:
        name, driver = target
        writes, _ = _db_python_write_names(call)
        if name in writes or connections.get(name) != driver:
            gaps.append("python_execute_target_changed_during_arguments:" + path)
            return
        arguments = call.args + [keyword.value for keyword in call.keywords]
        if driver in _SQLITE_DRIVERS and any(
            isinstance(
                node, (ast.Call, ast.Await, ast.Yield, ast.YieldFrom, ast.Starred)
            )
            for argument in arguments
            for node in ast.walk(argument)
        ):
            _db_python_forget_escaped_schema((name,), sql_bindings)
            gaps.append("python_execute_argument_effect_unproven:" + path)
            return
    execute(call, *rest[:7], connections, sql_bindings, queries, gaps)


def _db_python_call_effects(current, path, *rest):
    engines, connections, sql_bindings, _, gaps, _ = rest[3:]
    if not connections:
        return
    closed = sql_bindings.get(("sqlite_closed_calls",), set())
    match current:
        case ast.Call(ast.Name("type"), [ast.Name()], []) if sql_bindings.get(
            ("sqlite_guard_safe",)
        ):
            closed.add(current)
            return
    arguments = list(current.args) + [keyword.value for keyword in current.keywords]
    handled, contained = _db_python_transfer_call(current, *rest)
    if handled and contained:
        closed.add(current)
    escaped = set().union(
        *(_db_python_escaped_receivers(arg, connections) for arg in arguments)
    )
    if escaped and not (handled and contained):
        contracts = sql_bindings.get(("sqlite_contracts",))
        if _db_sqlite_borrowed(current, escaped, contracts):
            return
        _db_python_forget_escaped_schema(escaped, sql_bindings)
        gaps.append("python_connection_escape_schema_unknown:" + path)
    if isinstance(current.func, ast.Attribute) and isinstance(
        current.func.value, ast.Name
    ):
        receiver = current.func.value.id
        if connections.get(receiver) in _SQLITE_DRIVERS and current.func.attr in {
            "close",
            "executescript",
            "executemany",
        }:
            if current.func.attr == "close":
                _db_python_invalidate_names(
                    (receiver,), engines, connections, sql_bindings
                )
            else:
                gaps.append("python_connection_method_unsupported:" + path)
                _db_python_forget_escaped_schema((receiver,), sql_bindings)
        elif (
            connections.get(receiver) in _SQLITE_DRIVERS
            and current.func.attr == "rollback"
        ):
            schemas = dict(sql_bindings.get(("sqlite_receiver_schemas",), {}))
            schemas.pop(receiver, None)
            sql_bindings["sqlite_receiver_schemas",] = schemas


def _db_python_comprehension_scope(current, *rest):
    path = rest[0]
    connections, sql_bindings, _, gaps, execute = rest[8:]
    escaped = set()
    first = current.generators[0].iter if current.generators else None
    nodes = tuple(_iter_ast_nodes(current))
    first_nodes = set(_iter_ast_nodes(first)) if first is not None else set()
    parents = {
        child: parent for parent in nodes for child in _direct_ast_children(parent)
    }
    for candidate in nodes:
        if (
            isinstance(candidate, ast.Name)
            and isinstance(candidate.ctx, ast.Load)
            and (candidate.id in connections)
        ):
            parent = parents.get(candidate)
            if not (
                candidate in first_nodes
                and isinstance(parent, ast.Attribute)
                and (parent.value is candidate)
                and (parent.attr == "execute")
            ):
                escaped.add(candidate.id)
        if isinstance(candidate, ast.Call):
            for argument in list(candidate.args) + [
                k.value for k in candidate.keywords
            ]:
                escaped.update(_db_python_escaped_receivers(argument, connections))
            func = candidate.func
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and (func.value.id in connections)
                and (func.attr != "execute" or candidate not in first_nodes)
            ):
                escaped.add(func.value.id)
    if escaped:
        _db_python_forget_escaped_schema(escaped, sql_bindings)
        gaps.append("python_connection_escape_schema_unknown:" + path)
    executes = [
        candidate
        for candidate in nodes
        if isinstance(candidate, ast.Call)
        and isinstance(candidate.func, ast.Attribute)
        and (candidate.func.attr == "execute")
    ]
    if executes and all(candidate in first_nodes for candidate in executes):
        _db_python_scope_calls_native(first, *rest[:12], execute=execute)
        return
    if executes:
        gaps.append("python_execute_comprehension_scope_unsupported:" + path)
    return


def _db_python_nested_class_scope(
    current, symbols, engines, connections, sql_bindings, run
):
    """Analyze a clean nested class whose methods stay isolated from outer handles."""
    if current.decorator_list or current.keywords:
        return False
    outer = {k for k in set(connections) | set(engines) if isinstance(k, str)}
    if any(
        isinstance(n, (ast.Global, ast.Nonlocal))
        or isinstance(n, ast.Name)
        and n.id in outer
        for n in ast.walk(current)
    ):
        return False
    methods = []
    for stmt in current.body:
        if isinstance(stmt, ast.FunctionDef):
            if (
                stmt.decorator_list
                or stmt.args.defaults
                or any(stmt.args.kw_defaults)
                or _db_python_argument_names(stmt.args) & set(symbols)
            ):
                return False
            methods.append(stmt)
        elif any(
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "execute"
            for n in ast.walk(stmt)
        ):
            return False
    is_sub = _db_python_is_sqlite_connection_class(current, sql_bindings)
    for m in methods:
        conns = (
            {_SQLITE_SUPER_RECEIVER: "sqlite"}
            if is_sub and (m.args.posonlyargs or m.args.args)
            else {}
        )
        run(
            m.body,
            conns,
            _db_python_local_sqlite_bindings(
                m.body, _db_python_argument_names(m.args), sql_bindings
            ),
        )
    return True


def _db_python_nested_scope(
    current,
    path,
    digest,
    symbols,
    shadowed,
    dialect,
    sqlglot,
    exp,
    engines,
    connections,
    sql_bindings,
    queries,
    gaps,
    execute,
):
    captured = {
        n.id
        for n in ast.walk(current)
        if isinstance(n, ast.Name)
        and isinstance(n.ctx, ast.Load)
        and connections.get(n.id) in {"sqlite", "sqlite_memory", "sqlite_uncertain"}
    }
    if captured:
        _db_python_forget_escaped_schema(captured, sql_bindings)
        gaps.append("python_connection_escape_schema_unknown:" + path)

    common = (path, digest, symbols, shadowed, dialect, sqlglot, exp)

    def run(body, conns, bindings):
        _db_python_scope_native(
            body, *common, {}, conns, queries, gaps, bindings, execute=execute
        )

    if isinstance(current, ast.ClassDef) and _db_python_nested_class_scope(
        current, symbols, engines, connections, sql_bindings, run
    ):
        return
    if (
        isinstance(current, ast.FunctionDef)
        and (
            not current.decorator_list
            or (
                len(current.decorator_list) == 1
                and _db_python_resolve(current.decorator_list[0], symbols, shadowed)
                == "contextlib.contextmanager"
            )
        )
        and not current.args.defaults
        and not any(current.args.kw_defaults)
        and not (_db_python_argument_names(current.args) & set(symbols))
        and not any(
            isinstance(n, (ast.Global, ast.Nonlocal, ast.Lambda, ast.ClassDef))
            or (
                isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                and n is not current
            )
            or (isinstance(n, ast.Name) and n.id in set(connections) | set(engines))
            for n in ast.walk(current)
        )
    ):
        run(
            current.body,
            {},
            _db_python_local_sqlite_bindings(
                current.body, _db_python_argument_names(current.args), sql_bindings
            ),
        )
        return
    if any(
        isinstance(c, ast.Call)
        and isinstance(c.func, ast.Attribute)
        and c.func.attr == "execute"
        for c in ast.walk(current)
    ):
        gaps.append("python_execute_nested_scope_unsupported:" + path)


def _db_python_isolated_control_flow_calls_native(node, *ctx, execute):
    """Scan each alternative with a private copy of facts that cannot escape."""
    engines, connections, sql_bindings, queries, gaps = ctx[7:]
    key = ("sqlite_receiver_schemas",)
    schemas = dict(sql_bindings.get(key, {}))
    escaped = set()
    for branch in _db_python_control_flow_branches(node):
        local = dict(sql_bindings)
        _db_python_scope_native(
            branch,
            *ctx[:7],
            dict(engines),
            dict(connections),
            queries,
            gaps,
            local,
            execute=execute,
        )
        escaped.update(local.get(("sqlite_escaped_receivers",), ()))
        schemas = {n: v for n, v in schemas.items() if local.get(key, {}).get(n) == v}
    _db_python_pg_effects(node, connections)
    sql_bindings[key] = schemas
    if escaped:
        _db_python_forget_escaped_schema(escaped, sql_bindings)


def _db_python_with_scope_native(statement, *ctx, execute):
    """Analyze a with body using proven driver aliases in evaluation order."""
    path, symbols, shadowed = ctx[0], ctx[2], set(ctx[3])
    engines, connections, sql_bindings, queries, gaps = ctx[7:]
    common, managed = (*ctx[:3], shadowed, *ctx[4:7]), set()
    for item in statement.items:
        _db_python_pg_effects(item.context_expr, connections)
        _db_python_invalidate_nested_bindings(
            item.context_expr, engines, connections, sql_bindings
        )
        _db_python_scope_calls_native(
            item.context_expr, *common, *ctx[7:], execute=execute
        )
        item_bindings = _db_python_with_bindings(
            statement, symbols, shadowed, items=(item,), connections=connections
        )
        returned = _db_python_return_driver(item.context_expr)
        if (
            isinstance(statement, ast.With)
            and isinstance(item.optional_vars, ast.Name)
            and returned
        ):
            item_bindings[item.optional_vars.id] = returned
        _db_python_invalidate_names(item_bindings, engines, connections, sql_bindings)
        for name, driver in item_bindings.items():
            if driver:
                connections[name] = driver
                if driver.startswith("psycopg"):
                    managed.add(name)
                expression = item.context_expr
                marker = (
                    symbols.get(expression.func.id, "")
                    if isinstance(expression, ast.Call)
                    and isinstance(expression.func, ast.Name)
                    else ""
                )
                if isinstance(marker, str) and marker.endswith(":guarded"):
                    _db_python_forget_escaped_schema((name,), sql_bindings)
                    gaps.append("python_guarded_schema_effect_unknown:" + path)
    state = engines, connections, queries, gaps, sql_bindings
    _db_python_scope_native(statement.body, *common, *state, execute=execute)
    _db_python_invalidate_names(managed, engines, connections, sql_bindings)


def _db_python_execute_driver(receiver, connections, symbols, shadowed):
    name = _db_python_execute_receiver_name(receiver, connections)
    if name is None and _db_python_sqlite_connect(receiver, symbols, shadowed):
        name = f"<direct:{receiver.lineno}:{receiver.col_offset}>"
        return name, "sqlite_memory" if _db_python_private_memory(
            receiver
        ) else "sqlite"
    driver = connections.get(name)
    if driver and driver.startswith("psycopg_cursor:"):
        owner = driver.split(":", 1)[1]
        return name, "psycopg" if connections.get(owner) in {
            "psycopg",
            "psycopg2",
        } else None
    # Psycopg 2 exposes execute on cursors only.
    return name, None if driver == "psycopg2" else driver


def _db_python_checked_call(call):
    """Look up claims by AST identity in this projection only."""
    return getattr(_DB_PROJECTION.get(), "checked", {}).get(call)


def _db_python_execute_native(call, *args, parse_sql, query, read_statement):
    path, digest, symbols, shadowed, dialect, sqlglot, exp = args[:7]
    connections, literal_texts, queries, gaps = args[7:]
    contracts = literal_texts.get(("sqlite_contracts",))
    if contracts and call in contracts["receivers"]:
        source = path, digest, dialect, sqlglot, exp
        hooks = parse_sql, read_statement, _dca._db_sqlite_control
        return _db_sqlite_project(contracts, call, source, queries, gaps, *hooks)
    if not call.args:
        gaps.append("python_execute_sql_missing:" + path)
        return
    argument = call.args[0]
    query_text = _db_python_sql_literal(argument, symbols, shadowed, literal_texts)
    name, driver = _db_python_execute_driver(
        call.func.value, connections, symbols, shadowed
    )
    if driver is None:
        gaps.append("python_execute_receiver_unproven:" + path)
        return
    if query_text is None or (
        driver == "sqlalchemy"
        and (not _db_python_contains_text(argument, symbols, shadowed, literal_texts))
    ):
        if driver in {"sqlite", "sqlite_memory", "sqlite_uncertain"}:
            _db_python_forget_escaped_schema((name,), literal_texts)
        gaps.append("python_dynamic_or_unwrapped_sql:" + path)
        return
    script = call.func.attr == "executescript"
    workspace_dialect = dialect
    dialect = (
        "postgres"
        if driver == "psycopg"
        else "sqlite"
        if driver in _SQLITE_DRIVERS
        else dialect
    )
    if (
        driver in _SQLITE_DRIVERS
        and not script
        and _dca._db_sqlite_control(query_text, path, digest, call.lineno, queries)
    ):
        return
    statements, error = _db_statement_batch(
        query_text, dialect, driver, script, sqlglot, exp, parse_sql
    )
    if error:
        if script:
            _db_python_forget_escaped_schema((name,), literal_texts)
        gaps.append(error + ":" + path)
        return
    for index, statement in enumerate(statements, 1):
        location = {
            "path": path,
            "sha256": digest,
            "line": call.lineno,
            "statement": index,
        }
        parsed = statement, exp, dialect
        output = location, queries, gaps
        args = parsed, driver, name, literal_texts, output, query, read_statement
        _db_python_executed_statement(
            *args, foreign_schema=workspace_dialect != dialect
        )


# The policy verifier refuses a larger capture, so rereading more cannot help it.
MAX_VERIFIER_BYTES = 32 * 1024 * 1024


def with_discarded_sources(workspace, bindings, source_bytes, read_source):
    """Restore discarded sources only when their captured digest still matches."""
    if sum(row.get("bytes", 0) for row in bindings) > MAX_VERIFIER_BYTES:
        return source_bytes
    restored = dict(source_bytes)
    for row in bindings:
        path = workspace / row["path"]
        if isinstance(restored.get(path), bytes):
            continue
        try:
            restored[path] = read_source(workspace, row["path"])
        except (OSError, RuntimeAuditError):
            continue
    return restored
