"""Lower-layer helpers re-exported by :mod:`factoryline.semantic_credential_sensor`."""

from __future__ import annotations

from .runtime_integrity_audit_base import _late_module
import ast


def _security_source_path(index, module):
    """Resolve an already captured module by identity, caching only its path map."""
    snapshots = getattr(index, "snapshots", None)
    if not isinstance(snapshots, dict) or not isinstance(module, ast.Module):
        return None
    cache = getattr(index, "_finite_capture_module_paths", None)
    if cache is None:
        cache = {id(tree): path for path, tree in snapshots.items()}
        index._finite_capture_module_paths = cache
    path = cache.get(id(module))
    return path if path is not None and snapshots.get(path) is module else None


def _security_helper_source_context(call, function):
    from . import security_effect_audit as flow

    module = flow._security_module_scope(getattr(call, "_security_lexical_scope", None))
    index = getattr(module, "_security_source_model", None)
    return module, index, _security_source_path(index, module)


def _new_security_request_alias_memo(tree):
    """Create bounded, invocation-local request alias caches for one AST."""
    return {"tree": tree, "values": {}, "pairs": 0, "bytes": 0}


def _security_scope_request_aliases(scope, aliases, flow_statement=None):
    """Resolve request aliases, reusing only exact-prefix results in one scan."""
    from . import test_oracle_misuse_audit_base as request_contracts

    from . import security_effect_audit as review_integrity, import_context_audit_base

    audit = _late_module("review_audits")

    memo = request_contracts._SECURITY_REQUEST_ALIAS_MEMO.get()
    module = review_integrity._security_module_scope(scope) if scope else None
    if not memo or module is None or module is not memo["tree"]:
        return _security_scope_request_aliases_uncached(scope, aliases, flow_statement)
    alias_items = tuple(sorted(aliases.items()))
    key = (module, scope, flow_statement, alias_items)
    cached = memo["values"].get(key)
    if cached is not None:
        return dict(cached)
    if isinstance(scope, ast.Module):
        resolved = _security_request_alias_module_bindings(
            module, alias_items, flow_statement
        )
    elif isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        resolved = _security_request_alias_module_bindings(module, alias_items, None)
        local_names = set(getattr(scope, "_security_local_names", set()))
        local_names.update(getattr(scope, "_security_parameter_names", set()))
        for name in local_names:
            resolved.pop(name, None)
        resolved = import_context_audit_base._security_apply_import_bindings(
            scope.body, resolved, flow_statement, audit
        )
    else:
        resolved = _security_request_alias_module_bindings(module, alias_items, None)
    _security_store_request_alias_bindings(memo, key, alias_items, resolved)
    return dict(resolved)


def _security_scope_request_aliases_uncached(scope, aliases, flow_statement):
    """Run the compatibility alias walk without consulting an invocation memo."""
    audit = _late_module("review_audits")
    from .import_context_audit_base import _security_apply_import_bindings
    from .security_effect_audit import _security_module_scope

    module = _security_module_scope(scope) if scope is not None else None
    if module is None:
        resolved = dict(aliases)
    else:
        module_stop = flow_statement if scope is module else None
        resolved = _security_apply_import_bindings(module.body, {}, module_stop, audit)
    if isinstance(scope, ast.Module):
        return resolved
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return resolved
    local_names = set(getattr(scope, "_security_local_names", set()))
    local_names.update(getattr(scope, "_security_parameter_names", set()))
    for name in local_names:
        resolved.pop(name, None)
    return _security_apply_import_bindings(scope.body, resolved, flow_statement, audit)


def _security_request_alias_module_bindings(module, alias_items, stop):
    """Return full or exact-prefix module bindings in the active invocation."""
    from . import test_oracle_misuse_audit_base as request_contracts

    audit = _late_module("review_audits")
    from .import_context_audit_base import _security_apply_import_bindings

    memo = request_contracts._SECURITY_REQUEST_ALIAS_MEMO.get()
    key = (module, module, stop, alias_items)
    cached = memo["values"].get(key)
    if cached is not None:
        return dict(cached)
    resolved = _security_apply_import_bindings(module.body, {}, stop, audit)
    _security_store_request_alias_bindings(memo, key, alias_items, resolved)
    return dict(resolved)


def _security_store_request_alias_bindings(memo, key, alias_items, resolved):
    """Store a defensive alias copy only while all invocation budgets allow it."""
    from . import test_oracle_misuse_audit_base as request_contracts

    if key in memo["values"]:
        return
    if len(memo["values"]) >= request_contracts._SECURITY_REQUEST_ALIAS_MAX_ENTRIES:
        return
    value = dict(resolved)
    pair_count = len(alias_items) + len(value)
    if memo["pairs"] + pair_count > request_contracts._SECURITY_REQUEST_ALIAS_MAX_PAIRS:
        return
    byte_count = sum(
        len(str(k).encode("utf-8")) + len(str(v).encode("utf-8"))
        for k, v in alias_items
    )
    byte_count += sum(
        len(str(k).encode("utf-8")) + len(str(v).encode("utf-8"))
        for k, v in value.items()
    )
    if memo["bytes"] + byte_count > request_contracts._SECURITY_REQUEST_ALIAS_MAX_BYTES:
        return
    memo["values"][key] = value
    memo["pairs"] += pair_count
    memo["bytes"] += byte_count
