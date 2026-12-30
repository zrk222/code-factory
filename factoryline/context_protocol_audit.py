"""Source-bound protocol dispatch, helper fingerprints and project context caches."""

from __future__ import annotations

import ast
import hashlib
from copy import deepcopy
import sys
import builtins
import dis
import functools
import hmac
import json
import os
import re
import stat
import threading
import time
import types
from collections import OrderedDict
from pathlib import Path, PurePath
from typing import Any

from . import canonical_ascii_json_compat_bytes, fast_ast_nodes
from .repo_coordination import _static_scan_cache_dir
from .worker_budget import _scan_auth_key

_PROTOCOL_EXTERNAL_BINDINGS = frozenset(
    "abc abc.ABC abc.ABCMeta contextlib contextlib.suppress typing typing.TYPE_CHECKING sys sys.version_info".split()
)


def protocol_call_context(
    root,
    files,
    snapshots,
    *,
    source_hashes=None,
    max_nodes=None,
    python_profile=None,
    import_resolver=None,
    eligible=None,
):
    """Describe captured repr dispatch; never grant an assertion or suppress a finding."""
    from .context_efficiency import (
        MAX_AST_NODES,
    )

    from . import review_audits as audit

    limit = MAX_AST_NODES if max_nodes is None else max_nodes
    if (
        not isinstance(limit, int)
        or not 1 <= limit <= MAX_AST_NODES
        or len(snapshots) > 460
    ):
        return {}
    profile = (
        python_profile
        if python_profile is not None
        else {
            "implementation": sys.implementation.name,
            "version": ".".join(map(str, sys.version_info[:3])),
        }
    )
    state = {
        "root": root,
        "snapshots": snapshots,
        "eligible": {p.resolve(): p for p in files} if eligible is None else eligible,
        "import_resolver": audit._oracle_imports
        if import_resolver is None
        else import_resolver,
        "records": {},
        "scope_bindings": {},
        "limit": limit,
        "hashes": source_hashes,
        "profile": profile,
        "audit": audit,
    }
    result = {}
    for path in snapshots:
        relative = path.relative_to(root).as_posix()
        summary = _protocol_context_for_snapshot(path, state)
        if summary is not None:
            result[relative] = summary
    return result


def _merge_structural_maps(maps, value_cls, join_fn):
    missing = value_cls(unknown=True)
    if len(maps) == 2:
        m0, m1 = maps
        out = {}
        for name in m0.keys() | m1.keys():
            a, b = m0.get(name, missing), m1.get(name, missing)
            if (
                (a is b or a == b)
                and type(a) is type(b) is value_cls
                and not a._exact_scalar
                and len(a.trace) <= 64
            ):
                out[name] = a
            else:
                out[name] = join_fn([a, b])
        return out
    out = {}
    for name in set().union(*maps):
        vals = [m.get(name, missing) for m in maps]
        first = vals[0]
        if (
            len(vals) <= 2
            and type(first) is type(vals[-1]) is value_cls
            and not first._exact_scalar
            and len(first.trace) <= 64
            and (first is vals[-1] or first == vals[-1])
        ):
            out[name] = first
        else:
            out[name] = join_fn(vals)
    return out


def _scope_has_relative_import(owner, head, body_fn):
    cached = getattr(owner, "_security_rel_import_names", None)
    if cached is None:
        names = set()
        for stmt in body_fn(owner):
            if isinstance(stmt, ast.ImportFrom) and getattr(stmt, "level", 0):
                for alias in stmt.names:
                    names.add(alias.asname or alias.name.partition(".")[0])
        cached = frozenset(names)
        if isinstance(owner, ast.AST):
            owner._security_rel_import_names = cached
    return head in cached or "*" in cached


def _relative_binding_impl(node, head, module_scope_fn, body_fn, bound_names_fn):
    scope = getattr(node, "_security_lexical_scope", None)
    module = module_scope_fn(scope)
    if not any(
        o is not None and _scope_has_relative_import(o, head, body_fn)
        for o in (scope, module)
    ):
        return False
    for owner in (scope, module):
        relative = None
        for statement in body_fn(owner):
            if owner is scope and statement is getattr(
                node, "_security_flow_statement", None
            ):
                break
            if isinstance(
                statement, (ast.Import, ast.ImportFrom)
            ) and head in bound_names_fn(statement):
                relative = bool(getattr(statement, "level", 0))
        if relative is not None:
            return relative
    return False


def _reset_scan_tree_sidecars(tree, nodes, sidecars):
    tree._oracle_layout = None
    tree.__dict__.pop("_security_rel_import_names", None)
    stmt_cls, call_cls = ast.stmt, ast.Call
    scope_cls = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    for node in nodes:
        if isinstance(node, call_cls):
            nd = node.__dict__
            nd.pop("_security_supported_precondition", None)
            nd.pop("_security_structural_values", None)
        elif isinstance(node, stmt_cls):
            if sidecars or "_scan_bound_names" in node.__dict__:
                node._scan_bound_names = None
            if isinstance(node, scope_cls):
                node._oracle_layout = None
                node._oracle_module = tree
                node.__dict__.pop("_security_rel_import_names", None)


def _db_verified_trees(
    root, python_sources, oracle_snapshots, streamed_trees, released
):
    if oracle_snapshots is None and not released:
        return None
    return streamed_trees | {
        p.relative_to(root).as_posix(): tree
        for p, raw in python_sources.items()
        if isinstance((tree := (oracle_snapshots or {}).get(p)), ast.Module)
        and getattr(tree, "_oracle_source_sha256", None)
        == hashlib.sha256(raw).hexdigest()
    }


def _enroll_stmt_bound_names(tree):
    for node in fast_ast_nodes(tree):
        if isinstance(node, ast.stmt):
            node.__dict__["_scan_bound_names"] = None


def _sqlite_tree_status(tree, drivers, safe_fn):
    imports, calls = set(), []
    for node in fast_ast_nodes(tree):
        if isinstance(node, ast.alias):
            imports.add(node.name)
        elif isinstance(node, ast.ImportFrom):
            imports.add(node.module)
        elif isinstance(node, ast.Call):
            calls.append(node)
    if any(name and name.startswith(drivers) for name in imports):
        return None
    has_sqlite, has_exec = "sqlite3" in imports, False
    for node in calls:
        if not safe_fn(node, imports, drivers):
            return None
        if has_sqlite and getattr(node.func, "attr", "") == "execute":
            has_exec = True
    return has_exec


def _protocol_test_summaries(path, test, direct_calls, has_repr, state):
    if not has_repr and not direct_calls:
        return []
    test_nodes = fast_ast_nodes(test)
    state["active_test_nodes"] = (
        test,
        test_nodes,
        any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in test_nodes),
    )
    if not has_repr:
        out = []
        for call in direct_calls:
            summary = _protocol_demand_summary(path, test, call, state)
            if summary is not None:
                out.append(summary)
        return out
    direct_set = set(direct_calls)
    out = []
    for call in test_nodes:
        if not isinstance(call, ast.Call):
            continue
        if isinstance(call.func, ast.Name) and call.func.id == "repr":
            summary = _protocol_call_summary(path, test, call, state)
        elif call in direct_set:
            summary = _protocol_demand_summary(path, test, call, state)
        else:
            continue
        if summary is not None:
            out.append(summary)
    return out


def _protocol_context_for_snapshot(path, state):
    try:
        record = _protocol_source_record(path, state)
    except ValueError as exc:
        return dict(schema="factory.protocol-context.v1", summaries=[], gaps=[str(exc)])
    nodes = record["nodes"]
    tests = [
        node
        for node in nodes
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
    ]
    if not tests:
        return None
    has_repr = any(
        isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "repr"
        for n in nodes
    )
    summaries = []
    for test in tests:
        direct_calls = [
            s.value
            for s in test.body
            if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
        ]
        summaries.extend(
            _protocol_test_summaries(path, test, direct_calls, has_repr, state)
        )
    if not summaries:
        return None
    return dict(schema="factory.protocol-context.v1", summaries=summaries, gaps=[])


def _protocol_source_record(path, state):
    """Reuse producer trees and the established import resolver without another parser."""
    from .context_efficiency import (
        _bounded_ast_nodes,
        _is_sha256,
        _require,
    )

    if path in state["records"]:
        return state["records"][path]
    tree = state["snapshots"].get(path)
    _require(isinstance(tree, ast.Module), "SOURCE_UNAVAILABLE")
    oversized = state.setdefault("oversized", {})
    _require(oversized.get(path) is not tree, "AST_NODE_LIMIT")
    nodes = _bounded_ast_nodes(tree)
    if nodes is None or len(nodes) > state["limit"]:
        oversized[path] = tree
        raise ValueError("AST_NODE_LIMIT")
    source_sha = getattr(tree, "_oracle_source_sha256", None)
    _require(_is_sha256(source_sha), "SOURCE_IDENTITY_MISSING")
    expected = state["hashes"]
    if (
        expected is not None
        and expected.get(path, expected.get(path.relative_to(state["root"]).as_posix()))
        != source_sha
    ):
        raise ValueError("SOURCE_IDENTITY_DRIFT")
    has_test = any(
        isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name.startswith("test_")
        for n in nodes
    )
    record = {
        "tree": tree,
        "nodes": nodes,
        "sha256": source_sha,
        "imports": (
            state["import_resolver"](state["root"], path, tree, state["eligible"])
            if has_test
            else None
        ),
        "dependency_digests": {},
    }
    state["records"][path] = record
    return record


def _protocol_parents(record):
    from .context_efficiency import _ast_parent_map

    if "parents" not in record:
        record["parents"] = _ast_parent_map(record["nodes"])
    return record["parents"]


def _protocol_scope_bindings(scope, state):
    """Index direct statements once within this bounded producer invocation."""
    cache = state["scope_bindings"]
    if scope not in cache:
        index = {}
        for statement in scope.body:
            for name in state["audit"]._bound_names(statement):
                index.setdefault(name, []).append(statement)
        cache[scope] = index
    return cache[scope]


def _protocol_aliases(record, state):
    if "aliases" not in record:
        record["aliases"] = state["audit"]._module_security_aliases(record["tree"])
    return record["aliases"]


def _protocol_dependency(path, node, role, state):
    record = _protocol_source_record(path, state)
    digests = record["dependency_digests"]
    if node not in digests:
        digests[node] = hashlib.sha256(
            ast.dump(node, include_attributes=True).encode()
        ).hexdigest()
    return {
        "source": path.relative_to(state["root"]).as_posix(),
        "sha256": record["sha256"],
        "ast_sha256": digests[node],
        "symbol": getattr(node, "name", "<module>"),
        "line": getattr(node, "lineno", 1),
        "end_line": getattr(node, "end_lineno", None),
        "role": role,
    }


def _protocol_call_summary(path, test, call, state):
    summary = {
        "status": "UNKNOWN",
        "python_profile": deepcopy(state["profile"]),
        "protocol": "builtins.repr",
        "test": test.name,
        "line": call.lineno,
        "column": call.col_offset,
        "output_checked": False,
        "runtime_observed": False,
        "conditional_on_successful_construction": True,
        "conditional_on_unchanged_dispatch": True,
        "dependencies": [],
        "assumptions": [],
        "unresolved_effects": [
            "CONSTRUCTOR_SUCCESS_AND_EFFECTS_NOT_VERIFIED",
            "CLASS_BODY_EFFECTS_NOT_VERIFIED",
            "NESTED_FORMAT_PROTOCOLS_NOT_VERIFIED",
        ],
        "unknown_reasons": [],
    }
    state["constructor_effect_dependencies"] = []
    state["receiver_safe_calls"] = set()
    try:
        summary["dependencies"].append(_protocol_dependency(path, test, "test", state))
        _protocol_reachable_repr(path, test, call, state)
        receiver = call.args[0]
        target = _protocol_class_reference(receiver.func, path, test, state)
        if (
            not isinstance(target, tuple)
            or len(target) != 2
            or not isinstance(target[1], ast.ClassDef)
        ):
            raise ValueError("RECEIVER_CLASS_UNRESOLVED")
        declaration_parent = _protocol_parents(
            _protocol_source_record(target[0], state)
        ).get(id(target[1]))
        if declaration_parent is test and target[1].lineno >= call.lineno:
            raise ValueError("LOCAL_CLASS_NOT_YET_DECLARED")
        chain, assumptions = _protocol_class_chain(target, state)
        summary["assumptions"].extend(assumptions)
        summary["dependencies"].extend(
            _protocol_dependency(p, cls, "receiver_class", state) for p, cls in chain
        )
        method_path, method = _protocol_repr_method(chain)
        summary["dependencies"].append(
            _protocol_dependency(method_path, method, "protocol_method", state)
        )
        summary["receiver"] = {
            "source": target[0].relative_to(state["root"]).as_posix(),
            "class": target[1].name,
            "allocation_line": receiver.lineno,
        }
        summary["method_decorators"] = [
            ast.unparse(item) for item in method.decorator_list
        ]
        decorators = _protocol_validate_repr_method(method_path, method, state)
        summary["dependencies"].extend(
            _protocol_dependency(p, fn, "identity_decorator", state)
            for p, fn in decorators
        )
        if decorators:
            summary["assumptions"].append(
                {
                    "contract": "source.metadata-identity-transfer.v1",
                    "profile": deepcopy(state["profile"]),
                    "boundary": "Supported source shape returns the exact input with only boolean __override__/__final__ writes; typing.TYPE_CHECKING is false at runtime; standard contextlib.suppress handles only AttributeError/TypeError. No runtime purity is proved.",
                }
            )
        _protocol_dependencies_closed(path, test, [*chain, *decorators], state)
        summary.update(
            status="WEAK_PROTOCOL",
            builtin_identity="unshadowed builtins.repr",
            dispatch="source lookup conditional on unchanged bindings across construction",
            exception_edge="propagates from direct statement if construction and dispatch execute",
        )
    except ValueError as exc:
        summary["unknown_reasons"].append(str(exc.args[0]))
        if len(exc.args) > 1:
            summary["blocking_evidence"] = exc.args[1]
    summary["dependencies"].extend(state["constructor_effect_dependencies"])
    return summary


def _protocol_reachable_repr(path, test, call, state):
    preceding = _protocol_reachable_call(path, test, call, state)
    _protocol_builtin_unshadowed(path, test, state)
    if len(call.args) != 1 or call.keywords or not isinstance(call.args[0], ast.Call):
        raise ValueError("RECEIVER_NOT_DIRECT_ALLOCATION")
    for statement in preceding:
        if not _protocol_preceding_statement(statement):
            raise ValueError("PRECEDING_CONTROL_OR_EFFECT_UNKNOWN")
    if call.args[0].args or call.args[0].keywords:
        raise ValueError("DYNAMIC_CONSTRUCTOR_ARGUMENTS")


def _protocol_preceding_statement(statement):
    if isinstance(statement, (ast.ClassDef, ast.Import, ast.ImportFrom)):
        return True
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant):
        return True
    return isinstance(statement, (ast.Assign, ast.AnnAssign)) and isinstance(
        statement.value, ast.Constant
    )


def _protocol_class_reference(expression, path, scope, state, depth=0):
    """Resolve only direct captured imports, class declarations and dotted members."""
    from .context_efficiency import _require

    _require(not depth >= 16, "REFERENCE_DEPTH_LIMIT")
    if isinstance(expression, ast.Attribute):
        parent = _protocol_class_reference(
            expression.value, path, scope, state, depth + 1
        )
        if (
            parent in {"abc", "contextlib", "typing", "sys"}
            if isinstance(parent, str)
            else False
        ):
            return parent + "." + expression.attr
        if isinstance(parent, tuple) and parent[1] is None:
            return _protocol_class_name(expression.attr, parent[0], None, state)
        if isinstance(parent, tuple):
            return (*parent, expression.attr)
        raise ValueError("DYNAMIC_MEMBER_REFERENCE")
    _require(isinstance(expression, ast.Name), "DYNAMIC_CLASS_REFERENCE")
    return _protocol_class_name(expression.id, path, scope, state)


def _protocol_class_name(name, path, scope, state, visited=()):
    from .context_efficiency import _require

    if (path, name) in visited or len(visited) >= 16:
        raise ValueError("IMPORT_REFERENCE_CYCLE_OR_DEPTH_LIMIT")
    visited = (*visited, (path, name))
    record = _protocol_source_record(path, state)
    local = _protocol_local_class(name, scope, state)
    if local is not None:
        return path, local
    bound = _protocol_scope_bindings(record["tree"], state).get(name, ())
    if not bound and name == "object":
        return "builtins.object"
    if len(bound) != 1 or isinstance(bound[0], ast.If):
        bound = [_protocol_active_binding(name, path, state)]
    if isinstance(bound[0], (ast.ClassDef, ast.FunctionDef)):
        return path, bound[0]
    resolved = _protocol_aliases(record, state).get(name)
    if resolved in _PROTOCOL_EXTERNAL_BINDINGS:
        return resolved
    if record["imports"] is None:
        record["imports"] = state["import_resolver"](
            state["root"], path, record["tree"], state["eligible"]
        )
    imported = record["imports"].get(name)
    _require(imported is not None, "IMPORT_SOURCE_UNAVAILABLE")
    source, symbol = imported
    if (
        symbol is None
        or symbol == source.stem
        or (source.name == "__init__.py" and symbol == source.parent.name)
    ):
        return source, None
    return _protocol_class_name(symbol, source, None, state, visited)


def _protocol_class_chain(target, state):
    from .context_efficiency import _require

    chain, assumptions, visited = [], [], set()
    while (
        isinstance(target, tuple)
        and len(target) == 2
        and isinstance(target[1], ast.ClassDef)
    ):
        path, cls = target
        key = path, id(cls)
        if key in visited or len(chain) >= 16:
            raise ValueError("INHERITANCE_CYCLE_OR_DEPTH_LIMIT")
        visited.add(key)
        _protocol_class_shape(cls)
        chain.append(target)
        if not cls.bases:
            return chain, assumptions
        _require(not len(cls.bases) != 1, "MULTIPLE_OR_DYNAMIC_BASES")
        parent = _protocol_parents(_protocol_source_record(path, state)).get(id(cls))
        scope = parent if isinstance(parent, ast.FunctionDef) else None
        target = _protocol_class_reference(cls.bases[0], path, scope, state)
    if target == "builtins.object":
        return chain, assumptions
    if target == "abc.ABC":
        if state["profile"] != {"implementation": "cpython", "version": "3.11.9"}:
            raise ValueError("ABC_PROFILE_UNSUPPORTED")
        assumptions.append(
            {
                "contract": "stdlib.abc-transparent-method-lookup.cpython-3.11.9.v1",
                "profile": state["profile"],
                "boundary": "Unmodified imported abc.ABC and inherited ABCMeta are transparent only for method lookup; constructor success, hooks, purity and runtime execution are not proved.",
            }
        )
        return chain, assumptions
    raise ValueError("EXTERNAL_OR_DYNAMIC_BASE")


def _protocol_class_shape(cls):
    from .context_efficiency import _require, _scope_has_reflective_capability_access

    constructors = [n for n in cls.body if "__init__" in _protocol_class_bound_names(n)]
    if any(not isinstance(n, ast.FunctionDef) for n in constructors):
        raise ValueError("CONSTRUCTOR_BINDING_UNRESOLVED")
    if any(isinstance(n, (ast.If, ast.Try, ast.For, ast.With)) for n in cls.body):
        raise ValueError("DYNAMIC_CLASS_BODY")
    _require(not (cls.decorator_list or cls.keywords), "CLASS_DECORATOR_OR_METACLASS")
    hooks = set(
        "__new__ __getattr__ __getattribute__ __init_subclass__ __mro_entries__ __setattr__ __delattr__".split()
    )
    if any(hooks.intersection(_protocol_class_bound_names(n)) for n in cls.body):
        raise ValueError("DYNAMIC_CLASS_HOOK")
    for method in constructors:
        _require(not method.decorator_list, "DYNAMIC_CONSTRUCTOR_DECORATOR")
        _protocol_constructor_receiver_safe(method)
        nodes = list(ast.walk(method))
        if isinstance(
            method, ast.AsyncFunctionDef
        ) or _scope_has_reflective_capability_access(nodes):
            raise ValueError("DYNAMIC_CONSTRUCTOR_EFFECTS")
        if any(
            isinstance(n, ast.Attribute)
            and isinstance(n.ctx, (ast.Store, ast.Del))
            and n.attr in {"__class__", "__repr__", "__dict__", "__bases__"}
            for n in nodes
        ):
            raise ValueError("CONSTRUCTOR_TYPE_OR_METHOD_MUTATION")


def _protocol_repr_method(chain, name="__repr__"):
    for path, cls in chain:
        bound = [n for n in cls.body if name in _protocol_class_bound_names(n)]
        if not bound:
            continue
        if len(bound) != 1 or not isinstance(bound[0], ast.FunctionDef):
            raise ValueError("PROTOCOL_METHOD_BINDING_AMBIGUOUS")
        return path, bound[0]
    raise ValueError("CONSTANT_OR_DEFAULT_REPRESENTATION")


def _protocol_validate_repr_method(path, method, state):
    from .context_efficiency import _async_runner_docstring

    decorators = [
        _protocol_identity_decorator(item, path, state)
        for item in method.decorator_list
    ]
    body = method.body[1:] if _async_runner_docstring(method.body) else method.body
    if len(body) != 1 or not isinstance(body[0], ast.Return) or not method.args.args:
        raise ValueError("PROTOCOL_BODY_UNSUPPORTED")
    receiver = method.args.args[0].arg
    nodes = list(ast.walk(body[0].value))
    if not any(
        isinstance(n, ast.Attribute)
        and isinstance(n.value, ast.Name)
        and n.value.id == receiver
        and isinstance(n.ctx, ast.Load)
        for n in nodes
    ):
        raise ValueError("CONSTANT_OR_DEFAULT_REPRESENTATION")
    deferred = tuple(
        getattr(ast, kind)
        for kind in "Yield YieldFrom Await Lambda IfExp BoolOp GeneratorExp".split()
    )
    if any(isinstance(n, deferred) for n in nodes):
        raise ValueError("DEFERRED_OR_CONDITIONAL_PROTOCOL_BODY")
    return decorators


def _protocol_class_bound_names(node):
    from . import review_audits as audit

    return audit._bound_names(node)


def _protocol_executed_nodes(tree, test, state):
    """Walk definition-time effects and this test, excluding deferred bodies."""
    cache = state.setdefault("executed_module_nodes", {})
    if tree not in cache:
        cache[tree] = _protocol_effect_nodes(tree.body)
    if test is None:
        return cache[tree]
    return [*_protocol_effect_nodes(test.body), *cache[tree]]


def _protocol_effect_nodes(body):
    pending, nodes = list(body), []
    while pending:
        node = pending.pop()
        nodes.append(node)
        children = ast.iter_child_nodes(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            body = node.body if isinstance(node.body, list) else [node.body]
            children = (child for child in children if child not in body)
        pending.extend(children)
    return nodes


def _protocol_dependencies_closed(path, test, chain, state):
    from .context_efficiency import _module_has_dynamic_capability_access

    targets = {(p, id(cls)) for p, cls in chain}
    paths = {p for p, _ in chain} | {path}
    for source in sorted(paths):
        record = _protocol_source_record(source, state)
        scope = test if source == path else None
        nodes = _protocol_executed_nodes(record["tree"], scope, state)
        if _module_has_dynamic_capability_access(nodes) or any(
            isinstance(n, ast.Attribute) and n.attr in {"__annotations__", "__dict__"}
            for n in nodes
        ):
            raise ValueError("REFLECTIVE_DEPENDENCY_EFFECTS")
        _protocol_builtin_repr_closed(source, nodes, state)
        _protocol_closed_nodes(source, scope, nodes, targets, paths, state)
        for owner, cls in chain:
            if owner == source:
                _protocol_constructor_bindings_closed(
                    source, cls, targets, paths, state
                )


def _protocol_closed_nodes(path, scope, nodes, targets, paths, state):
    record = _protocol_source_record(path, state)
    parents = _protocol_parents(record)
    for node in nodes:
        if not isinstance(node, (ast.Name, ast.Attribute)):
            continue
        try:
            target = _protocol_class_reference(node, path, scope, state)
        except ValueError:
            continue
        if not _protocol_target_relevant(target, targets, paths):
            continue
        parent = parents.get(id(node))
        if (
            target == "typing.TYPE_CHECKING"
            and isinstance(parent, ast.If)
            and parent.test is node
        ):
            continue
        if target == "sys.version_info" and isinstance(parent, ast.Compare):
            _protocol_profile_truth(parent, record, state)
            continue
        if not isinstance(node.ctx, ast.Load) or not _protocol_reference_use_closed(
            node, parent
        ):
            raise ValueError(
                "DEPENDENCY_MUTATION_OR_ALIAS_ESCAPE",
                {
                    "source": path.relative_to(state["root"]).as_posix(),
                    "line": getattr(node, "lineno", None),
                    "reference": ast.unparse(node),
                    "parent": type(parent).__name__,
                },
            )
        if isinstance(parent, ast.Attribute) and parent.attr in {
            "__dict__",
            "__class__",
            "__mro__",
            "__bases__",
            "__subclasses__",
            "__setattr__",
            "__delattr__",
        }:
            raise ValueError("REFLECTIVE_DEPENDENCY_ACCESS")


def _protocol_target_relevant(target, targets, paths):
    if isinstance(target, str):
        return target in _PROTOCOL_EXTERNAL_BINDINGS
    if not isinstance(target, tuple):
        return False
    return (
        target[0] in paths
        if target[1] is None
        else (target[0], id(target[1])) in targets
    )


def _protocol_reference_use_closed(node, parent):
    match parent:
        case ast.arg(annotation=annotation) | ast.AnnAssign(annotation=annotation):
            return annotation is node
        case (
            ast.FunctionDef(returns=returns, decorator_list=decorators)
            | ast.AsyncFunctionDef(returns=returns, decorator_list=decorators)
        ):
            return returns is node or node in decorators
        case ast.Attribute(value=value, ctx=ctx):
            return value is node and isinstance(ctx, ast.Load)
        case ast.Call(func=func):
            return func is node
        case ast.ClassDef(bases=bases, keywords=[], decorator_list=[]):
            return node in bases
    return False


def _protocol_constructor_receiver_safe(method):
    from .context_efficiency import _ast_parent_map, _require

    _require(method.args.args, "CONSTRUCTOR_RECEIVER_UNKNOWN")
    receiver = method.args.args[0].arg
    nodes = list(ast.walk(method))
    parents = _ast_parent_map(nodes)
    safe = {
        n.func.value.value
        for n in nodes
        if isinstance(n, ast.Call) and _protocol_fresh_list_append(n, method)
    }
    for node in nodes:
        if node in safe:
            continue
        if isinstance(node, (ast.Yield, ast.YieldFrom, ast.Raise)):
            raise ValueError("CONSTRUCTOR_COMPLETION_UNKNOWN")
        if isinstance(node, ast.Name) and node.id == receiver:
            parent = parents.get(id(node))
            if not isinstance(parent, ast.Attribute) or not isinstance(
                parent.ctx, ast.Store
            ):
                raise ValueError("CONSTRUCTOR_RECEIVER_ESCAPE_OR_DYNAMIC_CALL")


def _protocol_builtin_repr_closed(path, nodes, state):
    audit = state["audit"]
    record = _protocol_source_record(path, state)
    aliases = _protocol_aliases(record, state)
    for node in nodes:
        if (
            isinstance(node, (ast.Name, ast.Attribute))
            and audit._resolved_ast_name(node, aliases) == "builtins.repr"
        ):
            parent = _protocol_parents(record).get(id(node))
            if not isinstance(parent, ast.Call) or parent.func is not node:
                raise ValueError("BUILTIN_REPR_MUTATED_OR_ESCAPED")


def _protocol_builtin_unshadowed(path, test, state, name="repr"):
    from .context_efficiency import _scope_has_reflective_capability_access

    audit = state["audit"]
    if audit._scope_binds_name(test, name) or name in audit._scope_parameters(test):
        raise ValueError("BUILTIN_SHADOWED")
    record = _protocol_source_record(path, state)
    if name in _protocol_scope_bindings(record["tree"], state):
        raise ValueError("BUILTIN_SHADOWED")
    active = state.get("active_test_nodes")
    nodes = active[1] if active and active[0] is test else list(ast.walk(test))
    if _scope_has_reflective_capability_access(nodes):
        raise ValueError("REFLECTIVE_TEST_EFFECTS")


def _protocol_local_class(name, scope, state):
    from .context_efficiency import _require

    if scope is None:
        return None
    audit = state["audit"]
    local = [n for n in scope.body if isinstance(n, ast.ClassDef) and n.name == name]
    bound = _protocol_scope_bindings(scope, state).get(name, ())
    _require(name not in audit._scope_parameters(scope), "CONSTRUCTOR_PARAMETER_SHADOW")
    if not bound:
        return None
    if len(bound) == len(local) == 1:
        return local[0]
    raise ValueError("CONSTRUCTOR_LOCAL_REBINDING")


def _protocol_constructor_bindings_closed(
    path, cls, targets, paths, state, functions=()
):
    from .context_efficiency import _scope_has_reflective_capability_access

    pending = [
        (path, n)
        for n in cls.body
        if isinstance(n, ast.FunctionDef) and n.name == "__init__"
    ]
    pending.extend(functions)
    visited = set()
    while pending:
        source, function = pending.pop()
        key = source, id(function)
        if key in visited or len(visited) >= 16:
            raise ValueError("CONSTRUCTOR_EFFECT_GRAPH_LIMIT_OR_CYCLE")
        visited.add(key)
        nodes = [n for stmt in function.body for n in ast.walk(stmt)]
        state["constructor_effect_dependencies"].append(
            _protocol_dependency(source, function, "constructor_effect", state)
        )
        if any(
            isinstance(n, (ast.Import, ast.ImportFrom, ast.Yield, ast.YieldFrom))
            for n in nodes
        ) or _scope_has_reflective_capability_access(nodes):
            raise ValueError("CONSTRUCTOR_EFFECT_UNRESOLVED")
        _protocol_closed_nodes(source, function, nodes, targets, paths, state)
        for call in (n for n in nodes if isinstance(n, ast.Call)):
            pending.extend(_protocol_constructor_callee(call, source, function, state))


def _protocol_constructor_callee(call, path, scope, state):
    from .context_efficiency import _leftmost_name

    audit = state["audit"]
    module = _protocol_source_record(path, state)["tree"]
    if isinstance(call.func, ast.Name) and call.func.id == "super":
        if (
            "super" in audit._scope_parameters(scope)
            or audit._scope_binds_name(scope, "super")
            or "super" in _protocol_scope_bindings(module, state)
        ):
            raise ValueError("CONSTRUCTOR_SUPER_SHADOWED")
        return ()
    if (
        call in state.get("receiver_safe_calls", ())
        or _protocol_fresh_list_append(call, scope)
        or (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Call)
            and isinstance(call.func.value.func, ast.Name)
            and call.func.value.func.id == "super"
        )
    ):
        return ()
    try:
        target = _protocol_class_reference(call.func, path, scope, state)
    except ValueError as exc:
        if str(exc) != "IMPORT_SOURCE_UNAVAILABLE":
            raise
        root = _leftmost_name(call.func)
        origin = _protocol_active_binding(root.id, path, state)
        if isinstance(origin, (ast.Import, ast.ImportFrom)):
            return ()  # Unresolved imports require the unchanged-dispatch condition.
        raise ValueError("CONSTRUCTOR_CALLEE_EFFECT_UNKNOWN") from None
    if isinstance(target, tuple) and len(target) == 2:
        source, node = target
        if isinstance(node, ast.FunctionDef):
            return [target]
        if isinstance(node, ast.ClassDef):
            chain, _ = _protocol_class_chain(target, state)
            state["constructor_effect_dependencies"].extend(
                _protocol_dependency(p, cls, "constructor_effect_class", state)
                for p, cls in chain
            )
            return [
                (p, fn)
                for p, cls in chain
                for fn in cls.body
                if isinstance(fn, ast.FunctionDef) and fn.name == "__init__"
            ]

    raise ValueError("CONSTRUCTOR_CALLEE_EFFECT_UNKNOWN")


def protocol_call_helpers():
    """Bind the producer, deterministic local helper inventory, and inventory code."""
    from .context_efficiency import (
        _capability_reflection_names,
        _require,
    )

    from .review_integrity import source_binding_helpers
    from .context_efficiency import protocol_call_context
    from . import test_oracle_misuse as oracle

    helpers = tuple(
        fn
        for name, fn in sorted(globals().items())
        if name.startswith("_protocol_") and callable(fn)
    )
    return (
        protocol_call_context,
        protocol_call_helpers,
        _capability_reflection_names,
        _require,
        *helpers,
        *(
            getattr(oracle, name)
            for name in (
                "_protocol_chain_bindings",
                "_protocol_demand_summary",
                "_protocol_demand_target",
                "_protocol_demand_visit",
                "_protocol_fresh_list_append",
                "_protocol_receiver_transfer",
            )
        ),
        *source_binding_helpers(),
    )


def _protocol_active_binding(name, path, state):
    from .context_efficiency import _require

    record = _protocol_source_record(path, state)
    tree = record["tree"]
    bound = set(_protocol_scope_bindings(tree, state).get(name, ()))
    pending = [node for node in tree.body if node in bound or isinstance(node, ast.If)]
    matches = []
    while pending:
        node = pending.pop()
        if isinstance(node, ast.If):
            relevant = any(
                name in _protocol_class_bound_names(n)
                for n in (*node.body, *node.orelse)
            )
            if relevant:
                selected = _protocol_profile_truth(node.test, record, state)
                pending.extend(node.body if selected else node.orelse)
        elif name in _protocol_class_bound_names(node):
            matches.append(node)
    _require(not len(matches) != 1, "PROFILE_BINDING_AMBIGUOUS")
    return matches[0]


def _protocol_profile_truth(test, record, state):
    audit = state["audit"]
    aliases = _protocol_aliases(record, state)
    if audit._resolved_ast_name(test, aliases) == "typing.TYPE_CHECKING":
        return False
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == len(test.comparators) == 1
        and audit._resolved_ast_name(test.left, aliases) == "sys.version_info"
    ):
        comparator = test.comparators[0]
        if isinstance(comparator, ast.Tuple) and all(
            isinstance(n, ast.Constant) and type(n.value) is int
            for n in comparator.elts
        ):
            if state["profile"] != {"implementation": "cpython", "version": "3.11.9"}:
                raise ValueError("DECORATOR_PROFILE_UNSUPPORTED")
            version, bound = (3, 11, 9), tuple(n.value for n in comparator.elts)
            operations = {ast.GtE: version >= bound, ast.Lt: version < bound}
            if type(test.ops[0]) in operations:
                return operations[type(test.ops[0])]
    raise ValueError("DECORATOR_BRANCH_UNKNOWN")


def _protocol_identity_decorator(expression, path, state, transfer=False, call=None):
    from .context_efficiency import _async_runner_docstring, _require

    target = _protocol_class_reference(expression, path, None, state)
    if (
        not isinstance(target, tuple)
        or len(target) != 2
        or not isinstance(target[1], ast.FunctionDef)
    ):
        raise ValueError("DECORATOR_SOURCE_UNRESOLVED")
    source, function = target
    args = function.args
    if not transfer and (
        len(args.args) != 1
        or args.posonlyargs
        or args.kwonlyargs
        or args.defaults
        or args.vararg
        or args.kwarg
    ):
        raise ValueError("DECORATOR_IDENTITY_SIGNATURE_UNKNOWN")
    _require(not function.decorator_list, "DECORATOR_IDENTITY_SIGNATURE_UNKNOWN")
    body = (
        function.body[1:] if _async_runner_docstring(function.body) else function.body
    )
    _require(
        body
        and isinstance(body[-1], ast.Return)
        and isinstance(body[-1].value, ast.Name),
        "DECORATOR_RETURN_NOT_IDENTITY",
    )
    parameter = body[-1].value.id
    _require(transfer or parameter == args.args[0].arg, "DECORATOR_RETURN_NOT_IDENTITY")
    if transfer:
        returns = [
            n
            for s in body
            for n in state["audit"]._body_nodes(s)
            if isinstance(n, ast.Return)
        ]
        _require(len(returns) == 1, "IDENTITY_RETURN_CONTROL_UNKNOWN")
        arguments = state["audit"].integrity.bind_source_call(call, function)
        _require(
            arguments.get(parameter) is call.args[0], "IDENTITY_RETURN_ARGUMENT_UNKNOWN"
        )
        state["transfer_receiver"] = parameter
        state["transfer_source"] = source
        _protocol_receiver_transfer(function, transfer, state)
    else:
        for statement in body[:-1]:
            _protocol_metadata_statement(statement, parameter, source, state)
    return target


def _protocol_metadata_statement(statement, parameter, path, state):
    match statement:
        case ast.With(
            items=[
                ast.withitem(context_expr=ast.Call() as context, optional_vars=None)
            ],
            body=body,
        ):
            record = _protocol_source_record(path, state)
            aliases = _protocol_aliases(record, state)
            if (
                state["audit"]._resolved_ast_name(context.func, aliases)
                != "contextlib.suppress"
                or context.keywords
                or not context.args
            ):
                raise ValueError("DECORATOR_CONTEXT_UNKNOWN")
            if any(
                not isinstance(arg, ast.Name)
                or arg.id not in {"AttributeError", "TypeError"}
                or arg.id in _protocol_scope_bindings(record["tree"], state)
                for arg in context.args
            ):
                raise ValueError("DECORATOR_EXCEPTION_BINDING_UNKNOWN")
            if any(isinstance(child, ast.With) for child in body):
                raise ValueError("DECORATOR_CONTEXT_NESTING_UNSUPPORTED")
            for child in body:
                _protocol_metadata_statement(child, parameter, path, state)
        case ast.Assign(
            targets=[ast.Attribute(value=ast.Name(id=name), attr=attr)],
            value=ast.Constant(value=value),
        ) if (
            name == parameter
            and attr in {"__override__", "__final__"}
            and type(value) is bool
        ):
            return
        case _:
            raise ValueError("DECORATOR_EFFECT_NOT_METADATA")


def _protocol_annotate_finding(finding, node, context):
    observations = context.get("protocol_observations", {})
    if not isinstance(observations, dict):
        return finding
    summaries = observations.get("summaries")
    if not isinstance(summaries, list):
        return finding
    matched = []
    for summary in summaries:
        if isinstance(summary, dict) and summary.get("test") == node.name:
            dependencies = summary.get("dependencies")
            if not isinstance(dependencies, list):
                continue
            positions = [
                d.get("line")
                for d in dependencies
                if isinstance(d, dict)
                and d.get("role") == "test"
                and type(d.get("line")) is int
            ]
            if node.lineno in positions:
                matched.append(summary)
    if matched:
        finding.setdefault("facts", {})["protocol_observations"] = dict(
            schema="factory.protocol-observations.v1", summaries=deepcopy(matched)
        )
    return finding


def _protocol_demand_summary(path, test, call, state):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse import _protocol_demand_summary as analyze

    return analyze(path, test, call, state)


def _protocol_demand_visit(call, path, scope, summary, state):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse import _protocol_demand_visit as analyze

    return analyze(call, path, scope, summary, state)


def _protocol_demand_target(expression, path, scope, state):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse import _protocol_demand_target as analyze

    return analyze(expression, path, scope, state)


def _protocol_reachable_call(path, test, call, state, parameters=False):
    """Require a direct synchronous call; return its preceding statements."""
    from .context_efficiency import _require

    active = state.get("active_test_nodes")
    has_yield = (
        active[2]
        if active and active[0] is test
        else any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(test))
    )
    _require(
        not isinstance(test, ast.AsyncFunctionDef) and not has_yield,
        "DEFERRED_EXECUTION",
    )
    statements = [s for s in test.body if isinstance(s, ast.Expr) and s.value is call]
    _require(len(statements) == 1, "CALL_NOT_DIRECT_UNSUPPRESSED_STATEMENT")
    _require(
        not test.decorator_list
        or parameters
        and all(
            _protocol_parameter_decorator(d, path, test, state)
            for d in test.decorator_list
        ),
        "TEST_DECORATOR_EFFECTS",
    )
    return test.body[: test.body.index(statements[0])]


def _protocol_parameter_decorator(decorator, path, test, state):
    """Support only literal ordinary parametrization, with an intact pytest API."""
    from .context_efficiency import _leftmost_name, _module_import_binding_origin

    match decorator:
        case ast.Call(
            func=func,
            args=[ast.Constant(value=str()), ast.List() | ast.Tuple() as values],
            keywords=[],
        ):
            record = _protocol_source_record(path, state)
            root = _leftmost_name(func)
            api = "pytest.mark.parametrize"
            origin = _module_import_binding_origin(
                record["tree"], root.id if root else "", api
            )
            return (
                all(
                    isinstance(n, (ast.Constant, ast.List, ast.Tuple, ast.Load))
                    for n in ast.walk(values)
                )
                and origin is not None
                and _protocol_pytest_closed(record, test, state, api)
            )
    return False


def _protocol_pytest_closed(record, test, state, api):
    """Share the import proof only inside this source record. Effects vary by test."""
    from .context_efficiency import (
        _module_has_dynamic_capability_access,
        _module_import_aliases_are_closed,
    )

    tree = record["tree"]
    module_checks = record.setdefault("pytest_closed", {})
    if api not in module_checks:
        module_checks[api] = _module_import_aliases_are_closed(
            tree,
            "pytest",
            state["audit"],
            api=api,
            effect_nodes=_protocol_executed_nodes(tree, None, state),
            nodes=record["nodes"],
            parents=_protocol_parents(record),
        )
    # Keep both scopes together. A test can use an alias imported by its module.
    if not module_checks[api]:
        return False
    test_checks = record.setdefault("pytest_test_closed", {})
    if test not in test_checks:
        test_checks[test] = not _module_has_dynamic_capability_access(
            _protocol_executed_nodes(tree, test, state)
        )
    return test_checks[test]


def _protocol_fresh_list_append(call, scope, chain=()):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse import _protocol_fresh_list_append as analyze

    return analyze(call, scope, chain)


def _protocol_receiver_transfer(function, chain, state, local=None):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse import _protocol_receiver_transfer as analyze

    return analyze(function, chain, state, local)


def _protocol_chain_bindings(chain):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse import _protocol_chain_bindings as analyze

    return analyze(chain)


# --- Cross-process tamper-evident project context cache ---

_NAMESPACES: dict[str, tuple[str, str, str, int, int]] = {
    # namespace: (subdir, file_prefix, schema, max_bytes, max_entries)
    "oracle": (
        "oracle-v1",
        "cf-oracle-",
        "cf.oracle-context-cache-entry.v1",
        8 * 1024 * 1024,
        64,
    ),
    "db": (
        "db-v1",
        "cf-db-",
        "cf.db-context-cache-entry.v1",
        4 * 1024 * 1024,
        64,
    ),
}

_PCC_LOCK = threading.Lock()
_PCC_DISK_DISABLED = False
_PCC_STATS = {"disk_hits": 0, "disk_misses": 0, "disk_stores": 0, "tamper_rejects": 0}
_PCC_SHA64 = re.compile(r"^[0-9a-f]{64}$")
_INITIAL_SINGLETON_IDS: dict[tuple[str, Any], int] = {}
_STOCK_PARSE = ast.parse
_STOCK_PARSE_CODE = getattr(ast.parse, "__code__", None)
_UNTRUSTED_MODULE_PREFIXES = (
    "tests",
    "test_",
    "__main__",
    "unittest.mock",
    "pytest",
    "_pytest",
)


def _is_trusted_module(mod: str | None) -> bool:
    if not mod:
        return True
    return not mod.startswith(_UNTRUSTED_MODULE_PREFIXES)


def mark_ephemeral_key(logical_key: str) -> str:
    """Carry disk exclusion on the key itself, even after memory cache eviction."""
    return "memory-only:" + logical_key


def _persistent_key(logical_key: str) -> bool:
    return (
        isinstance(logical_key, str)
        and bool(logical_key)
        and not logical_key.startswith("memory-only:")
    )


def _canon_sort_key(item: Any) -> str:
    return json.dumps(item, sort_keys=True, separators=(",", ":"))


def _code_fingerprint(
    code: types.CodeType, depth: int, memo: dict[int, tuple[Any, bool]]
) -> list[Any]:
    consts = [_value_fingerprint(c, depth + 1, memo)[0] for c in code.co_consts]
    return [
        "code",
        code.co_name,
        code.co_filename,
        code.co_firstlineno,
        code.co_argcount,
        code.co_kwonlyargcount,
        list(code.co_varnames),
        list(code.co_freevars),
        list(code.co_cellvars),
        list(code.co_names),
        hashlib.sha256(code.co_code).hexdigest(),
        consts,
    ]


def _append_only_cells(code: types.CodeType) -> set[str]:
    """Identify write-only observation lists without overlooking any reads."""
    ops = list(dis.get_instructions(code))
    observed = set()
    read = set()
    for op, following in zip(ops, ops[1:]):
        if op.argval in code.co_freevars and op.opname in (
            "LOAD_DEREF",
            "LOAD_CLOSURE",
        ):
            if (
                following.opname in ("LOAD_METHOD", "LOAD_ATTR")
                and following.argval == "append"
            ):
                observed.add(op.argval)
            else:
                read.add(op.argval)
    return observed - read


def _closure_fingerprint(
    closure: tuple[Any, ...] | None,
    depth: int,
    memo: dict[int, tuple[Any, bool]],
    tag: str,
    code: types.CodeType,
) -> tuple[list[Any], bool]:
    if not closure:
        return [], True
    items: list[Any] = []
    eligible = True
    observers = _append_only_cells(code)
    for idx, cell in enumerate(closure):
        try:
            if code.co_freevars[idx] in observers and type(cell.cell_contents) is list:
                items.append(["append_only", id(cell.cell_contents)])
                eligible = False
                continue
            fp, ok = _value_fingerprint(
                cell.cell_contents, depth + 1, memo, slot=(f"{tag}:cell", idx)
            )
        except ValueError:
            fp, ok = ["empty_cell"], True
        items.append(fp)
        eligible = eligible and ok
    return items, eligible


def _function_fingerprint(
    fn: types.FunctionType, depth: int, memo: dict[int, tuple[Any, bool]]
) -> tuple[list[Any], bool]:
    mod = fn.__module__ or ""
    eligible = _is_trusted_module(mod)
    tag = f"{mod}.{fn.__qualname__}"
    defs = [
        _value_fingerprint(d, depth + 1, memo, slot=(f"{tag}:def", i))
        for i, d in enumerate(fn.__defaults__ or ())
    ]
    kwdefs = [
        (k, _value_fingerprint(v, depth + 1, memo, slot=(f"{tag}:kwdef", k)))
        for k, v in sorted((fn.__kwdefaults__ or {}).items())
    ]
    cells, ok_c = _closure_fingerprint(
        fn.__closure__, depth + 1, memo, tag, fn.__code__
    )
    ok_d = all(ok for _, ok in defs)
    ok_k = all(ok for _, (_, ok) in kwdefs)
    return (
        [
            "fn",
            mod,
            fn.__qualname__,
            _code_fingerprint(fn.__code__, depth + 1, memo),
            [fp for fp, _ in defs],
            [[k, fp] for k, (fp, _) in kwdefs],
            cells,
        ],
        eligible and ok_d and ok_k and ok_c,
    )


def _container_fingerprint(
    value: Any, depth: int, memo: dict[int, tuple[Any, bool]]
) -> tuple[list[Any] | None, bool]:
    if isinstance(value, (tuple, list)):
        parts = [_value_fingerprint(x, depth + 1, memo) for x in value]
        return ["seq", type(value).__name__, [p[0] for p in parts]], all(
            p[1] for p in parts
        )
    if isinstance(value, (set, frozenset)):
        parts = [_value_fingerprint(x, depth + 1, memo) for x in value]
        ordered = sorted((p[0] for p in parts), key=_canon_sort_key)
        return ["set", type(value).__name__, ordered], all(p[1] for p in parts)
    if isinstance(value, (dict, types.MappingProxyType)):
        if value is builtins.__dict__:
            return ["builtins_dict", len(value)], True
        rows = [
            (
                _value_fingerprint(k, depth + 1, memo),
                _value_fingerprint(v, depth + 1, memo),
            )
            for k, v in value.items()
        ]
        pairs = sorted(([kp[0], vp[0]] for kp, vp in rows), key=_canon_sort_key)
        ok = all(kp[1] and vp[1] for kp, vp in rows)
        return ["map", type(value).__name__, pairs], ok
    return None, True


def _callable_or_type_fingerprint(
    value: Any, depth: int, memo: dict[int, tuple[Any, bool]]
) -> tuple[list[Any] | None, bool]:
    if isinstance(value, types.FunctionType):
        return _function_fingerprint(value, depth, memo)
    if isinstance(value, types.CodeType):
        return _code_fingerprint(value, depth, memo), True
    if isinstance(value, types.MethodType):
        fp_f, ok_f = _value_fingerprint(value.__func__, depth + 1, memo)
        fp_s, ok_s = _value_fingerprint(value.__self__, depth + 1, memo)
        return ["method", fp_f, fp_s], ok_f and ok_s
    if isinstance(value, functools.partial):
        fp_f, ok_f = _value_fingerprint(value.func, depth + 1, memo)
        fp_a, ok_a = _value_fingerprint(value.args, depth + 1, memo)
        fp_k, ok_k = _value_fingerprint(value.keywords, depth + 1, memo)
        return ["partial", fp_f, fp_a, fp_k], ok_f and ok_a and ok_k
    if hasattr(value, "__wrapped__") and type(value).__name__ == "_lru_cache_wrapper":
        fp_w, ok_w = _value_fingerprint(value.__wrapped__, depth + 1, memo)
        return ["lru_cache", fp_w], ok_w
    if isinstance(
        value,
        (
            types.BuiltinFunctionType,
            types.BuiltinMethodType,
            types.MethodDescriptorType,
            types.WrapperDescriptorType,
            types.GetSetDescriptorType,
        ),
    ):
        return [
            "builtin",
            type(value).__name__,
            getattr(value, "__module__", None),
            getattr(value, "__qualname__", getattr(value, "__name__", repr(value))),
        ], True
    if isinstance(value, type):
        mod = getattr(value, "__module__", "") or ""
        return ["type", mod, value.__qualname__], _is_trusted_module(mod)
    if (
        isinstance(value, (types.GenericAlias, types.UnionType))
        or type(value).__module__ == "typing"
    ):
        return ["generic", repr(value)], True
    return None, True


def _singleton_fingerprint(slot: tuple[str, Any], value: Any) -> tuple[list[Any], bool]:
    vtype = type(value)
    if not _is_trusted_module(vtype.__module__):
        return ["ephemeral", vtype.__module__, vtype.__qualname__, id(value)], False
    with _PCC_LOCK:
        first = _INITIAL_SINGLETON_IDS.setdefault(slot, id(value))
    if id(value) == first:
        return [
            "singleton",
            slot[0],
            str(slot[1]),
            vtype.__module__,
            vtype.__qualname__,
        ], True
    return ["rebound_singleton", slot[0], str(slot[1]), id(value)], False


def _primitive_fingerprint(value: Any) -> list[Any] | None:
    if value is Ellipsis:
        return ["ellipsis"]
    if value is None or isinstance(value, (bool, int, str)):
        return ["lit", type(value).__name__, value]
    if isinstance(value, float):
        return ["float", repr(value)]
    if isinstance(value, bytes):
        return ["bytes", hashlib.sha256(value).hexdigest()]
    if isinstance(value, PurePath):
        return ["path", type(value).__name__, value.as_posix()]
    if isinstance(value, re.Pattern):
        return ["re", value.pattern, value.flags]
    if isinstance(value, types.ModuleType):
        return ["mod", value.__name__, getattr(value, "__file__", None)]
    return None


def _value_fingerprint(
    value: Any,
    depth: int = 0,
    memo: dict[int, tuple[Any, bool]] | None = None,
    slot: tuple[str, Any] | None = None,
) -> tuple[Any, bool]:
    prim = _primitive_fingerprint(value)
    if prim is not None:
        return prim, True
    if depth >= 5:
        return ["depth_cap", type(value).__qualname__], True
    vid = id(value)
    if memo is not None and slot is None and vid in memo:
        return memo[vid]
    active_memo = memo if memo is not None else {}
    res, ok = _callable_or_type_fingerprint(value, depth, active_memo)
    if res is None:
        res, ok = _container_fingerprint(value, depth, active_memo)
    if res is None:
        if slot is not None:
            return _singleton_fingerprint(slot, value)
        return [
            "ephemeral",
            type(value).__module__,
            type(value).__qualname__,
            vid,
        ], False
    if memo is not None and slot is None:
        memo[vid] = (res, ok)
    return res, ok


def _owner_attr_fingerprint(
    owner_name: str, name: str, value: Any, memo: dict[int, tuple[Any, bool]]
) -> tuple[Any, bool]:
    if name == "__builtins__":
        if value is builtins.__dict__:
            return ["builtins_dict"], True
        fp, _ = _value_fingerprint(value, 1, memo)
        return ["custom_builtins", fp], False
    if name in ("__loader__", "__spec__"):
        return [
            "import_meta",
            type(value).__qualname__,
            getattr(value, "name", None),
            getattr(value, "origin", getattr(value, "path", None)),
        ], True
    if (
        type(value) is object
        or isinstance(value, OrderedDict)
        or type(value).__name__ in ("RLock", "lock", "Lock")
    ):
        return _singleton_fingerprint((owner_name, name), value)
    return _value_fingerprint(value, 0, memo, slot=(owner_name, name))


def stable_oracle_bindings_fingerprint(
    helpers: tuple[Any, ...], owners: tuple[Any, ...]
) -> tuple[str, str, bool]:
    """Compute cross-process deterministic digests that still catch monkeypatches."""
    memo: dict[int, tuple[Any, bool]] = {}
    eligible = True
    helper_fps: list[Any] = []
    # The same helpers occur in many contracts. Encode each object once per call,
    # retaining order and multiplicity without caching mutable state across calls.
    positions: dict[int, int] = {}
    for idx, helper in enumerate(helpers):
        first = positions.setdefault(id(helper), idx)
        if first != idx:
            helper_fps.append(first)
            continue
        fp, ok = _value_fingerprint(helper, 0, memo, slot=("helper", idx))
        helper_fps.append(fp)
        eligible = eligible and ok
    binding_fps: list[Any] = []
    for owner in owners:
        for name, value in sorted(vars(owner).items()):
            fp, ok = _owner_attr_fingerprint(owner.__name__, name, value, memo)
            binding_fps.append([owner.__name__, name, fp])
            eligible = eligible and ok
    h_sha = hashlib.sha256(
        json.dumps(helper_fps, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    b_sha = hashlib.sha256(
        json.dumps(binding_fps, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return h_sha, b_sha, eligible


def _distinct_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("Duplicate field in cache entry")
    return row


def _is_link_or_reparse(path: Path) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    return bool(
        stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0) & 0x400)
    )


_ENGINE_DIGEST_CACHE: str | None = None


def _engine_digest() -> str:
    global _ENGINE_DIGEST_CACHE
    if _ENGINE_DIGEST_CACHE is not None:
        return _ENGINE_DIGEST_CACHE
    pkg_dir = Path(__file__).resolve().parent
    digest = hashlib.sha256(b"cf.project-context-engine.v1\0")
    for source in sorted(pkg_dir.rglob("*.py")):
        digest.update(source.relative_to(pkg_dir).as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(source.read_bytes()).digest())
    _ENGINE_DIGEST_CACHE = digest.hexdigest()
    return _ENGINE_DIGEST_CACHE


def _disk_key(namespace: str, logical_key: str) -> str:
    raw = f"{namespace}\0{_engine_digest()}\0{logical_key}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _namespace_dir(namespace: str, *, create: bool = False) -> Path | None:
    if namespace not in _NAMESPACES:
        return None
    with _PCC_LOCK:
        if _PCC_DISK_DISABLED:
            return None
    base = _static_scan_cache_dir()
    if base is None or _is_link_or_reparse(base):
        return None
    subdir = base / _NAMESPACES[namespace][0]
    if create:
        try:
            base.mkdir(mode=0o700, parents=True, exist_ok=True)
            if _is_link_or_reparse(base):
                return None
            subdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError:
            return None
    if not subdir.is_dir() or _is_link_or_reparse(subdir):
        return None
    return subdir


def _prune_namespace(subdir: Path, prefix: str, max_entries: int) -> None:
    pattern = re.compile(rf"^{re.escape(prefix)}[0-9a-f]{{64}}\.json$")
    try:
        entries = [
            p
            for p in subdir.iterdir()
            if pattern.fullmatch(p.name) and not _is_link_or_reparse(p) and p.is_file()
        ]
    except OSError:
        return
    if len(entries) <= max_entries:
        return
    entries.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
    for old in entries[max_entries:]:
        try:
            old.unlink(missing_ok=True)
        except OSError:
            pass


def project_context_cache_clear(*, disable_disk: bool = False) -> None:
    """Reset cache statistics and optionally disable disk reads/writes for isolation."""
    global _PCC_DISK_DISABLED
    with _PCC_LOCK:
        _PCC_DISK_DISABLED = bool(disable_disk)
        for key in _PCC_STATS:
            _PCC_STATS[key] = 0


def project_context_cache_stats() -> dict[str, Any]:
    """Return bounded disk cache counts and hit/miss/tamper counters."""
    counts: dict[str, int] = {}
    base = _static_scan_cache_dir()
    for ns, (sub, prefix, _schema, _max_b, _max_e) in _NAMESPACES.items():
        n = 0
        if base is not None and not _is_link_or_reparse(base):
            folder = base / sub
            if folder.is_dir() and not _is_link_or_reparse(folder):
                pat = re.compile(rf"^{re.escape(prefix)}[0-9a-f]{{64}}\.json$")
                try:
                    n = sum(
                        1
                        for p in folder.iterdir()
                        if pat.fullmatch(p.name)
                        and not _is_link_or_reparse(p)
                        and p.is_file()
                    )
                except OSError:
                    n = 0
        counts[f"{ns}_disk_entries"] = n
    with _PCC_LOCK:
        snap = dict(_PCC_STATS)
        disabled = _PCC_DISK_DISABLED
    return {
        **counts,
        **snap,
        "disk_disabled": disabled,
        "engine_sha256_prefix": _engine_digest()[:12],
    }


def _read_regular_bounded(entry: Path, max_bytes: int) -> bytes:
    last_err: OSError | None = None
    for attempt in range(4):
        try:
            if _is_link_or_reparse(entry):
                raise ValueError("symlink cache entry")
            info = entry.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
                raise ValueError("invalid size or type")
            with entry.open("rb") as stream:
                raw = stream.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError("oversized entry")
            return raw
        except PermissionError as exc:
            last_err = exc
            if attempt < 3:
                time.sleep(0.002 * (attempt + 1))
                continue
            raise
    assert last_err is not None
    raise last_err


def _atomic_replace(tmp_path: Path, dest: Path) -> None:
    for attempt in range(4):
        try:
            os.replace(tmp_path, dest)
            return
        except PermissionError:
            if attempt < 3:
                time.sleep(0.002 * (attempt + 1))
                continue
            raise


def _context_auth_tag(dkey: str, encoded: bytes) -> str:
    """Authenticate both the request identity and result outside the shared cache."""
    key = _scan_auth_key(Path.cwd().resolve())
    if key is None:
        raise ValueError("No trusted context cache key")
    message = b"factory.project-context.v2\0" + dkey.encode("ascii") + encoded
    return hmac.digest(key, message, "sha256").hex()


def _verified_context_payload(doc, schema, dkey, logical_key):
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != schema
        or doc.get("key") != dkey
        or doc.get("logical_key") != logical_key
        or not isinstance(doc.get("payload"), dict)
        or not _PCC_SHA64.fullmatch(str(doc.get("payload_sha256", "")))
    ):
        raise ValueError("invalid envelope")
    payload = doc["payload"]
    encoded = canonical_ascii_json_compat_bytes(payload)
    if hashlib.sha256(encoded).hexdigest() != doc[
        "payload_sha256"
    ] or not hmac.compare_digest(
        _context_auth_tag(dkey, encoded), doc.get("auth_tag", "")
    ):
        raise ValueError("context cache authentication failed")
    return payload


def read_disk_cache(namespace: str, logical_key: str) -> dict[str, Any] | None:
    """Read and cryptographically verify one cached payload; fail closed to None."""
    if not _persistent_key(logical_key):
        return None
    subdir = _namespace_dir(namespace, create=False)
    if subdir is None:
        return None
    _sub, prefix, schema, max_bytes, _max_entries = _NAMESPACES[namespace]
    dkey = _disk_key(namespace, logical_key)
    entry = subdir / f"{prefix}{dkey}.json"
    if not entry.exists():
        with _PCC_LOCK:
            _PCC_STATS["disk_misses"] += 1
        return None
    try:
        raw = _read_regular_bounded(entry, max_bytes)
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_distinct_fields)
        payload = _verified_context_payload(doc, schema, dkey, logical_key)
        with _PCC_LOCK:
            _PCC_STATS["disk_hits"] += 1
        return payload
    except (OSError, UnicodeError, ValueError, TypeError, RuntimeError):
        with _PCC_LOCK:
            _PCC_STATS["disk_misses"] += 1
            _PCC_STATS["tamper_rejects"] += 1
        return None


def write_disk_cache(namespace: str, logical_key: str, payload: dict[str, Any]) -> bool:
    """Atomically persist one canonical, SHA-256-sealed payload under the cache dir."""
    if not _persistent_key(logical_key) or not isinstance(payload, dict):
        return False
    subdir = _namespace_dir(namespace, create=True)
    if subdir is None:
        return False
    _sub, prefix, schema, max_bytes, max_entries = _NAMESPACES[namespace]
    dkey = _disk_key(namespace, logical_key)
    try:
        payload_bytes = canonical_ascii_json_compat_bytes(payload)
        entry = {
            "schema": schema,
            "key": dkey,
            "logical_key": logical_key,
            "payload_sha256": hashlib.sha256(payload_bytes).hexdigest(),
            "auth_tag": _context_auth_tag(dkey, payload_bytes),
            "payload": payload,
        }
        raw = canonical_ascii_json_compat_bytes(entry)
        if len(raw) > max_bytes:
            return False
        dest = subdir / f"{prefix}{dkey}.json"
        if _is_link_or_reparse(dest):
            return False
        tmp_path = subdir / f".{prefix}{os.urandom(12).hex()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(tmp_path, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
            _atomic_replace(tmp_path, dest)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        _prune_namespace(subdir, prefix, max_entries)
        with _PCC_LOCK:
            _PCC_STATS["disk_stores"] += 1
        return True
    except (OSError, TypeError, ValueError, RuntimeError):
        return False


def decode_oracle_cache_document(
    document: dict[str, Any], decode_context: Any, decode_structural: Any
) -> tuple[dict[Path, Any], list[Any]]:
    """Decode one verified oracle context cache payload into live structures."""
    contexts = {}
    field = "mock_provider_capability_paths"
    for item in document["contexts"]:
        if field in document:
            if field in item or not isinstance(document[field], list):
                raise ValueError("Invalid shared provider paths")
            item = {**item, field: document[field]}
        contexts[Path(item["path"])] = decode_context(item, decode_structural)
    return contexts, document["edges"]


def encode_oracle_cache_document(
    contexts: dict[Path, Any],
    edges: list[Any],
    encode_context: Any,
    encode_structural: Any,
) -> tuple[dict[str, Any], str]:
    """Encode oracle contexts and edges into canonical dict and JSON string."""
    rows = [
        encode_context(path, context, encode_structural)
        for path, context in sorted(contexts.items(), key=lambda item: str(item[0]))
    ]
    document = {"contexts": rows, "edges": edges}
    # bind_provider_inventory gives every module the same workspace list.
    # Keep it once, without modifying the caller's records or combining distinct lists.
    field = "mock_provider_capability_paths"
    shared = rows[0].get(field) if len(rows) > 1 else None
    if isinstance(shared, list) and all(row.get(field) is shared for row in rows):
        document[field] = shared
        document["contexts"] = [
            {k: v for k, v in row.items() if k != field} for row in rows
        ]
    return document, json.dumps(document, sort_keys=True, separators=(",", ":"))


def disk_runtime_clean(mem_cache: Any, expected_mem_cache: Any) -> bool:
    """Skip cross-process disk cache when tests monkeypatch cache dicts or ast.parse."""
    if mem_cache is not expected_mem_cache:
        return False
    return (
        ast.parse is _STOCK_PARSE
        and _STOCK_PARSE_CODE is not None
        and getattr(ast.parse, "__code__", None) is _STOCK_PARSE_CODE
        and not hasattr(ast.parse, "__wrapped__")
        and getattr(ast.parse, "__module__", None) == "ast"
        and getattr(ast.parse, "__name__", None) == "parse"
    )


def read_oracle_disk_document(
    key: str, mem_cache: Any, expected_mem_cache: Any
) -> tuple[dict[str, Any], str] | None:
    """Read verified oracle cache document if runtime is clean, returning (doc, json)."""
    if not disk_runtime_clean(mem_cache, expected_mem_cache):
        return None
    doc = read_disk_cache("oracle", key)
    if doc is None:
        return None
    return doc, json.dumps(doc, sort_keys=True, separators=(",", ":"))


def oracle_cache_fetch_mem(
    cache: OrderedDict[str, tuple[Any, int, float]],
    total_bytes: int,
    key: str,
    ttl_seconds: float,
    now: float,
) -> tuple[Any | None, int]:
    """Pop expired or return live oracle memory cache entry, updating byte count."""
    cached = cache.get(key)
    if cached is None:
        return None, total_bytes
    payload, size, created = cached
    if now - created > ttl_seconds:
        cache.pop(key, None)
        return None, total_bytes - size
    cache.move_to_end(key)
    return payload, total_bytes


def oracle_cache_decode_payload(
    key: str,
    payload: Any | None,
    mem_cache: Any,
    expected_mem_cache: Any,
    validate_native: Any,
    store_mem: Any,
    decode_context: Any,
    decode_structural: Any,
) -> tuple[dict[Path, Any], list[Any]]:
    """Verify native memory payload or load verified disk document and decode."""
    if payload is None:
        hit = read_oracle_disk_document(key, mem_cache, expected_mem_cache)
        if hit is None:
            raise KeyError("miss")
        document, raw_json = hit
        store_mem(key, raw_json)
    elif not validate_native(payload, key):
        raise ValueError("oracle cache payload is not native or current")
    else:
        document = json.loads(payload)
    return decode_oracle_cache_document(document, decode_context, decode_structural)


def oracle_cache_store_module(
    mod: Any, key: str, encoded: str, now: float | None = None
) -> None:
    """Insert one native oracle payload into review_audits bounded memory cache."""
    payload = mod.integrity.NativeOraclePayload(encoded, key)
    size = len(payload.encode("utf-8")) + len(key) + 32
    ts = time.monotonic() if now is None else now
    with mod._ORACLE_CONTEXT_CACHE_LOCK:
        mod._ORACLE_CONTEXT_CACHE_BYTES = evict_oracle_mem_cache(
            mod._ORACLE_CONTEXT_CACHE,
            mod._ORACLE_CONTEXT_CACHE_BYTES,
            key,
            payload,
            size,
            mod.MAX_ORACLE_CONTEXT_CACHE_ENTRIES,
            mod.MAX_ORACLE_CONTEXT_CACHE_BYTES,
            ts,
        )


def oracle_cache_read_module(
    mod: Any, key: str, now: float, decode_context: Any, decode_structural: Any
) -> tuple[dict[Path, Any], list[Any]] | None:
    """Read and verify oracle context from memory or cross-process disk cache."""
    with mod._ORACLE_CONTEXT_CACHE_LOCK:
        payload, mod._ORACLE_CONTEXT_CACHE_BYTES = oracle_cache_fetch_mem(
            mod._ORACLE_CONTEXT_CACHE,
            mod._ORACLE_CONTEXT_CACHE_BYTES,
            key,
            mod.ORACLE_CONTEXT_CACHE_TTL_SECONDS,
            now,
        )
    try:
        result = oracle_cache_decode_payload(
            key,
            payload,
            mod._ORACLE_CONTEXT_CACHE,
            mod._ORACLE_CONTEXT_CACHE_ORIGINAL,
            mod.integrity.NativeOraclePayload.valid,
            lambda k, raw: oracle_cache_store_module(mod, k, raw, now),
            decode_context,
            decode_structural,
        )
        with mod._ORACLE_CONTEXT_CACHE_LOCK:
            mod._ORACLE_CONTEXT_CACHE_HITS += 1
        return result
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        with mod._ORACLE_CONTEXT_CACHE_LOCK:
            removed = mod._ORACLE_CONTEXT_CACHE.pop(key, None)
            mod._ORACLE_CONTEXT_CACHE_BYTES -= removed[1] if removed is not None else 0
            mod._ORACLE_CONTEXT_CACHE_MISSES += 1
        return None


def oracle_cache_write_module(
    mod: Any,
    key: str,
    contexts: dict[Path, Any],
    edges: list[Any],
    now: float,
    encode_context: Any,
    encode_structural: Any,
    capture: Path | None = None,
) -> None:
    """Encode, persist to disk if runtime is clean, and store in memory cache."""
    if capture is not None:
        contexts = {path.relative_to(capture): row for path, row in contexts.items()}
    encoded = write_oracle_disk_document(
        key,
        contexts,
        edges,
        encode_context,
        encode_structural,
        mod._ORACLE_CONTEXT_CACHE,
        mod._ORACLE_CONTEXT_CACHE_ORIGINAL,
        capture,
    )
    if encoded is not None:
        oracle_cache_store_module(mod, key, encoded, now)


def evict_oracle_mem_cache(
    cache: OrderedDict[str, tuple[Any, int, float]],
    total_bytes: int,
    key: str,
    payload: Any,
    size: int,
    max_entries: int,
    max_bytes: int,
    now: float,
) -> int:
    """Insert one oracle payload into bounded LRU memory cache, returning new byte total."""
    if size > max_bytes:
        return total_bytes
    prev = cache.pop(key, None)
    if prev is not None:
        total_bytes -= prev[1]
    cache[key] = (payload, size, now)
    total_bytes += size
    while len(cache) > max_entries or total_bytes > max_bytes:
        total_bytes -= cache.popitem(last=False)[1][1]
    return total_bytes


def write_oracle_disk_document(
    key: str,
    contexts: dict[Path, Any],
    edges: list[Any],
    encode_context: Any,
    encode_structural: Any,
    mem_cache: Any,
    expected_mem_cache: Any,
    capture: Path | None = None,
) -> str | None:
    """Encode oracle cache document, persist to disk if runtime is clean, return JSON."""
    document, encoded = encode_oracle_cache_document(
        contexts, edges, encode_context, encode_structural
    )
    # A nested absolute path could point at a deleted previous capture.
    if capture is not None and capture.name in encoded:
        return None
    if disk_runtime_clean(mem_cache, expected_mem_cache):
        write_disk_cache("oracle", key, document)
    return encoded


def write_db_disk_cache_bytes(
    logical_key: str,
    serialized: bytes,
    *,
    mem_cache: Any = None,
    expected_mem_cache: Any = None,
) -> bool:
    """Safely decode JSON bytes and persist a DB context entry if runtime is unpatched."""
    if not disk_runtime_clean(mem_cache, expected_mem_cache):
        return False
    if not isinstance(serialized, (bytes, bytearray)) or len(serialized) > 4_000_000:
        return False
    try:
        doc = json.loads(serialized.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        return False
    if not isinstance(doc, dict):
        return False
    return write_disk_cache("db", logical_key, doc)
