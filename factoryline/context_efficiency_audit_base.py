"""Lower-layer helpers re-exported by the ``context_efficiency``, ``context_protocol_audit`` analyzers."""

from __future__ import annotations

from .late_binding_audit_base import _late_module
import ast
import hashlib
import re
from .type_intent_provider_provenance import (
    _module_import_alias_candidates as _module_import_alias_candidates,
    _module_path_controls_target as _module_path_controls_target,
    _module_has_dynamic_capability_access as _module_has_dynamic_capability_access,
    _capability_reflection_names as _capability_reflection_names,
)
from itertools import combinations
import os
import stat
import sys
from pathlib import Path
from statistics import median
from typing import Any, NoReturn
from .ops_telemetry import _measured_source_read
from .runtime_audit_common import canonical_bytes
from .type_intent_provider_provenance import (
    provider_cache_fields as provider_cache_fields,
)
from . import PrefixedCodedError


_PROTOCOL_EXTERNAL_BINDINGS = frozenset(
    "abc abc.ABC abc.ABCMeta contextlib contextlib.suppress typing typing.TYPE_CHECKING sys sys.version_info".split()
)


def _protocol_source_record(path, state):
    """Reuse producer trees and the established import resolver without another parser."""
    from .context_efficiency_audit_base import (
        _ast_parent_map,
        _bounded_ast_nodes,
        _is_sha256,
        _require,
    )

    if path in state["records"]:
        return state["records"][path]
    tree = state["snapshots"].get(path)
    _require(isinstance(tree, ast.Module), "SOURCE_UNAVAILABLE")
    nodes = _bounded_ast_nodes(tree)
    _require(not (nodes is None or len(nodes) > state["limit"]), "AST_NODE_LIMIT")
    source_sha = getattr(tree, "_oracle_source_sha256", None)
    _require(_is_sha256(source_sha), "SOURCE_IDENTITY_MISSING")
    expected = state["hashes"]
    if (
        expected is not None
        and expected.get(path, expected.get(path.relative_to(state["root"]).as_posix()))
        != source_sha
    ):
        raise ValueError("SOURCE_IDENTITY_DRIFT")
    record = {
        "tree": tree,
        "nodes": nodes,
        "parents": _ast_parent_map(nodes),
        "sha256": source_sha,
        "imports": state["import_resolver"](
            state["root"], path, tree, state["eligible"]
        ),
    }
    state["records"][path] = record
    return record


def _protocol_dependency(path, node, role, state):
    record = _protocol_source_record(path, state)
    return {
        "source": path.relative_to(state["root"]).as_posix(),
        "sha256": record["sha256"],
        "ast_sha256": hashlib.sha256(
            ast.dump(node, include_attributes=True).encode()
        ).hexdigest(),
        "symbol": getattr(node, "name", "<module>"),
        "line": getattr(node, "lineno", 1),
        "end_line": getattr(node, "end_lineno", None),
        "role": role,
    }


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
    from .context_efficiency_audit_base import _require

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
    from .context_efficiency_audit_base import _require

    if (path, name) in visited or len(visited) >= 16:
        raise ValueError("IMPORT_REFERENCE_CYCLE_OR_DEPTH_LIMIT")
    visited = (*visited, (path, name))
    audit = state["audit"]
    record = _protocol_source_record(path, state)
    local = _protocol_local_class(name, scope, state)
    if local is not None:
        return path, local
    bound = [n for n in record["tree"].body if name in audit._bound_names(n)]
    if not bound and name == "object":
        return "builtins.object"
    if len(bound) != 1 or isinstance(bound[0], ast.If):
        bound = [_protocol_active_binding(name, path, state)]
    if isinstance(bound[0], (ast.ClassDef, ast.FunctionDef)):
        return path, bound[0]
    resolved = audit._module_security_aliases(record["tree"]).get(name)
    if resolved in _PROTOCOL_EXTERNAL_BINDINGS:
        return resolved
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
    from .context_efficiency_audit_base import _require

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
        parent = _protocol_source_record(path, state)["parents"].get(id(cls))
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
    from .context_efficiency_audit_base import (
        _require,
        _scope_has_reflective_capability_access,
    )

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


def _protocol_class_bound_names(node):
    from . import import_context_audit_base as audit

    return audit._bound_names(node)


def _protocol_executed_nodes(tree, test, state):
    """Walk definition-time effects and this test, excluding deferred bodies."""
    pending, nodes = [*tree.body, *(test.body if test is not None else ())], []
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
    from .type_intent_provider_provenance import _module_has_dynamic_capability_access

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
    parents = record["parents"]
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
    from .context_efficiency_audit_base import _ast_parent_map, _require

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
    aliases = audit._module_security_aliases(record["tree"])
    for node in nodes:
        if (
            isinstance(node, (ast.Name, ast.Attribute))
            and audit._resolved_ast_name(node, aliases) == "builtins.repr"
        ):
            parent = record["parents"].get(id(node))
            if not isinstance(parent, ast.Call) or parent.func is not node:
                raise ValueError("BUILTIN_REPR_MUTATED_OR_ESCAPED")


def _protocol_builtin_unshadowed(path, test, state, name="repr"):
    from .context_efficiency_audit_base import _scope_has_reflective_capability_access

    audit = state["audit"]
    if audit._scope_binds_name(test, name) or name in audit._scope_parameters(test):
        raise ValueError("BUILTIN_SHADOWED")
    record = _protocol_source_record(path, state)
    if any(name in audit._bound_names(s) for s in record["tree"].body):
        raise ValueError("BUILTIN_SHADOWED")
    active = state.get("active_test_nodes")
    nodes = active[1] if active and active[0] is test else list(ast.walk(test))
    if _scope_has_reflective_capability_access(nodes):
        raise ValueError("REFLECTIVE_TEST_EFFECTS")


def _protocol_local_class(name, scope, state):
    from .context_efficiency_audit_base import _require

    if scope is None:
        return None
    audit = state["audit"]
    local = [n for n in scope.body if isinstance(n, ast.ClassDef) and n.name == name]
    bound = [n for n in scope.body if name in audit._bound_names(n)]
    _require(name not in audit._scope_parameters(scope), "CONSTRUCTOR_PARAMETER_SHADOW")
    if not bound:
        return None
    if len(bound) == len(local) == 1:
        return local[0]
    raise ValueError("CONSTRUCTOR_LOCAL_REBINDING")


def _protocol_constructor_bindings_closed(
    path, cls, targets, paths, state, functions=()
):
    from .context_efficiency_audit_base import _scope_has_reflective_capability_access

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
    from .context_efficiency_audit_base import _leftmost_name

    audit = state["audit"]
    module = _protocol_source_record(path, state)["tree"]
    if isinstance(call.func, ast.Name) and call.func.id == "super":
        if (
            "super" in audit._scope_parameters(scope)
            or audit._scope_binds_name(scope, "super")
            or any("super" in audit._bound_names(n) for n in module.body)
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


def _protocol_active_binding(name, path, state):
    from .context_efficiency_audit_base import _require

    record = _protocol_source_record(path, state)
    pending, matches = list(record["tree"].body), []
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
    aliases = audit._module_security_aliases(record["tree"])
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
    from .context_efficiency_audit_base import _async_runner_docstring, _require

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
            aliases = state["audit"]._module_security_aliases(record["tree"])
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
                or any(
                    arg.id in _protocol_class_bound_names(n)
                    for n in record["tree"].body
                )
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


def _protocol_demand_visit(call, path, scope, summary, state):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse_audit_base import _protocol_demand_visit as analyze

    return analyze(call, path, scope, summary, state)


def _protocol_demand_target(expression, path, scope, state):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse_audit_base import _protocol_demand_target as analyze

    return analyze(expression, path, scope, state)


def _protocol_reachable_call(path, test, call, state, parameters=False):
    """Require a direct synchronous call; return its preceding statements."""
    from .context_efficiency_audit_base import _require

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
    from .context_efficiency_audit_base import (
        _leftmost_name,
        _module_import_binding_origin,
    )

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
    from .type_intent_provider_provenance import _module_has_dynamic_capability_access
    from .context_efficiency_audit_base import _module_import_aliases_are_closed

    tree = record["tree"]
    if "pytest_closed" not in record:
        record["pytest_closed"] = _module_import_aliases_are_closed(
            tree,
            "pytest",
            state["audit"],
            api=api,
            effect_nodes=_protocol_executed_nodes(tree, None, state),
        )
    # Keep both scopes together. A test can use an alias imported by its module.
    return record["pytest_closed"] and not _module_has_dynamic_capability_access(
        _protocol_executed_nodes(tree, test, state)
    )


def _protocol_fresh_list_append(call, scope, chain=()):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse_audit_base import _protocol_fresh_list_append as analyze

    return analyze(call, scope, chain)


def _protocol_receiver_transfer(function, chain, state, local=None):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse_audit_base import _protocol_receiver_transfer as analyze

    return analyze(function, chain, state, local)


def _protocol_chain_bindings(chain):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse_audit_base import _protocol_chain_bindings as analyze

    return analyze(chain)


def _expected_exception_else_failure(node, aliases):
    """Recognize a specific expected exception with a failure when absent."""
    audit = _late_module("review_audits")

    return any(
        isinstance(parent, ast.Try)
        and child in parent.orelse
        and parent.handlers
        and all(
            handler.type is not None
            and not audit._exception_type_catches_assertion(
                handler.type, handler, aliases
            )
            for handler in parent.handlers
        )
        and not _try_body_has_unmediated_raise(
            parent, getattr(node, "_oracle_scope", None), aliases, audit
        )
        and any(
            isinstance(call, ast.Call)
            and not any(
                isinstance(ancestor, ast.Raise)
                for ancestor, _ in getattr(call, "_oracle_ancestors", ())
            )
            for statement in parent.body
            for call in audit._body_nodes(statement)
        )
        and not any(
            audit._finally_suppresses_exception(statement)
            for statement in parent.finalbody
        )
        for parent, child in getattr(node, "_oracle_ancestors", ())
    )


def _try_body_has_unmediated_raise(parent, scope, aliases, audit):
    """Reject test-owned raises unless a context-managed iteration mediates them."""
    module = getattr(scope, "_oracle_module", None)
    return any(
        isinstance(child, ast.Raise)
        and not _raise_is_iteration_mediated(child, scope, module, aliases, audit)
        for statement in parent.body
        for child in audit._body_nodes(statement)
    )


def _raise_is_iteration_mediated(node, scope, module, aliases, audit):
    """Recognize a raise inside an imported retry iterator's attempt context."""
    ancestors = getattr(node, "_oracle_ancestors", ())
    for index, (parent, _child) in enumerate(ancestors):
        if not isinstance(
            parent, (ast.For, ast.AsyncFor)
        ) or not _retry_factory_is_imported(parent.iter, scope, module, aliases, audit):
            continue
        target = parent.target
        if not isinstance(target, ast.Name) or not isinstance(target.ctx, ast.Store):
            continue
        for context, _context_child in ancestors[index + 1 :]:
            if not isinstance(context, (ast.With, ast.AsyncWith)):
                continue
            for item in context.items:
                use = item.context_expr
                if (
                    isinstance(use, ast.Name)
                    and use.id == target.id
                    and isinstance(use.ctx, ast.Load)
                    and _closed_capability_use_proof(
                        scope,
                        target.id,
                        target,
                        [target, use],
                        audit=audit,
                    )
                ):
                    return True
    return False


def _retry_factory_is_imported(expression, scope, module, aliases, audit):
    """Require an intact Tenacity retry factory import for attempt mediation."""
    if not isinstance(expression, ast.Call):
        return False
    api = audit._normalized_call_name(expression, aliases)
    if api not in {
        "tenacity.AsyncRetrying",
        "tenacity.Retrying",
        "tenacity.asyncio.AsyncRetrying",
    }:
        return False
    root = _leftmost_name(expression.func)
    head = root.id if root is not None else ""
    origin = _module_import_binding_origin(module, head, api)
    capability_module = _module_import_origin_module_path(
        module, origin[0] if origin is not None else None, api
    )
    capability_module = capability_module or api.rpartition(".")[0]
    return (
        origin is not None
        and isinstance(module, ast.Module)
        and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
        and head not in audit._scope_parameters(scope)
        and not audit._scope_binds_name(scope, head)
        and not audit._module_has_rebinding(module, head, origin[1])
        and not audit._click_receiver_mutated(scope, head)
        and not audit._click_receiver_mutated(module, head)
        and _module_import_aliases_are_closed(module, capability_module, audit, api=api)
        and _closed_capability_use_proof(
            scope, head, origin[0], [root], origin_scope=module, audit=audit
        )
    )


def _leftmost_name(node):
    """Return the root Name in a dotted expression, if one exists."""
    while isinstance(node, ast.Attribute):
        node = node.value
    return node if isinstance(node, ast.Name) else None


def _module_import_binding_origin(module, binding, api):
    """Return one imported origin using the shared API binding enumeration."""
    if not isinstance(module, ast.Module) or not binding or not isinstance(api, str):
        return None
    candidates = [
        (item, statement)
        for statement in module.body
        for local, _path, item in (
            _module_import_alias_candidates(statement, api, api) or ()
        )
        if local == binding
    ]
    return candidates[0] if len(candidates) == 1 else None


def _module_import_origin_module_path(module, origin, api):
    """Reuse import candidates to resolve the module exposing this exact API."""
    if not isinstance(module, ast.Module) or origin is None or not isinstance(api, str):
        return None
    return next(
        (
            path
            for statement in module.body
            for _local, path, item in (
                _module_import_alias_candidates(statement, api, api) or ()
            )
            if item is origin and api.startswith(path + ".")
        ),
        None,
    )


def _module_import_aliases_are_closed(
    module, target_module, audit, *, api=None, effect_nodes=None
):
    """Fail closed on equivalent imported modules that can mutate this API."""
    if not isinstance(module, ast.Module) or not isinstance(target_module, str):
        return False
    nodes = _bounded_ast_nodes(module)
    if nodes is None:
        return False
    parents = _ast_parent_map(nodes)
    candidates = []
    for statement in nodes:
        bindings = _module_import_alias_candidates(statement, target_module, api)
        if bindings is None:
            return False
        candidates.extend(
            (statement, binding, imported_path, origin)
            for binding, imported_path, origin in bindings
        )
    return (
        bool(candidates)
        and not _module_has_dynamic_capability_access(
            nodes if effect_nodes is None else effect_nodes
        )
        and all(
            _module_import_alias_is_closed(
                module, candidate, target_module, parents, audit, api
            )
            for candidate in candidates
        )
    )


def _ast_parent_map(nodes):
    """Build a bounded child-to-parent index for one AST walk."""
    parents = {}
    for parent in nodes:
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent
    return parents


def _module_import_alias_is_closed(
    module, candidate, target_module, parents, audit, api=None
):
    """Validate one equivalent module import and every use in its scope."""
    statement, binding, imported_path, _origin = candidate
    scope = _module_import_lexical_scope(statement, parents, module)
    if scope is None or _module_import_binding_reassigned(
        scope, statement, binding, audit
    ):
        return False
    if (
        api is not None
        and imported_path == api
        and not _module_path_controls_target(imported_path, target_module)
    ):
        return _module_api_alias_uses_are_closed(
            scope, binding, api, module, parents, audit
        )
    return _module_alias_uses_are_closed(
        scope, binding, imported_path, target_module, parents, api, module, audit
    )


def _module_import_lexical_scope(statement, parents, module):
    """Find the nearest scope owning one import statement."""
    current = statement
    while current is not module:
        if isinstance(
            current,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        ):
            return current
        current = parents.get(id(current))
        if current is None:
            return None
    return module


def _module_import_binding_reassigned(scope, origin_statement, binding, audit):
    """Reject rebinding or a second import of the same local alias."""
    if isinstance(
        scope, (ast.FunctionDef, ast.AsyncFunctionDef)
    ) and binding in audit._scope_parameters(scope):
        return True
    return any(
        statement is not origin_statement and binding in audit._bound_names(statement)
        for statement in getattr(scope, "body", ())
    )


def _module_alias_uses_are_closed(
    scope,
    binding,
    imported_path,
    target_module,
    parents,
    api=None,
    module=None,
    audit=None,
):
    """Allow only read-only dotted API access through a module import alias."""
    reflective_attributes = {
        "__class__",
        "__dict__",
        "__delattr__",
        "__getattribute__",
        "__setattr__",
        "__subclasses__",
    }
    nodes = _bounded_ast_nodes(scope)
    if nodes is None:
        return False
    occurrences = [
        node for node in nodes if isinstance(node, ast.Name) and node.id == binding
    ]
    for occurrence in occurrences:
        if not isinstance(occurrence.ctx, ast.Load):
            return False
        current = occurrence
        current_path = imported_path
        parent = parents.get(id(current))
        if _module_path_controls_target(current_path, target_module) and not (
            isinstance(parent, ast.Attribute) and parent.value is current
        ):
            return False
        while isinstance(parent, ast.Attribute) and parent.value is current:
            if (
                not isinstance(parent.ctx, ast.Load)
                or parent.attr in reflective_attributes
            ):
                return False
            current_path = f"{current_path}.{parent.attr}"
            current = parent
            parent = parents.get(id(current))
            if (
                api is not None
                and current_path == api
                and not _module_api_use_is_closed(
                    current, parent, parents, module, audit
                )
            ):
                return False
            if _module_path_controls_target(current_path, target_module) and not (
                isinstance(parent, ast.Attribute) and parent.value is current
            ):
                return False
    return True


def _module_api_alias_uses_are_closed(scope, binding, api, module, parents, audit):
    """Permit imported API objects only as direct calls or fixture alternatives."""
    nodes = _bounded_ast_nodes(scope)
    if nodes is None:
        return False
    return all(
        _module_api_use_is_closed(
            occurrence, parents.get(id(occurrence)), parents, module, audit
        )
        for occurrence in nodes
        if isinstance(occurrence, ast.Name) and occurrence.id == binding
    )


def _module_api_use_is_closed(node, parent, parents, module, audit):
    """Require a callable API reference to be invoked or consumed by a fixture."""
    return bool(
        isinstance(node, (ast.Name, ast.Attribute))
        and isinstance(parent, ast.Call)
        and parent.func is node
        or _module_api_use_is_fixture_parameter(node, parents, module, audit)
    )


def _module_api_use_is_fixture_parameter(node, parents, module, audit):
    """Allow an API value only in a recognized pytest fixture parameter list."""
    current = node
    function = None
    while current is not module:
        current = parents.get(id(current))
        if current is None:
            return False
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = current
            break
    if function is None or len(function.decorator_list) != 1:
        return False
    aliases = audit._scope_security_aliases(
        audit._module_security_aliases(module), module
    )
    parameters = _async_runner_fixture_consumer_shape(function, module, aliases, audit)
    return parameters is not None and any(node is item for item in parameters.elts)


def _closed_capability_use_proof(
    scope,
    binding,
    origin,
    uses,
    *,
    origin_scope=None,
    audit=None,
    source=None,
    source_sha256=None,
    api=None,
):
    """Prove a bounded binding has one source origin and only exact named uses."""
    origin_scope = scope if origin_scope is None else origin_scope
    if not isinstance(scope, ast.AST) or not isinstance(origin_scope, ast.AST):
        return None
    scope_nodes = _bounded_ast_nodes(scope)
    if scope_nodes is None:
        return None
    origin_nodes = (
        scope_nodes if origin_scope is scope else _bounded_ast_nodes(origin_scope)
    )
    if origin_nodes is None or origin not in origin_nodes:
        return None
    if not _capability_uses_match(scope_nodes, binding, uses):
        return None
    if _scope_has_reflective_capability_access(scope_nodes):
        return None
    origin_position = _ast_position(origin)
    use_positions = sorted(
        (_ast_position(item) for item in uses),
        key=lambda position: (position["line"], position["column"]),
    )
    proof = {
        "status": "CLOSED",
        "binding": binding,
        "origin": origin_position,
        "uses": use_positions,
    }
    if api is not None:
        proof["api"] = api
    if source is not None:
        proof["source"] = source
    if source_sha256 is not None:
        if not _is_sha256(source_sha256):
            return None
        proof["sha256"] = source_sha256
    return proof


def _bounded_ast_nodes(scope):
    """Walk an AST only up to the shared proof node limit."""
    nodes = []
    for node in ast.walk(scope):
        if len(nodes) >= MAX_AST_NODES:
            return None
        nodes.append(node)
    return nodes


def _capability_uses_match(scope_nodes, binding, uses):
    """Match every binding occurrence to the exact source-origin uses."""
    if not isinstance(binding, str) or not binding or not uses:
        return False
    if any(
        not isinstance(use, ast.Name)
        or use.id != binding
        or use not in scope_nodes
        or not isinstance(use.ctx, (ast.Load, ast.Store))
        for use in uses
    ):
        return False
    occurrences = [
        item
        for item in scope_nodes
        if isinstance(item, ast.Name) and item.id == binding
    ]
    return len(occurrences) == len(uses) and {id(item) for item in occurrences} == {
        id(item) for item in uses
    }


def _ast_position(node):
    """Serialize a stable source coordinate for a static capability witness."""
    return {
        "line": int(getattr(node, "lineno", 0)),
        "column": int(getattr(node, "col_offset", 0)),
    }


def _scope_has_reflective_capability_access(nodes):
    """Fail closed on reflective or dynamic binding access within the proof scope."""
    reflective_modules = {"builtins", "importlib", "inspect", "runpy", "sys"}
    reflective_names = _capability_reflection_names() | {"compile"}
    reflective_attributes = {
        "__code__",
        "__closure__",
        "__delattr__",
        "__globals__",
        "__setattr__",
        "__import__",
        "compile",
        "delattr",
        "eval",
        "exec",
        "getattr",
        "import_module",
        "setattr",
    }
    return any(
        isinstance(node, ast.Name)
        and node.id in reflective_names | {"builtins", "importlib", "sys"}
        or isinstance(node, ast.alias)
        and node.name in reflective_names | {"builtins", "importlib", "runpy", "sys"}
        or isinstance(node, ast.ImportFrom)
        and (
            node.module in reflective_modules
            or any(
                item.name == "*" or item.name in reflective_names for item in node.names
            )
        )
        or isinstance(node, ast.Import)
        and any(item.name.split(".", 1)[0] in reflective_modules for item in node.names)
        or isinstance(node, ast.Attribute)
        and node.attr in reflective_attributes
        or isinstance(node, ast.Attribute)
        and node.attr == "modules"
        for node in nodes
    )


_ASYNC_RUNNER_MAX_FIXTURES = 16


def _async_runner_fixture_decorator(function, tree, aliases, audit):
    """Recognize only a directly imported pytest fixture decorator."""
    return any(
        audit._resolved_ast_name(value, aliases) == "pytest.fixture"
        and len(imports := _async_runner_fixture_imports(tree, value)) == 1
        and not audit._module_has_rebinding(
            tree, _async_runner_fixture_import_name(imports[0], value), imports[0]
        )
        for item in function.decorator_list
        for value in [item.func if isinstance(item, ast.Call) else item]
    )


def _async_runner_fixture_imports(tree, value):
    """Reuse exact imported origins for pytest module/fixture bindings."""
    root = _async_runner_fixture_import_name(None, value)
    return [
        statement
        for statement in tree.body
        if root
        and any(
            local == root and path in {"pytest", "pytest.fixture"}
            for local, path, _item in (
                _module_import_alias_candidates(statement, "pytest", "pytest.fixture")
                or ()
            )
        )
    ]


def _async_runner_fixture_import_name(statement, value):
    """Return the root name of a supported pytest fixture expression."""
    if isinstance(value, ast.Name):
        return value.id
    return getattr(value.value, "id", "") if isinstance(value, ast.Attribute) else ""


def _async_runner_fixture_consumer_shape(function, tree, aliases, audit):
    """Prove pure literal parameter transfer without assuming provider trust."""
    if (
        not isinstance(function, ast.FunctionDef)
        or len(function.decorator_list) != 1
        or not isinstance(function.decorator_list[0], ast.Call)
        or len(function.args.args) != 1
        or function.args.args[0].arg != "request"
        or function.args.posonlyargs
        or function.args.kwonlyargs
        or function.args.vararg
        or function.args.kwarg
        or function.args.defaults
        or function.args.kw_defaults
    ):
        return None
    decorator = function.decorator_list[0]
    parameters = [item.value for item in decorator.keywords if item.arg == "params"]
    if (
        len(parameters) != 1
        or decorator.args
        or any(item.arg not in {"params", "ids"} for item in decorator.keywords)
        or not isinstance(parameters[0], (ast.List, ast.Tuple))
        or not 1 <= len(parameters[0].elts) <= _ASYNC_RUNNER_MAX_FIXTURES
        or not _async_runner_fixture_ids(decorator, len(parameters[0].elts))
        or not all(
            isinstance(item, (ast.Name, ast.Attribute)) for item in parameters[0].elts
        )
        or not _async_runner_fixture_decorator(function, tree, aliases, audit)
    ):
        return None
    body = (
        function.body[1:] if _async_runner_docstring(function.body) else function.body
    )
    if (
        len(body) != 1
        or not isinstance(body[0], ast.Return)
        or not isinstance(body[0].value, ast.Attribute)
        or not isinstance(body[0].value.value, ast.Name)
        or body[0].value.value.id != "request"
        or body[0].value.attr != "param"
        or any("request" in audit._bound_names(item) for item in function.body)
    ):
        return None
    return parameters[0]


def _async_runner_fixture_ids(decorator, count):
    """Accept only a literal id list aligned with every declared alternative."""
    ids = [item.value for item in decorator.keywords if item.arg == "ids"]
    return not ids or (
        len(ids) == 1
        and isinstance(ids[0], (ast.List, ast.Tuple))
        and len(ids[0].elts) == count
        and all(
            isinstance(item, ast.Constant) and isinstance(item.value, str)
            for item in ids[0].elts
        )
    )


def _async_runner_docstring(body):
    """Return whether a function begins with a string docstring."""
    return bool(
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    )


def _is_sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


MAX_AST_NODES = 20_000


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _full_repository_workspace_cache_size(value, seen=None, active=None):
    """Measure exact built-in payloads; reject subclasses and recursive containers."""
    kind = type(value)
    if kind not in (dict, list, tuple, type(None), bool, int, float, str, bytes):
        raise ValueError("unsupported cache payload type")
    seen, active = set() if seen is None else seen, set() if active is None else active
    marker = id(value)
    if marker in active:
        raise ValueError("recursive cache payload")
    if marker in seen:
        return 0
    seen.add(marker)
    if kind not in (dict, list, tuple):
        return sys.getsizeof(value)
    active.add(marker)
    try:
        children = value.items() if kind is dict else value
        size = sys.getsizeof(value)
        for child in children:
            size += sum(
                _full_repository_workspace_cache_size(item, seen, active)
                for item in (child if kind is dict else (child,))
            )
        return size
    finally:
        active.remove(marker)


def _full_repository_workspace_cache_identity(generation, key):
    return (
        generation["root"].as_posix(),
        generation["inventory_hash"],
        generation["configuration"],
        generation["scanner"],
        generation["runtime_epoch"],
        generation["source_retention_limit_bytes"],
        key[1],
    )


REQUEST_SCHEMA = "factory.context-efficiency-request.v1"


STATUS_SCHEMA = "factory.context-efficiency-status.v1"


SELECTION_SCHEMA = "factory.context-efficiency-selection.v1"


EXPERIMENT_SCHEMA = "factory.context-efficiency-paired.v1"


def oracle_context_cache_context(item, decode_structural_context):
    """Rehydrate cached oracle context fields, decoding structural context and restoring source-relative import bindings."""
    return {
        "helpers": set(item["helpers"]),
        "weak_helpers": set(item["weak_helpers"]),
        "mixins": set(item["mixins"]),
        "pytest_inherited": set(item["pytest_inherited"]),
        "click_runners": set(item["click_runners"]),
        "typecheck": item["typecheck"],
        "negative_typecheck": item.get("negative_typecheck", False),
        "flask_apps": set(item.get("flask_apps", [])),
        "codspeed_benchmark": item.get("codspeed_benchmark", False),
        "async_runner_fixtures": item.get("async_runner_fixtures", {}),
        "mock_fixture_provenance": item.get("mock_fixture_provenance", {}),
        "captured_imports": cached_import_bindings(item.get("captured_imports", {})),
        "django_fixture_evidence": item.get("django_fixture_evidence", {}),
        "application_fixture_evidence": item.get("application_fixture_evidence", {}),
        "protocol_observations": item.get("protocol_observations", {}),
        "autouse_lifecycle": item.get("autouse_lifecycle", []),
        "requested_fixture_lifecycle": item.get("requested_fixture_lifecycle", []),
        "fixed_program_workspace": item.get("fixed_program_workspace", {}),
        **provider_cache_fields(item),
        **decode_structural_context(item.get("structural_context", {})),
    }


def oracle_context_cache_record(path, context, encode_structural_context):
    """Serialize oracle context fields deterministically for caching, including captured imports and encoded structural context."""
    return {
        "path": path.as_posix(),
        "helpers": sorted(context["helpers"]),
        "weak_helpers": sorted(context["weak_helpers"]),
        "mixins": sorted(context["mixins"]),
        "pytest_inherited": sorted(context["pytest_inherited"]),
        "click_runners": sorted(context["click_runners"]),
        "typecheck": bool(context["typecheck"]),
        "negative_typecheck": bool(context.get("negative_typecheck", False)),
        "flask_apps": sorted(context.get("flask_apps", set())),
        "codspeed_benchmark": context.get("codspeed_benchmark", False),
        "async_runner_fixtures": context.get("async_runner_fixtures", {}),
        "mock_fixture_provenance": context.get("mock_fixture_provenance", {}),
        "captured_imports": cached_import_bindings(context.get("captured_imports", {})),
        "django_fixture_evidence": context.get("django_fixture_evidence", {}),
        "application_fixture_evidence": context.get("application_fixture_evidence", {}),
        "protocol_observations": context.get("protocol_observations", {}),
        "autouse_lifecycle": context.get("autouse_lifecycle", []),
        "requested_fixture_lifecycle": context.get("requested_fixture_lifecycle", []),
        "fixed_program_workspace": context.get("fixed_program_workspace", {}),
        **provider_cache_fields(context),
        "structural_context": encode_structural_context(context),
    }


def cached_import_bindings(value):
    """Retain only source-relative scalar import bindings across JSON caches."""
    if not isinstance(value, dict) or len(value) > 2000:
        return {}
    result = {}
    for name, binding in value.items():
        normalized = _cached_import_binding(name, binding)
        if normalized is None:
            return {}
        result[name] = normalized
    return result


def _cached_import_binding(name, binding):
    if not isinstance(name, str) or not name:
        return None
    if not isinstance(binding, (list, tuple)) or len(binding) != 2:
        return None
    relative, symbol = binding
    if not _cached_import_path(relative) or (
        symbol is not None and not isinstance(symbol, str)
    ):
        return None
    return relative, symbol


def _cached_import_path(relative):
    return (
        isinstance(relative, str)
        and bool(relative)
        and not relative.startswith("/")
        and "\\" not in relative
        and ":" not in relative
        and ".." not in relative.split("/")
    )


@_measured_source_read
def _read_bounded_workspace_source(workspace, relative, max_bytes, path_resolver):
    """Read one bounded regular workspace file without following linked entries."""
    from .runtime_audit_common import _linked_entry, local_file as _default_local_file

    path = path_resolver(workspace, relative)
    fast_stat = path_resolver is _default_local_file
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if fast_stat:
            checked = os.lstat(path)
            if _linked_entry(checked):
                raise OSError("linked evidence is not supported")
        else:
            checked = path_resolver(workspace, relative).stat()
        if (opened.st_dev, opened.st_ino) != (checked.st_dev, checked.st_ino):
            raise OSError("source changed before read")
        data = stream.read(max_bytes + 1)
        if fast_stat:
            after = os.lstat(path)
            if _linked_entry(after):
                raise OSError("linked evidence is not supported")
        else:
            after = path_resolver(workspace, relative).stat()
        if (opened.st_ino, opened.st_size, opened.st_mtime_ns) != (
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise OSError("source changed during read")
    return data


def _verify_source_bindings(
    workspace,
    bindings,
    source_reader,
    max_bytes,
    hash_source,
    error_type,
    runtime_error,
    operation,
    *,
    captured_out=None,
):
    """Reject any source binding whose bounded bytes changed before receipt creation."""
    # Separate observations of the same path must each survive a fresh read.
    observations = tuple(bindings)

    def _verify_one(binding):
        rel = binding["path"]
        try:
            current = workspace / rel
            if current.stat().st_size > max_bytes:
                raise error_type(f"Evidence changed during {operation}: {rel}")
            data = source_reader(workspace, rel)
            if len(data) > max_bytes or current.stat().st_size > max_bytes:
                raise error_type(f"Evidence changed during {operation}: {rel}")
        except (OSError, UnicodeError, runtime_error) as exc:
            raise error_type(f"Evidence changed during {operation}: {rel}") from exc
        if len(data) != binding["bytes"] or hash_source(data) != binding["sha256"]:
            raise error_type(f"Evidence changed during {operation}: {rel}")
        return rel, data

    from .worker_budget import optimal_worker_count, ordered_work

    workers = (
        optimal_worker_count(items=len(observations), cap=8)
        if len(observations) >= 16
        else 1
    )
    verified = ordered_work(_verify_one, observations, workers, batch_size=4)
    if captured_out is not None:
        captured_out.update(dict(verified))
    else:
        for _ in verified:
            pass


_ASYNC_RUNNER_CONTEXT_SCHEMA = "factory.async-runner-fixture-context.v3"


def _async_runner_fixture_declarations(relative, tree, audit):
    """Record local fixture definitions, retaining invalid overrides as blockers."""
    aliases = audit._scope_security_aliases(audit._module_security_aliases(tree), tree)
    declarations = {}
    functions = [item for item in tree.body if isinstance(item, ast.FunctionDef)]
    fixtures = [
        item
        for item in tree.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        and _async_runner_fixture_like(item, tree, aliases, audit)
    ]
    duplicates = set()
    for function in fixtures:
        name = _async_runner_declared_fixture_name(function)
        if name in declarations:
            duplicates.add(name)
            declarations[name] = {"trusted": False}
            continue
        if name in duplicates:
            continue
        if not _async_runner_fixture_decorator(function, tree, aliases, audit):
            declarations[name] = {"trusted": False}
            continue
        alternatives = _async_runner_fixture_contract(
            function, tree, functions, aliases, audit
        )
        source_sha = getattr(tree, "_oracle_source_sha256", None)
        if not alternatives:
            declarations[name] = {
                "trusted": False,
                "source": relative,
                "sha256": source_sha,
            }
            continue
        declarations[name] = {
            "trusted": True,
            "source": relative,
            "sha256": source_sha,
            "alternatives": alternatives,
        }
    proof_groups = _async_runner_capability_groups(declarations)
    proofs = {
        key: (
            None
            if group["invalid"]
            else _closed_capability_use_proof(
                tree,
                group["binding"],
                group["origin"],
                group["uses"],
                origin_scope=tree,
                audit=audit,
                source=relative,
                source_sha256=getattr(tree, "_oracle_source_sha256", None),
                api=group["api"],
            )
        )
        for key, group in proof_groups.items()
    }
    _async_runner_seal_declarations(declarations, proofs)
    return declarations


def _async_runner_capability_groups(declarations):
    """Aggregate exact provider uses across all valid fixture declarations."""
    groups = {}
    for declaration in declarations.values():
        if declaration.get("trusted") is not True:
            continue
        for item in declaration["alternatives"]:
            key = id(item["_cap_origin"])
            group = groups.setdefault(
                key,
                {
                    "origin": item["_cap_origin"],
                    "binding": item["_cap_binding"],
                    "api": item["api"],
                    "uses": [],
                    "invalid": False,
                },
            )
            if group["binding"] != item["_cap_binding"] or group["api"] != item["api"]:
                group["invalid"] = True
            else:
                group["uses"].extend(item["_cap_uses"])
    return groups


def _async_runner_seal_declarations(declarations, proofs):
    """Serialize only alternatives carrying the complete closed-use witness."""
    for declaration in declarations.values():
        if declaration.get("trusted") is not True:
            continue
        sealed = []
        for item in declaration["alternatives"]:
            capability = proofs.get(id(item["_cap_origin"]))
            if capability is None:
                declaration.clear()
                declaration["trusted"] = False
                break
            sealed.append(
                {
                    key: value
                    for key, value in item.items()
                    if not key.startswith("_cap_")
                }
                | {"capability": capability}
            )
        else:
            declaration["alternatives"] = sealed


def _async_runner_declared_fixture_name(function):
    """Resolve an explicit fixture rename or block on a dynamic name."""
    names = [
        keyword.value
        for decorator in function.decorator_list
        if isinstance(decorator, ast.Call)
        for keyword in decorator.keywords
        if keyword.arg == "name"
    ]
    if not names:
        return function.name
    if (
        len(names) == 1
        and isinstance(names[0], ast.Constant)
        and isinstance(names[0].value, str)
    ):
        return names[0].value
    return "*"


def _async_runner_fixture_like(function, tree, aliases, audit):
    """Treat an unresolved fixture-looking decorator as an overriding blocker."""
    for decorator in function.decorator_list:
        value = decorator.func if isinstance(decorator, ast.Call) else decorator
        if audit._resolved_ast_name(
            value, aliases
        ) == "pytest.fixture" or _async_runner_fixture_imports(tree, value):
            return True
        if (
            isinstance(value, ast.Attribute)
            and value.attr == "fixture"
            or isinstance(value, ast.Name)
            and value.id == "fixture"
        ):
            return True
    return False


def _async_runner_fixture_contract(function, tree, functions, aliases, audit):
    """Resolve providers only after the independent consumer shape is proven."""
    parameters = _async_runner_fixture_consumer_shape(function, tree, aliases, audit)
    if parameters is None:
        return None
    alternatives = [
        _async_runner_alternative(item, tree, functions, aliases, audit)
        for item in parameters.elts
    ]
    if any(item is None for item in alternatives):
        return None
    if len({(item["api"], item["binding"]) for item in alternatives}) != len(
        alternatives
    ):
        return None
    return alternatives


def _async_runner_alternative(expression, tree, functions, aliases, audit):
    """Resolve one fixture parameter to a local wrapper or imported trio.run."""
    if isinstance(expression, ast.Name):
        alternative = _async_runner_named_alternative(
            expression, tree, functions, aliases, audit
        )
    elif isinstance(expression, ast.Attribute):
        alternative = _async_runner_attribute_alternative(
            expression, tree, aliases, audit
        )
    else:
        return None
    if alternative is None or audit._click_receiver_mutated(
        tree, alternative["binding"]
    ):
        return None
    return alternative


def _async_runner_named_alternative(expression, tree, functions, aliases, audit):
    """Resolve a local asyncio wrapper or a direct imported trio.run alias."""
    matches = [item for item in functions if item.name == expression.id]
    if not matches:
        origin = _async_runner_import_origin(tree, expression.id, "trio", audit)
        if origin is None or not isinstance(origin[1], ast.ImportFrom):
            return None
        return {
            "api": "trio.run",
            "binding": expression.id,
            "_cap_origin": origin[0],
            "_cap_binding": expression.id,
            "_cap_uses": [expression],
        }
    if len(matches) != 1 or audit._module_has_rebinding(
        tree, expression.id, matches[0]
    ):
        return None
    receiver = _async_runner_wrapper_receiver(matches[0], tree, aliases, audit)
    if receiver is None:
        return None
    origin = _async_runner_import_origin(tree, receiver.id, "asyncio", audit)
    if origin is None:
        return None
    return {
        "api": "asyncio.run",
        "binding": expression.id,
        "_cap_origin": origin[0],
        "_cap_binding": receiver.id,
        "_cap_uses": [receiver],
    }


def _async_runner_attribute_alternative(expression, tree, aliases, audit):
    """Resolve a trio.run module attribute as a fixture alternative."""
    binding = expression.value.id if isinstance(expression.value, ast.Name) else ""
    if audit._resolved_ast_name(expression, aliases) != "trio.run":
        return None
    origin = _async_runner_import_origin(tree, binding, "trio", audit)
    if origin is None:
        return None
    return {
        "api": "trio.run",
        "binding": binding,
        "_cap_origin": origin[0],
        "_cap_binding": binding,
        "_cap_uses": [expression.value],
    }


def _async_runner_import_origin(tree, binding, module, audit):
    """Require an unchanged runner origin and the shared API closure proof."""
    api = f"{module}.run"
    origin = _module_import_binding_origin(tree, binding, api)
    if origin is None or audit._module_has_rebinding(tree, binding, origin[1]):
        return None
    item, statement = origin
    if isinstance(statement, ast.ImportFrom) and (
        statement.module != module or item.name != "run"
    ):
        return None
    return (
        origin
        if _module_import_aliases_are_closed(tree, module, audit, api=api)
        else None
    )


def _async_runner_wrapper_receiver(function, tree, aliases, audit):
    """Return the imported asyncio binding used by the exact callback wrapper."""
    parameters = [*function.args.posonlyargs, *function.args.args]
    body = (
        function.body[1:] if _async_runner_docstring(function.body) else function.body
    )
    if (
        function.decorator_list
        or len(parameters) != 1
        or function.args.posonlyargs
        or not function.args.vararg
        or function.args.kwarg
        or function.args.kwonlyargs
        or function.args.defaults
        or function.args.kw_defaults
        or len(body) != 1
        or not isinstance(body[0], ast.Return)
        or not isinstance(body[0].value, ast.Call)
    ):
        return None
    outer = body[0].value
    inner = outer.args[0] if len(outer.args) == 1 else None
    receiver = outer.func.value if isinstance(outer.func, ast.Attribute) else None
    if (
        not isinstance(receiver, ast.Name)
        or receiver.id
        in {
            item.arg
            for item in [
                *function.args.posonlyargs,
                *function.args.args,
                *function.args.kwonlyargs,
            ]
        }
        or audit._scope_binds_name(function, receiver.id)
    ):
        return None
    valid = bool(
        audit._resolved_ast_name(outer.func, aliases) == "asyncio.run"
        and (
            _async_runner_import_origin(tree, receiver.id, "asyncio", audit) is not None
        )
        and not audit._click_receiver_mutated(tree, receiver.id)
        and not outer.keywords
        and isinstance(inner, ast.Call)
        and isinstance(inner.func, ast.Name)
        and inner.func.id == parameters[0].arg
        and len(inner.args) == 1
        and isinstance(inner.args[0], ast.Starred)
        and isinstance(inner.args[0].value, ast.Name)
        and inner.args[0].value.id == function.args.vararg.arg
        and not inner.keywords
    )
    return receiver if valid else None


def _nested_fixture_runner_call(call, name, test, module, targets, parents, audit):
    """Accept direct callback use only through a source-bound runner fixture."""
    context = getattr(module, "_oracle_async_runner_fixtures", {})
    if (
        not isinstance(context, dict)
        or context.get("schema") != _ASYNC_RUNNER_CONTEXT_SCHEMA
        or not _is_sha256(context.get("module_sha256"))
        or context.get("module_sha256")
        != getattr(module, "_oracle_source_sha256", None)
        or name not in targets
        or not isinstance(call.func, ast.Name)
        or call.func.id not in audit._scope_parameters(test)
        or len(call.args) != 1
        or not isinstance(call.args[0], ast.Name)
        or call.args[0].id != name
        or call.keywords
        or not _capability_uses_match(list(ast.walk(test)), call.func.id, [call.func])
    ):
        return False
    fixture_map = context.get("fixtures", {})
    fixture = fixture_map.get(call.func.id) if isinstance(fixture_map, dict) else None
    alternatives = fixture.get("alternatives", ()) if isinstance(fixture, dict) else ()
    if (
        not isinstance(fixture, dict)
        or fixture.get("trusted") is not True
        or not fixture.get("source")
        or not _is_sha256(fixture.get("sha256"))
        or not alternatives
        or any(
            not isinstance(item, dict)
            or item.get("api") not in {"asyncio.run", "trio.run"}
            or not item.get("binding")
            or not _serialized_capability_is_closed(item, fixture)
            for item in alternatives
        )
    ):
        return False
    ancestors = parents.get(id(call), ())
    if not ancestors or not isinstance(ancestors[-1][0], (ast.Expr, ast.Assert)):
        return False
    return not any(
        isinstance(
            parent,
            (
                ast.If,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.Try,
                ast.With,
                ast.AsyncWith,
                ast.Match,
                ast.Lambda,
            ),
        )
        for parent, _child in ancestors[:-1]
    )


def _serialized_capability_is_closed(alternative, fixture):
    """Require the inherited runner witness to match its fixture source identity."""
    capability = alternative.get("capability")
    if (
        not isinstance(capability, dict)
        or capability.get("status") != "CLOSED"
        or capability.get("api") != alternative.get("api")
        or capability.get("source") != fixture.get("source")
        or capability.get("sha256") != fixture.get("sha256")
        or not _is_sha256(capability.get("sha256"))
        or not isinstance(capability.get("binding"), str)
        or not capability.get("binding")
    ):
        return False
    origin = capability.get("origin")
    uses = capability.get("uses")
    return bool(
        _serialized_source_position(origin)
        and isinstance(uses, list)
        and uses
        and all(_serialized_source_position(position) for position in uses)
    )


def _serialized_source_position(value):
    """Validate integer coordinates; exact int rejects bool."""
    return isinstance(value, dict) and all(
        type(value.get(key)) is int and value[key] >= minimum
        for key, minimum in (("line", 1), ("column", 0))
    )


def _nested_async_runner_call(call, name, test, module, aliases, nodes, audit):
    """Prove event-loop consumption or a one-operation imported asyncio wrapper."""
    receiver = call.func.value if isinstance(call.func, ast.Attribute) else None
    if (
        isinstance(receiver, ast.Name)
        and getattr(call.func, "attr", None) == "run_until_complete"
        and len(call.args) == 1
        and isinstance(call.args[0], ast.Call)
        and isinstance(call.args[0].func, ast.Name)
        and call.args[0].func.id == name
        and not call.args[0].args
        and not call.args[0].keywords
        and not call.keywords
    ):
        bindings = [
            item for item in test.body if receiver.id in audit._bound_names(item)
        ]
        if len(bindings) == 1:
            binding = bindings[0]
            targets = (
                binding.targets
                if isinstance(binding, ast.Assign)
                else [getattr(binding, "target", None)]
            )
            creation = getattr(binding, "value", None)
            if (
                len(targets) == 1
                and isinstance(targets[0], ast.Name)
                and targets[0].id == receiver.id
                and isinstance(creation, ast.Call)
                and not creation.args
                and not creation.keywords
                and isinstance(creation.func, ast.Attribute)
                and aliases.get(audit._name(creation.func.value)) == "asyncio"
                and audit._resolved_ast_name(creation.func, aliases)
                == "asyncio.new_event_loop"
                and binding.lineno < call.lineno
                and not audit._name_rebound(
                    nodes, receiver.id, binding.lineno, call.lineno
                )
                and not audit._click_receiver_mutated(test, receiver.id)
            ):
                return True
    if (
        not isinstance(call.func, ast.Name)
        or len(call.args) != 1
        or not isinstance(call.args[0], ast.Name)
        or call.args[0].id != name
        or call.keywords
        or call.func.id in audit._scope_parameters(test)
        or audit._scope_binds_name(test, call.func.id)
    ):
        return False
    runner = next(
        (
            item
            for item in module.body
            if isinstance(item, ast.FunctionDef) and item.name == call.func.id
        ),
        None,
    )
    if runner is None or audit._module_has_rebinding(module, call.func.id, runner):
        return False
    parameters = [*runner.args.posonlyargs, *runner.args.args]
    body = (
        runner.body[1:]
        if runner.body
        and isinstance(runner.body[0], ast.Expr)
        and isinstance(runner.body[0].value, ast.Constant)
        and isinstance(runner.body[0].value.value, str)
        else runner.body
    )
    if (
        runner.decorator_list
        or len(parameters) != 1
        or runner.args.vararg
        or runner.args.kwarg
        or runner.args.kwonlyargs
        or len(body) != 1
        or call.lineno <= runner.lineno
    ):
        return False
    operation = getattr(body[0], "value", None)
    scoped = audit._scope_security_aliases(
        audit._module_security_aliases(module), runner
    )
    return (
        isinstance(operation, ast.Call)
        and isinstance(operation.func, ast.Attribute)
        and scoped.get(audit._name(operation.func.value)) == "asyncio"
        and audit._resolved_ast_name(operation.func, scoped) == "asyncio.run"
        and len(operation.args) == 1
        and not operation.keywords
        and isinstance(operation.args[0], ast.Call)
        and isinstance(operation.args[0].func, ast.Name)
        and operation.args[0].func.id == parameters[0].arg
        and not operation.args[0].args
        and not operation.args[0].keywords
    )


def _database_sql_paths(root: Path) -> tuple[list[str], list[str]]:
    ignored = {
        ".git",
        ".factory",
        ".venv",
        "venv",
        "build",
        "dist",
        "tmp",
        "vendor",
        "site-packages",
        "__pycache__",
        "node_modules",
    }
    paths, gaps, entries = [], [], 0
    for directory, dirs, names in os.walk(
        root,
        followlinks=False,
        onerror=lambda _error: gaps.append("database_discovery_unreadable_directory"),
    ):
        entries += len(dirs) + len(names)
        if entries > 50_000:
            gaps.append("database_discovery_entry_limit")
            break
        dirs[:] = _database_directories(
            directory, [name for name in sorted(dirs) if name not in ignored], gaps
        )
        paths.extend(
            (Path(directory) / name).relative_to(root).as_posix()
            for name in sorted(names)
            if name.lower().endswith(".sql")
        )
        if len(paths) > 256:
            gaps.append("database_input_limit")
            return sorted(paths[:257]), gaps
    return sorted(paths), gaps


def _database_directories(directory, names, gaps):
    allowed = []
    for name in names:
        try:
            child = Path(directory) / name
            if (
                child.is_symlink()
                or getattr(child.lstat(), "st_file_attributes", 0) & 0x400
            ):
                gaps.append("database_discovery_linked_directory")
            else:
                allowed.append(name)
        except OSError:
            gaps.append("database_discovery_unreadable_directory")
    return allowed


def verify_database_context(root: Path, context: dict, error_type):
    """Reject new/deleted SQL inputs or configuration after context capture."""
    paths, gaps = _database_sql_paths(root)
    config = root / "factory.database.json"
    discovery = context["discovery"]
    if (
        paths != discovery["paths"]
        or bool(config.exists() or config.is_symlink())
        != discovery["configuration_present"]
        or (gaps and discovery["inventory_complete"])
    ):
        raise error_type("Database source inventory changed during scan")


MAX_CHANGED_PATHS = 128


_ROUTING = "UNVERIFIED_HEURISTIC_required_changed_import_calls_task_terms_v3"


MAX_CANDIDATES = 64


MAX_SELECTED_SOURCES = 64


MAX_EXPERIMENT_SAMPLES = 100


class ContextEfficiencyError(PrefixedCodedError):
    """Stable fail-closed error raised for malformed or changed context."""


def _canonical(value: Any) -> bytes:
    try:
        return canonical_bytes(value)
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ContextEfficiencyError(
            "E_CANONICAL", "value is not canonical JSON"
        ) from exc


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _safe_text(value: Any, field: str, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > maximum
        or any(ord(char) < 32 for char in value)
    ):
        _invalid(
            "E_FIELD",
            f"{field} must be a non-empty printable string of at most {maximum} characters",
        )
    return value


def _digest(value: Any, field: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        _invalid("E_DIGEST", f"{field} must be a lowercase SHA-256 digest")
    return value


def _bounded_int(value: Any, field: str, minimum: int, maximum: int) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        _invalid("E_FIELD", f"{field} must be an integer in {minimum}..{maximum}")
    return value


def _relative_path(root: Path, raw: Any, field: str) -> tuple[Path, str]:
    value = _safe_text(raw, field, 512).replace("\\", "/")
    candidate_raw = Path(value)
    if candidate_raw.is_absolute() or re.match(r"^[A-Za-z]:/", value):
        _invalid("E_PATH_BOUNDARY", f"{field} must be relative to the workspace")
    if any(part in {"", ".", ".."} for part in candidate_raw.parts):
        _invalid("E_PATH_BOUNDARY", f"{field} contains traversal or empty components")
    workspace = _validated_root(root)
    candidate = workspace.joinpath(candidate_raw)
    ancestor = workspace
    for part in candidate_raw.parts:
        ancestor = ancestor / part
        if ancestor.is_symlink():
            _invalid("E_PATH_LINK", f"{field} may not traverse a symlink")
    try:
        resolved = candidate.resolve(strict=False)
        resolved.relative_to(workspace)
    except ValueError as exc:
        raise ContextEfficiencyError(
            "E_PATH_BOUNDARY", f"{field} escapes the workspace"
        ) from exc
    if candidate.is_symlink() or resolved.is_symlink():
        _invalid("E_PATH_LINK", f"{field} may not be a symlink")
    return resolved, resolved.relative_to(workspace).as_posix()


def _normalize_changed_paths(root: Path, raw_paths: Any) -> list[str]:
    changed: list[str] = []
    if not isinstance(raw_paths, list) or not 1 <= len(raw_paths) <= MAX_CHANGED_PATHS:
        _invalid("E_FIELD", f"changed_paths must contain 1..{MAX_CHANGED_PATHS} paths")
    for index, item in enumerate(raw_paths):
        _, relative = _relative_path(root, item, f"changed_paths[{index}]")
        if relative in changed:
            _invalid("E_DUPLICATE_PATH", f"duplicate changed path: {relative}")
        changed.append(relative)
    return changed


def _selection_inputs(
    root: Path, manifest: Any
) -> tuple[str, list[str], list[Any], set[str], list[str], int]:
    fields = {
        "schema",
        "task",
        "mission_id",
        "contract_digest",
        "changed_paths",
        "candidates",
        "required_paths",
        "required_evidence_roles",
        "max_sources",
        "max_tokens",
        "per_file_tokens",
    }
    if (
        not isinstance(manifest, dict)
        or set(manifest) != fields
        or manifest.get("schema") != SELECTION_SCHEMA
    ):
        _invalid(
            "E_SELECTION_FIELDS", "selection manifest has missing or unknown fields"
        )
    task = _safe_text(manifest["task"], "task", 2000)
    changed = _normalize_changed_paths(root, manifest["changed_paths"])
    candidates = manifest["candidates"]
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= MAX_CANDIDATES:
        _invalid("E_FIELD", f"candidates must contain 1..{MAX_CANDIDATES} entries")
    max_sources = _bounded_int(
        manifest["max_sources"], "max_sources", 1, MAX_SELECTED_SOURCES
    )
    required_raw = manifest["required_paths"]
    if not isinstance(required_raw, list) or len(required_raw) > MAX_CANDIDATES:
        _invalid("E_FIELD", "required_paths must be a bounded list")
    required = {
        _relative_path(root, item, "required_paths[]")[1] for item in required_raw
    }
    required_roles = manifest["required_evidence_roles"]
    if not isinstance(required_roles, list) or len(required_roles) > 16:
        _invalid("E_FIELD", "required_evidence_roles must be a bounded list")
    required_roles = sorted(
        {
            _safe_text(role, "required_evidence_roles[]", 80).lower()
            for role in required_roles
        }
    )
    return task, changed, candidates, required, required_roles, max_sources


class _EvidenceVisitor:
    def __init__(self) -> None:
        self.visited = 0
        self.identifiers: set[str] = set()
        self.definitions: list[dict[str, Any]] = []
        self.imports: set[str] = set()
        self.calls: set[str] = set()

    def _count_node(self) -> None:
        self.visited += 1
        if self.visited > MAX_AST_NODES:
            raise ContextEfficiencyError(
                "E_AST_BOUNDARY", "source structure exceeds node limit"
            )

    def _add_bounded(self, target: set[str], value: str) -> None:
        if len(target) >= 2048 and value not in target:
            raise ContextEfficiencyError(
                "E_AST_BOUNDARY", "source identifiers exceed collection limit"
            )
        target.add(value)

    def visit(self, node: ast.AST) -> None:
        """Collect syntax in one bounded walk, counting import statements as leaves."""
        self._count_node()
        if isinstance(node, ast.Name):
            self._add_bounded(self.identifiers, node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self._definition(
                node, "class" if isinstance(node, ast.ClassDef) else "function"
            )
        elif isinstance(node, ast.Call):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", "")
            if name:
                self._add_bounded(self.calls, name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            self._imports(node)
            return
        for child in ast.iter_child_nodes(node):
            self.visit(child)

    def _imports(self, node):
        if isinstance(node, ast.ImportFrom):
            self._add_bounded(self.imports, "." * node.level + (node.module or ""))
        for item in node.names:
            self._add_bounded(self.imports, item.name)

    def _definition(self, node, kind):
        self.definitions.append(
            {
                "name": node.name,
                "kind": kind,
                "start": node.lineno,
                "end": node.end_lineno or node.lineno,
            }
        )


def _selected_row(row):
    result = _context_project_fields(row, "path score stage required why_selected")
    if "trace" in row:
        result["trace"] = {
            **row["trace"],
            "sha256": _sha(["factory.context-call.v1", row["trace"]]),
        }
    return result


def _selection_outputs(
    root: Path,
    manifest: dict[str, Any],
    task: str,
    changed: list[str],
    rows: list[dict[str, Any]],
    selected: list[dict[str, Any]],
    required: set[str],
    required_roles: list[str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    links = _candidate_links(rows)
    request = {
        "schema": REQUEST_SCHEMA,
        "mission_id": manifest["mission_id"],
        "contract_digest": manifest["contract_digest"],
        "changed_paths": changed,
        "sources": [
            {"path": row["path"], "role": row["role"], "priority": row["priority"]}
            for row in selected
        ],
        "max_tokens": manifest["max_tokens"],
        "per_file_tokens": manifest["per_file_tokens"],
    }
    selection = {
        "schema": SELECTION_SCHEMA,
        "task_sha256": hashlib.sha256(task.encode("utf-8")).hexdigest(),
        "candidate_count": len(rows),
        "candidates": [
            {
                **_context_project_fields(
                    row, "path role sha256 identity score matched_terms structure"
                ),
                "related_paths": links[row["path"]],
            }
            for row in rows
        ],
        "selected": [_selected_row(row) for row in selected],
        "omitted": [
            {
                **_context_project_fields(row, "path role sha256 score"),
                "reason": "lower_task_relevance",
            }
            for row in rows[len(selected) :]
        ],
        "required_paths": sorted(required),
        "required_evidence_roles": required_roles,
        "present_evidence_roles": sorted({row["role"].lower() for row in selected}),
        "missing_evidence_roles": sorted(
            set(required_roles) - {row["role"].lower() for row in selected}
        ),
        "ranking": _ROUTING,
    }
    return request, selection


def _candidate_links(rows):
    """Index once per snapshot and count each unordered pair only once."""
    names = {r["path"]: set(r["structure"]["identifiers"]) for r in rows}
    links = {path: [] for path in names}
    for left, right in combinations((p for p in names if names[p]), 2):
        count = len(names[left] & names[right])
        if count:
            links[left].append((-count, right))
            links[right].append((-count, left))
    return {
        path: [p for _, p in sorted(matches)[:16]] for path, matches in links.items()
    }


def _validated_root(root: Path) -> Path:
    lexical = Path(root).absolute()
    if _has_reparse_ancestor(lexical):
        _invalid("E_PATH_LINK", "workspace path traverses a reparse point")
    return lexical.resolve()


def _has_reparse_ancestor(path: Path) -> bool:
    for ancestor in (path, *path.parents):
        try:
            if stat.S_ISLNK(ancestor.lstat().st_mode):
                return True
            attributes = getattr(ancestor.lstat(), "st_file_attributes", 0)
            if attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
                return True
        except FileNotFoundError:
            continue
        except OSError:
            return True
    return False


def _experiment_header(observation: Any) -> tuple[str, list[Any]]:
    fields = {
        "schema",
        "task_sha256",
        "revision_sha256",
        "model_id",
        "tools_sha256",
        "budget_sha256",
        "rubric_sha256",
        "cost_unit",
        "evidence_level",
        "samples",
    }
    if not isinstance(observation, dict) or set(observation) != fields:
        _invalid(
            "E_EXPERIMENT_FIELDS", "paired observation has missing or unknown fields"
        )
    if (
        observation["schema"] != EXPERIMENT_SCHEMA
        or observation["evidence_level"] != "operator_supplied_unverified"
    ):
        _invalid(
            "E_EXPERIMENT_SCHEMA", "unsupported experiment schema or evidence level"
        )
    if observation["cost_unit"] not in {"USD", "not_recorded"}:
        _invalid("E_EXPERIMENT_METRIC", "cost_unit must be USD or not_recorded")
    for key in (
        "task_sha256",
        "revision_sha256",
        "tools_sha256",
        "budget_sha256",
        "rubric_sha256",
    ):
        _digest(observation[key], key)
    samples = observation["samples"]
    if not isinstance(samples, list) or not 1 <= len(samples) <= MAX_EXPERIMENT_SAMPLES:
        _invalid(
            "E_EXPERIMENT_SAMPLES", "samples must contain 1..100 paired observations"
        )
    return _safe_text(observation["model_id"], "model_id", 160), samples


def _experiment_projection(
    observation: dict[str, Any],
    model: str,
    samples: list[Any],
    metrics: dict[str, dict[str, list[float]]],
) -> dict[str, Any]:
    if (
        median(metrics["seconds"]["baseline"]) <= 0
        or median(metrics["seconds"]["context"]) <= 0
    ):
        _invalid("E_EXPERIMENT_METRIC", "median elapsed time must be positive")
    count = len(samples)
    for key in ("cost", "tokens"):
        values = metrics[key]["baseline"]
        if values and len(values) != count:
            _invalid(
                "E_EXPERIMENT_METRIC", f"{key} must be present in every pair or omitted"
            )
    has_cost = bool(metrics["cost"]["baseline"])
    if has_cost != (observation["cost_unit"] == "USD"):
        _invalid("E_EXPERIMENT_METRIC", "cost_unit does not match cost observations")
    baseline_time = median(metrics["seconds"]["baseline"])
    context_time = median(metrics["seconds"]["context"])
    baseline_quality = median(metrics["quality"]["baseline"])
    context_quality = median(metrics["quality"]["context"])
    reduction = 1 - context_time / baseline_time
    nonregressed = context_quality >= baseline_quality
    sufficient = count >= 3
    cost = metrics["cost"]
    tokens = metrics["tokens"]
    return {
        "schema": "factory.context-efficiency-experiment-result.v1",
        "state": "TARGET_MET"
        if sufficient and reduction >= 0.5 and nonregressed
        else "TARGET_NOT_MET"
        if sufficient
        else "INSUFFICIENT_SAMPLES",
        "evidence_level": "operator_supplied_unverified",
        "model_id": model,
        "paired_sample_count": count,
        "baseline_median_seconds": baseline_time,
        "context_median_seconds": context_time,
        "observed_latency_reduction": reduction,
        "quality_nonregression": nonregressed,
        "baseline_median_quality": baseline_quality,
        "context_median_quality": context_quality,
        "observed_cost_delta": median(cost["context"]) - median(cost["baseline"])
        if cost["baseline"]
        else None,
        "observed_cost_delta_unit": "USD" if cost["baseline"] else None,
        "observed_token_delta": median(tokens["context"]) - median(tokens["baseline"])
        if tokens["baseline"]
        else None,
        "observed_token_delta_unit": "tokens" if tokens["baseline"] else None,
        "claim_boundary": "Operator-supplied observations are not independently verified. Result applies only to this paired sample set; it is not a global performance claim.",
    }


def _verify_selection_partition(
    selection: dict[str, Any],
    candidates: list[Any],
    selected: list[Any],
    omitted: list[Any],
    packet_sources: list[dict[str, Any]],
    candidate_paths: set[str],
) -> None:
    source_paths = {row["path"] for row in packet_sources}
    selected_paths = {row.get("path") for row in selected if isinstance(row, dict)}
    omitted_paths = {row.get("path") for row in omitted if isinstance(row, dict)}
    if (
        selected_paths != source_paths
        or selected_paths & omitted_paths
        or selected_paths | omitted_paths != candidate_paths
    ):
        _invalid(
            "E_SELECTION_FIELDS", "selected, omitted, and candidate paths do not match"
        )
    _validate_selection_rows(selected, omitted)
    candidate_by_path = {row["path"]: row for row in candidates}
    packet_by_path = {row["path"]: row for row in packet_sources}
    _validate_selected_bindings(selected, candidate_by_path, packet_by_path)
    omitted_by_path = {row.get("path"): row for row in omitted if isinstance(row, dict)}
    for path, row in omitted_by_path.items():
        if (
            path not in candidate_by_path
            or row.get("sha256") != candidate_by_path[path]["sha256"]
        ):
            _invalid(
                "E_SELECTION_FIELDS",
                "omitted source is not bound to candidate evidence",
            )
    links = _candidate_links(candidates)
    for row in candidates:
        if row["related_paths"] != links[row["path"]]:
            _invalid("E_SELECTION_FIELDS", "related candidate references do not match")
    _verify_required_selection(selection, packet_sources, selected_paths)


def _validate_selection_rows(selected: list[Any], omitted: list[Any]) -> None:
    if any(
        not isinstance(row, dict)
        or row.get("stage") not in {0, 1, 2, 3}
        or not isinstance(row.get("why_selected"), str)
        for row in selected
    ):
        _invalid("E_SELECTION_FIELDS", "selection rationale is malformed")
    if any(
        not isinstance(row, dict)
        or set(row) != {"path", "role", "sha256", "reason", "score"}
        for row in omitted
    ):
        _invalid("E_SELECTION_FIELDS", "omitted candidate evidence is malformed")


def _validate_selected_bindings(
    selected: list[Any],
    candidate_by_path: dict[str, Any],
    packet_by_path: dict[str, Any],
) -> None:
    for row in selected:
        candidate = candidate_by_path[row["path"]]
        source = packet_by_path[row["path"]]
        if (
            candidate["sha256"] != source["source_sha256"]
            or candidate["role"] != source["role"]
        ):
            _invalid(
                "E_SELECTION_FIELDS",
                "selected source is not bound to candidate evidence",
            )


def _verify_required_selection(
    selection: dict[str, Any],
    packet_sources: list[dict[str, Any]],
    selected_paths: set[str],
) -> None:
    required = selection.get("required_paths")
    missing_roles = selection.get("missing_evidence_roles")
    required_roles = selection.get("required_evidence_roles")
    full_roles = {
        row["role"].lower() for row in packet_sources if row["inclusion"] == "full"
    }
    if (
        not isinstance(required, list)
        or not set(required).issubset(selected_paths)
        or not isinstance(missing_roles, list)
        or missing_roles
        or not isinstance(required_roles, list)
        or not set(required_roles).issubset(full_roles)
        or selection.get("present_evidence_roles")
        != sorted({row["role"].lower() for row in packet_sources})
    ):
        _invalid("E_REQUIRED_EVIDENCE", "required paths or evidence roles are missing")


def _status_projection(stats, experiment, experiment_blocked, state, invalid):
    selection_count = stats["selection_count"]
    missing_roles = stats["missing_selection_evidence"]
    values = experiment or {}
    measurements = (
        "quality_nonregression",
        "observed_latency_reduction",
        "observed_cost_delta",
        "observed_cost_delta_unit",
        "observed_token_delta",
        "observed_token_delta_unit",
    )
    return {
        "schema": STATUS_SCHEMA,
        "state": state,
        "marker": "CONTEXT_EFFICIENCY_READ_ONLY",
        "packet_count": len(stats["rows"]),
        "invalid_count": invalid,
        "cache_hits": stats["cache_hits"],
        "cache_hits_semantics": "recorded_lower_bound",
        "cache_usage_completeness": "UNKNOWN",
        "estimated_tokens": stats["estimated_tokens"],
        "packets": stats["rows"],
        "source_selection_status": "CACHED_METADATA_UNVERIFIED"
        if selection_count
        else "MISSING",
        "source_evidence_status": "UNVERIFIED",
        "structural_evidence_status": "CACHED_METADATA_ONLY"
        if selection_count
        else "MISSING",
        "deep_evidence_file_count": stats["structural_file_count"],
        "evidence_role_count": stats["evidence_role_count"],
        "missing_evidence_role_count": missing_roles,
        "reusable_packet_count": None,
        "stale_packet_count": None,
        "missing_evidence_count": invalid + missing_roles + int(experiment is None),
        "experiment_status": "BLOCKED"
        if experiment_blocked
        else values.get("state", "MISSING_EVIDENCE"),
        "experiment_quality_status": "NONREGRESSED"
        if experiment and values.get("quality_nonregression") is True
        else "REGRESSED"
        if experiment
        else "UNKNOWN",
        "experiment_freshness": "UNVERIFIED" if experiment else "MISSING",
        **{key: values.get(key) for key in measurements},
        "paired_sample_count": values.get("paired_sample_count", 0),
        "experiment_evidence_level": values.get("evidence_level"),
        "claim_boundary": "Bounded cache metadata only; estimated token counts are not provider usage or guaranteed savings, and no source is executed or approved.",
        "authority": _context_read_only_authority(),
    }


def _context_read_only_authority():
    return dict.fromkeys(
        ("execution", "approval", "repair", "publication", "credential"), False
    )


def _context_project_fields(row, fields):
    return {key: row[key] for key in fields.split()}


def _invalid(code: str, message: str) -> NoReturn:
    raise ContextEfficiencyError(code, message)


def _informed_ref(index, path, node):
    return {
        "path": index.relative(path),
        "sha256": index.inventory[path],
        "start_line": node.lineno,
        "end_line": node.end_lineno,
    }


def _informed_mutation(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
            return True
        if isinstance(node, ast.Attribute) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            if node.attr in {
                "__code__",
                "__defaults__",
                "__kwdefaults__",
                "__closure__",
            }:
                return True
            if any(
                isinstance(n, ast.Name) and n.id == name for n in ast.walk(node.value)
            ):
                return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in {
                "setattr",
                "delattr",
                "globals",
                "locals",
                "vars",
                "exec",
            }:
                return True
    return False


def _informed_import(index, path, binding, name, expr, inventory, capture):
    from .import_context_audit_base import resolve_import_source, import_source_symbol
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    alias = next(
        (a for a in binding.names if (a.asname or a.name.split(".")[0]) == name), None
    )
    if (
        alias is None
        or isinstance(binding, ast.Import)
        and "." in alias.name
        and not alias.asname
    ):
        return None
    module = binding.module if isinstance(binding, ast.ImportFrom) else alias.name
    imported = alias.name if isinstance(binding, ast.ImportFrom) else None
    selected = resolve_import_source(
        index.root, path, binding, module, inventory, imported, captured=True
    )
    if selected is None:
        return None
    if not _informed_admit(index, selected, capture):
        return None
    symbol = import_source_symbol(
        index.root,
        path,
        binding,
        module,
        imported,
        selected,
        captured=True,
        captured_inventory=inventory,
    )
    if isinstance(expr, ast.Attribute):
        if symbol is not None:
            return None
        symbol = expr.attr
    if _informed_mutation(
        index.snapshots[selected], symbol
    ) or not _informed_packages_clear(index, selected):
        return None
    declarations = binding_occurrences(index.snapshots[selected].body, symbol)
    return (selected, declarations[0]) if len(declarations) == 1 else None


def _informed_admit(index, path, capture):
    if path in capture["dependencies"]:
        return True
    if len(capture["dependencies"]) >= capture["max_sources"]:
        capture["truncation"].append("max_sources")
        return False
    if not index.validate(path):
        capture["stale"] = True
        return False
    capture["dependencies"][path] = index.inventory[path]
    package = (
        path.parent.parent if path.name == "__init__.py" else path.parent
    ) / "__init__.py"
    if package in index.snapshots and package != path:
        return _informed_admit(index, package, capture)
    return True


def _informed_packages_clear(index, path):
    directory = path.parent
    while directory.is_relative_to(index.root):
        initializer = index.snapshots.get(directory / "__init__.py")
        if initializer is not None and not _informed_initializer_clear(initializer):
            return False
        directory = directory.parent
    return True


def _informed_initializer_clear(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            return False
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                return False
    return True


def _informed_edges(index, caller_path, call, target):
    from .review_integrity_audit_base import bind_source_call

    path, function, receiver, declaration = target
    bound = bind_source_call(call, function, receiver=receiver)
    formals = {a.arg: a for a in ast.walk(function.args) if isinstance(a, ast.arg)}
    actuals = {
        id(n)
        for arg in [*call.args, *(k.value for k in call.keywords)]
        for n in ast.walk(arg)
    }
    rows = []
    for name, value in bound.items():
        if not isinstance(value, ast.AST):
            raise ValueError("variadic_argument_binding_unknown")
        origin = caller_path if id(value) in actuals or value is receiver else path
        rows.append(
            {
                "kind": (
                    "actual_to_formal"
                    if id(value) in actuals or value is receiver
                    else "default_to_formal"
                ),
                "status": "OBSERVED",
                "formal": name,
                "actual": _informed_ref(index, origin, value),
                "formal_source": _informed_ref(index, path, formals[name]),
            }
        )
    returns = [
        n for n in function.body if isinstance(n, ast.Return) and n.value is not None
    ]
    if returns and returns[-1] is function.body[-1]:
        rows.append(
            {
                "kind": "return_to_call",
                "status": "OBSERVED",
                "return_source": _informed_ref(index, path, returns[-1]),
                "call_source": _informed_ref(index, caller_path, call),
                "semantics": "syntactic_return_only_control_and_effects_unknown",
            }
        )
    return rows
