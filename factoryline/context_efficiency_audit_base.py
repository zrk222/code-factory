"""Lower-layer helpers re-exported by the ``context_efficiency``, ``context_protocol_audit`` analyzers."""

from __future__ import annotations

from .runtime_integrity_audit_base import _late_module
import ast
import hashlib
import re
from .type_intent_provider_provenance import (
    _module_import_alias_candidates as _module_import_alias_candidates,
    _module_path_controls_target as _module_path_controls_target,
    _module_has_dynamic_capability_access as _module_has_dynamic_capability_access,
    _capability_reflection_names as _capability_reflection_names,
)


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
