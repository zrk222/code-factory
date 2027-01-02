"""Leaf AST and protocol helpers shared across verification modules without cycles."""

from __future__ import annotations

import ast
import re
from typing import Any

from . import fast_ast_nodes
from .implementation_audit import _push_ast_children, _stock_ast_fields
from .security_effect_audit import _binding_name, _iter_ast_nodes
from .test_callback_closure import _collect_import_bound_names
from .type_intent_provider_provenance import (
    _capability_reflection_names,
    _module_has_dynamic_capability_access,
    _module_import_alias_candidates,
    _module_path_controls_target,
)

MAX_AST_NODES = 20_000
_ASYNC_RUNNER_MAX_FIXTURES = 16
_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _is_sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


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


def _bounded_ast_nodes(scope):
    """Walk an AST only up to the shared proof node limit."""
    return fast_ast_nodes(scope, limit=MAX_AST_NODES)


def _leftmost_name(node):
    """Return the root Name in a dotted expression, if one exists."""
    while isinstance(node, ast.Attribute):
        node = node.value
    return node if isinstance(node, ast.Name) else None


def _async_runner_docstring(body):
    """Return whether a function begins with a string docstring."""
    return bool(
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    )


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


def _async_runner_fixture_import_name(statement, value):
    """Return the root name of a supported pytest fixture expression."""
    if isinstance(value, ast.Name):
        return value.id
    return getattr(value.value, "id", "") if isinstance(value, ast.Attribute) else ""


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


def _module_api_use_is_closed(node, parent, parents, module, audit):
    """Require a callable API reference to be invoked or consumed by a fixture."""
    return bool(
        isinstance(node, (ast.Name, ast.Attribute))
        and isinstance(parent, ast.Call)
        and parent.func is node
        or _module_api_use_is_fixture_parameter(node, parents, module, audit)
    )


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


def _module_import_aliases_are_closed(
    module,
    target_module,
    audit,
    *,
    api=None,
    effect_nodes=None,
    nodes=None,
    parents=None,
):
    """Fail closed on equivalent imported modules that can mutate this API."""
    if not isinstance(module, ast.Module) or not isinstance(target_module, str):
        return False
    nodes = _bounded_ast_nodes(module) if nodes is None else nodes
    if nodes is None:
        return False
    parents = _ast_parent_map(nodes) if parents is None else parents
    candidates = []
    for statement in nodes:
        if (
            bindings := _module_import_alias_candidates(statement, target_module, api)
        ) is None:
            return False
        candidates.extend((statement, b, p, o) for b, p, o in bindings)
    effects = nodes if effect_nodes is None else effect_nodes
    return (
        bool(candidates)
        and not _module_has_dynamic_capability_access(effects)
        and all(
            _module_import_alias_is_closed(
                module, c, target_module, parents, audit, api
            )
            for c in candidates
        )
    )


def _collect_comp_targets(node: ast.AST, targets: set[int]) -> None:
    for generator in node.generators:
        for target in _iter_ast_nodes(generator.target):
            if isinstance(target, ast.Name):
                targets.add(id(target))


def _bound_names_pure(statement: ast.AST) -> set[str]:
    """Compute AST names bound by a single statement without cyclic imports."""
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
    return _walk_bound_names(statement, skip)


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


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _name(node.value)
        return f"{parent}.{node.attr}" if parent else ""
    return ""


_BODY_SKIP = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _body_nodes(node: ast.AST):
    """Nested functions/classes/lambdas are not calls in the inspected body."""
    ast_cls, list_cls, skip = ast.AST, list, _BODY_SKIP
    stack = [node]
    pop, append = stack.pop, stack.append
    while stack:
        current = pop()
        yield current
        if isinstance(current, skip) or not (fields := current._fields):
            continue
        ndict = current.__dict__
        for field in reversed(fields):
            val = ndict.get(field)
            if type(val) is list_cls:
                for child in reversed(val):
                    if isinstance(child, ast_cls):
                        append(child)
            elif isinstance(val, ast_cls):
                append(val)


def _security_finding(
    code: str, path: str, node: ast.AST, message: str, severity: str, **facts: Any
) -> dict[str, Any]:
    finding = {
        "code": code,
        "severity": severity,
        "path": path,
        "line": int(getattr(node, "lineno", 0) or 0),
        "column": int(getattr(node, "col_offset", 0) or 0),
        "message": message,
        "facts": facts,
    }
    end_line = getattr(node, "end_lineno", None)
    end_column = getattr(node, "end_col_offset", None)
    if (
        type(end_line) is int
        and type(end_column) is int
        and end_line >= finding["line"]
        and end_column >= 0
        and (end_line > finding["line"] or end_column >= finding["column"])
    ):
        finding["end_line"] = end_line
        finding["end_column"] = end_column
    return finding
