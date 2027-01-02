"""Leaf AST oracle, constant-folding, and callback-registry helpers without cycles."""

from __future__ import annotations

import ast
import operator
from typing import Any

from .ast_leaf_audit import (
    _body_nodes as _body_nodes,
    _bound_names_pure as _bound_names_pure,
    _security_finding as _security_finding,
)
from .security_effect_audit import _direct_ast_children

_UNKNOWN_CONSTANT = object()


def _security_scope_local_names(scope):
    body = getattr(scope, "body", [])
    statements = body if isinstance(body, list) else [body]
    globals_declared, nonlocals_declared = set(), set()
    nested = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    stack = [s for s in statements if isinstance(s, ast.AST)]
    bound = {name for s in stack for name in _bound_names_pure(s)}
    while stack:
        node = stack.pop()
        if isinstance(node, nested):
            continue
        if isinstance(node, ast.Global):
            globals_declared.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            nonlocals_declared.update(node.names)
        else:
            stack.extend(_direct_ast_children(node))
    return bound - globals_declared - nonlocals_declared


def _keyword(call, name, position=None):
    value = next((item.value for item in call.keywords if item.arg == name), None)
    if value is None and position is not None and len(call.args) > position:
        return call.args[position]
    return value


def _unparse_name(node: ast.AST | None) -> str:
    return ast.unparse(node) if node is not None else ""


def _resolve_unparsed(node: ast.AST | None, aliases: dict[str, str]) -> str:
    name = _unparse_name(node)
    head, dot, tail = name.partition(".")
    return aliases.get(head, head) + dot + tail


def _lexical_nodes(node: ast.AST):
    yield node
    for child in _direct_ast_children(node):
        yield from _body_nodes(child)


def _reachable_scope_nodes(statements):
    for statement in statements:
        if isinstance(statement, ast.For):
            yield from _reachable_scope_nodes(statement.body)
        elif isinstance(
            statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            yield statement
        else:
            yield from _lexical_nodes(statement)


def _is_docstring(node: ast.stmt) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    )


def _boolean_operation_value(node: ast.BoolOp, known: dict[str, Any]) -> Any:
    stop = isinstance(node.op, ast.Or)
    for expression in node.values:
        value = _constant_value(expression, known)
        if value is _UNKNOWN_CONSTANT or bool(value) is stop:
            return value
    return value


def _comparison_value(node: ast.Compare, known: dict[str, Any]) -> Any:
    if len(node.ops) != 1:
        return _UNKNOWN_CONSTANT
    left = _constant_value(node.left, known)
    right = _constant_value(node.comparators[0], known)
    if left is _UNKNOWN_CONSTANT or right is _UNKNOWN_CONSTANT:
        return _UNKNOWN_CONSTANT
    operations = {
        ast.Eq: operator.eq,
        ast.NotEq: operator.ne,
        ast.Is: operator.is_,
        ast.IsNot: operator.is_not,
        ast.Lt: operator.lt,
        ast.LtE: operator.le,
        ast.Gt: operator.gt,
        ast.GtE: operator.ge,
        ast.In: lambda value, container: operator.contains(container, value),
        ast.NotIn: lambda value, container: not operator.contains(container, value),
    }
    function = operations.get(type(node.ops[0]))
    if function is None:
        return _UNKNOWN_CONSTANT
    try:
        return function(left, right)
    except (TypeError, ValueError):
        return _UNKNOWN_CONSTANT


def _constant_truth_value(node: ast.expr, known: dict[str, Any]) -> bool | None:
    value = _constant_value(node, known)
    return None if value is _UNKNOWN_CONSTANT else bool(value)


def _constant_value(node: ast.expr, known: dict[str, Any] | None = None) -> Any:
    known = known or {}
    if isinstance(node, ast.Name):
        return known.get(node.id, _UNKNOWN_CONSTANT)
    if isinstance(node, ast.Attribute):
        return known.get(ast.dump(node), _UNKNOWN_CONSTANT)
    if isinstance(node, ast.BinOp):
        return _constant_binary_value(node, known)
    if isinstance(node, ast.BoolOp):
        return _boolean_operation_value(node, known)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        truth = _constant_truth_value(node.operand, known)
        return _UNKNOWN_CONSTANT if truth is None else not truth
    if isinstance(node, ast.Compare):
        return _comparison_value(node, known)
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, RecursionError):
        return _UNKNOWN_CONSTANT


def _constant_binary_value(node: ast.BinOp, known: dict[str, Any]) -> Any:
    """Fold small numeric expressions without evaluating arbitrary Python."""
    left = _constant_value(node.left, known)
    right = _constant_value(node.right, known)
    if (
        left is _UNKNOWN_CONSTANT
        or right is _UNKNOWN_CONSTANT
        or type(left) not in {int, float}
        or type(right) not in {int, float}
        or abs(left) > 1_000_000_000_000
        or abs(right) > 1_000_000_000_000
    ):
        return _UNKNOWN_CONSTANT
    operations = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.FloorDiv: operator.floordiv,
        ast.Mod: operator.mod,
        ast.Pow: operator.pow,
    }
    function = operations.get(type(node.op))
    if function is None or (isinstance(node.op, ast.Pow) and abs(right) > 12):
        return _UNKNOWN_CONSTANT
    try:
        value = function(left, right)
    except (ArithmeticError, OverflowError, TypeError, ValueError):
        return _UNKNOWN_CONSTANT
    if type(value) not in {int, float} or abs(value) > 1_000_000_000_000:
        return _UNKNOWN_CONSTANT
    return value


def _registered_callback_functions(functions, aliases):
    local_names = {fn.name for fn in functions}
    used = {
        dec.id
        for fn in functions
        for dec in fn.decorator_list
        if isinstance(dec, ast.Name)
        and _resolve_unparsed(dec, aliases) == dec.id
        and dec.id in local_names
    }
    if len(used) != 1:
        return None
    name = next(iter(used))
    register = [fn for fn in functions if fn.name == name]
    callbacks = [
        fn
        for fn in functions
        if len(fn.decorator_list) == 1
        and isinstance(fn.decorator_list[0], ast.Name)
        and fn.decorator_list[0].id == name
    ]
    if len(register) != 1 or not callbacks:
        return None
    return register[0], callbacks


def _closed_registered_callback_functions(functions, aliases, registry):
    """Select one local registrar by its exact append body, allowing stacked names."""
    names = {
        decorator.id
        for function in functions
        for decorator in function.decorator_list
        if isinstance(decorator, ast.Name)
        and _resolve_unparsed(decorator, aliases) == decorator.id
    }
    candidates = []
    for name in names:
        definitions = [function for function in functions if function.name == name]
        if len(definitions) != 1:
            continue
        register = definitions[0]
        if not (
            isinstance(register, ast.AsyncFunctionDef)
            or isinstance(register, ast.FunctionDef)
            and _callback_registration_body(register, registry) is not None
        ):
            continue
        callbacks = [
            function
            for function in functions
            if any(
                isinstance(decorator, ast.Name) and decorator.id == name
                for decorator in function.decorator_list
            )
        ]
        if len(callbacks) == 1 and callbacks[0] is not register:
            candidates.append((register, callbacks))
    return candidates[0] if len(candidates) == 1 else None


def _callback_registration_body(register, registry):
    if isinstance(register, ast.AsyncFunctionDef) or register.decorator_list:
        return None
    params = [arg.arg for arg in [*register.args.posonlyargs, *register.args.args]]
    statements = [s for s in register.body if not _is_docstring(s)]
    if len(params) != 1 or len(statements) != 2:
        return None
    append, returned = statements
    valid_append = (
        isinstance(append, ast.Expr)
        and isinstance(append.value, ast.Call)
        and isinstance(append.value.func, ast.Attribute)
        and append.value.func.attr == "append"
        and isinstance(append.value.func.value, ast.Name)
        and append.value.func.value.id == registry
        and len(append.value.args) == 1
        and isinstance(append.value.args[0], ast.Name)
        and append.value.args[0].id == params[0]
        and not append.value.keywords
    )
    valid_return = (
        isinstance(returned, ast.Return)
        and isinstance(returned.value, ast.Name)
        and returned.value.id == params[0]
    )
    return append if valid_append and valid_return else None


def _registry_noop_lambda(node):
    args = node.args if isinstance(node, ast.Lambda) else None
    return bool(
        args
        and len(args.args) == 1
        and not any(
            (
                args.posonlyargs,
                args.kwonlyargs,
                args.defaults,
                args.kw_defaults,
                args.vararg,
                args.kwarg,
            )
        )
        and isinstance(node.body, ast.Constant)
        and node.body.value is None
    )


def _registry_identity_lambda(node, parameter):
    args = node.args if isinstance(node, ast.Lambda) else None
    return bool(
        args
        and len(args.args) == 1
        and args.args[0].arg == parameter
        and not any(
            (
                args.posonlyargs,
                args.kwonlyargs,
                args.defaults,
                args.kw_defaults,
                args.vararg,
                args.kwarg,
            )
        )
        and isinstance(node.body, ast.Name)
        and node.body.id == parameter
    )


def _registered_callback_args(function):
    args = function.args
    return (
        len(args.args) == 1
        and not any(
            (
                args.posonlyargs,
                args.kwonlyargs,
                args.vararg,
                args.kwarg,
                args.defaults,
                args.kw_defaults,
            )
        )
        and args.args[0].annotation is None
        and function.returns is None
    )


def _registry_noop_decorator(function):
    if (
        not isinstance(function, ast.FunctionDef)
        or function.decorator_list
        or getattr(function, "type_params", ())
        or not _registered_callback_args(function)
    ):
        return False
    body = [statement for statement in function.body if not _is_docstring(statement)]
    return (
        len(body) == 1
        and isinstance(body[0], ast.Return)
        and _registry_noop_lambda(body[0].value)
    )


def _registry_callback_decorators_inert(register, callback, functions):
    decorators = callback.decorator_list
    if (
        not decorators
        or not isinstance(decorators[0], ast.Name)
        or decorators[0].id != register.name
    ):
        return False
    wrappers = [
        function for function in functions if function not in (register, callback)
    ]
    extra = decorators[1:]
    if len(wrappers) != len(extra):
        return False
    if not extra:
        return True
    if any(not isinstance(decorator, ast.Name) for decorator in extra):
        return False
    wrapper_names = {decorator.id for decorator in extra}
    return (
        len(wrapper_names) == len(extra)
        and wrapper_names == {function.name for function in wrappers}
        and all(_registry_noop_decorator(function) for function in wrappers)
    )


def _registry_swallowed_assertion(test, callback, call):
    module = getattr(test, "_oracle_module", None)
    provider_mutation = module is not None and any(
        isinstance(node, ast.Call)
        and ast.unparse(node.func).rsplit(".", 1)[-1] in {"setattr", "delattr"}
        for node in ast.walk(module)
    )
    if (
        module is None
        or {"AssertionError", "__builtins__", "*"}
        & (_security_scope_local_names(test) | _security_scope_local_names(module))
        or any(
            arg and arg.arg == "AssertionError"
            for arg in [
                *test.args.posonlyargs,
                *test.args.args,
                *test.args.kwonlyargs,
                test.args.vararg,
                test.args.kwarg,
            ]
        )
        or provider_mutation
        or any(
            isinstance(node, ast.Attribute)
            and node.attr == "AssertionError"
            and isinstance(node.ctx, (ast.Store, ast.Del))
            for node in ast.walk(module)
        )
    ):
        return False
    body = [stmt for stmt in callback.body if not _is_docstring(stmt)]
    if not (len(body) == 1 and isinstance(body[0], ast.Assert) and body[0].msg is None):
        return False
    compare = body[0].test
    if not (
        isinstance(compare, ast.Compare)
        and len(compare.ops) == 1
        and isinstance(compare.ops[0], (ast.Eq, ast.NotEq))
        and len(compare.comparators) == 1
    ):
        return False
    if len(callback.args.args) != 1 or len(call.args) != 1 or call.keywords:
        return False
    left, right, actual = compare.left, compare.comparators[0], call.args[0]
    name, literal = (left, right) if isinstance(left, ast.Name) else (right, left)
    return (
        isinstance(name, ast.Name)
        and name.id == callback.args.args[0].arg
        and isinstance(literal, ast.Constant)
        and isinstance(actual, ast.Constant)
        and type(literal.value) is type(actual.value)
        and type(actual.value) in (type(None), bool, int, float, str, bytes)
    )


def _empty_callback_registries(test):
    return [
        node
        for node in test.body
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and isinstance(node.value, ast.List)
        and not node.value.elts
    ]


def _callback_registry_selection(test, functions, aliases, closed):
    initializers = _empty_callback_registries(test)
    if closed and not initializers:
        return None
    if closed:
        sync_functions = [
            node for node in functions if isinstance(node, ast.FunctionDef)
        ]
        pair = _registered_callback_functions(sync_functions, aliases)
        if pair is None or len(pair[1]) != 1:
            pair = _closed_registered_callback_functions(
                functions, aliases, initializers[0].targets[0].id
            )
    else:
        pair = _registered_callback_functions(
            [node for node in functions if isinstance(node, ast.FunctionDef)], aliases
        )
    if pair is None:
        return None
    register, callbacks = pair
    if closed:
        initializers = [node for node in initializers if node.lineno < register.lineno]
    valid_counts = (len(functions), len(callbacks)) in {(2, 1), (3, 1)}
    if len(initializers) != 1 or closed and not valid_counts:
        return None
    initial = initializers[0]
    if initial.lineno >= register.lineno or any(
        register.lineno >= fn.lineno for fn in callbacks
    ):
        return None
    return initial, register, callbacks


def _callback_registry_context(test, aliases, *, closed=False, inert_kind=None):
    if (
        not isinstance(test, ast.FunctionDef)
        or closed
        and sum(1 for _ in ast.walk(test)) > 512
    ):
        return None
    functions = [
        node
        for node in test.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    selection = _callback_registry_selection(test, functions, aliases, closed)
    if selection is None:
        return None
    initial, register, callbacks = selection
    if closed:
        callback = callbacks[0]
        if (
            register is callback
            or register.decorator_list
            or not callback.body
            or not _registry_callback_decorators_inert(register, callback, functions)
            or not _registered_callback_args(register)
            or not _registered_callback_args(callback)
            or inert_kind is None
        ):
            return None
        state = inert_kind(test, register, initial.targets[0].id, callback, functions)
        if state is None:
            return None
    else:
        state = None
    return initial, initial.targets[0].id, register, callbacks, functions, state


_CALLBACK_REGISTRY_HELPERS = (
    _callback_registry_context,
    _registered_callback_args,
    _registry_noop_lambda,
    _registry_swallowed_assertion,
    _callback_registration_body,
    _registered_callback_functions,
    _closed_registered_callback_functions,
    _registry_identity_lambda,
    _registry_noop_decorator,
    _registry_callback_decorators_inert,
    _empty_callback_registries,
    _callback_registry_selection,
    _is_docstring,
)


def _test_nodes(test: ast.AST):
    stack = list(getattr(test, "body", ()))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            stack.extend(ast.iter_child_nodes(node))


def _virtual_default(value, defaults):
    if not isinstance(value, ast.IfExp) or not isinstance(value.test, ast.Compare):
        return None
    test = value.test
    if len(test.ops) != 1 or not isinstance(test.ops[0], ast.Is):
        return None
    if len(test.comparators) != 1 or not isinstance(test.comparators[0], ast.Constant):
        return None
    if (
        test.comparators[0].value is not None
        or _unparse_name(test.left) not in defaults
    ):
        return None
    if _unparse_name(value.orelse) != _unparse_name(test.left):
        return None
    name = _unparse_name(value.body)
    return name.removeprefix("self.") if name.startswith("self.") else None


def _virtual_init_supported(init, invoke):
    if init is None or invoke is None:
        return False
    if init.decorator_list or invoke.decorator_list:
        return False
    if init.args.vararg or init.args.kwarg or init.args.kwonlyargs:
        return False
    return not any(
        not isinstance(item, (ast.Assign, ast.AnnAssign, ast.Pass))
        for item in init.body
    )


def _virtual_init_bindings(init, defaults):
    bindings, invalid = {}, set()
    for node in ast.walk(init):
        if not isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete)):
            continue
        targets = (
            node.targets
            if isinstance(node, (ast.Assign, ast.Delete))
            else [node.target]
        )
        for target in targets:
            name = _unparse_name(target)
            if not name.startswith("self."):
                continue
            if (
                name in bindings
                or not isinstance(node, ast.Assign)
                or node not in init.body
            ):
                invalid.add(name)
            bindings[name] = _virtual_default(getattr(node, "value", None), defaults)
    return bindings, invalid


def _virtual_scope_guards(invoke):
    guards = []
    for item in invoke.body:
        if not isinstance(item, ast.If) or not any(
            isinstance(n, ast.Return) for n in item.body
        ):
            continue
        test = item.test
        if (
            not isinstance(test, ast.Compare)
            or len(test.ops) != 1
            or not isinstance(test.ops[0], ast.NotEq)
        ):
            return None
        left = test.left
        if not isinstance(left, ast.Subscript) or not isinstance(left.value, ast.Name):
            return None
        if (
            not isinstance(left.slice, ast.Constant)
            or len(test.comparators) != 1
            or not isinstance(test.comparators[0], ast.Constant)
            or not isinstance(left.slice.value, str)
            or type(test.comparators[0].value) not in (str, int, bool, type(None))
        ):
            return None
        parameters = [
            arg.arg for arg in [*invoke.args.posonlyargs, *invoke.args.args][1:]
        ]
        if left.value.id not in parameters:
            return None
        guards.append(
            {
                "index": parameters.index(left.value.id),
                "parameter": left.value.id,
                "key": left.slice.value,
                "value": test.comparators[0].value,
            }
        )
    return guards


def _virtual_binding_mutations(methods, bindings):
    return {
        _unparse_name(node)
        for name, method in methods.items()
        if name != "__init__"
        for node in ast.walk(method)
        if isinstance(node, ast.Attribute)
        and isinstance(node.ctx, (ast.Store, ast.Del))
        and _unparse_name(node) in bindings
    }


def _awaited_virtual_bindings(invoke, bindings, invalid, methods, aliases, effective):
    resolved = set()
    for node in _test_nodes(invoke):
        if not isinstance(node, ast.Await) or not isinstance(node.value, ast.Call):
            continue
        name = _unparse_name(node.value.func)
        method = bindings.get(name)
        if name not in invalid and method in methods and effective(node.value, aliases):
            resolved.add(method)
    return resolved


def virtual_dispatch_defaults(methods, aliases, effective):
    """Summarize an omitted-argument virtual method binding, never execute it."""
    init, invoke = methods.get("__init__"), methods.get("__call__")
    if not _virtual_init_supported(init, invoke):
        return {}
    arguments = [*init.args.posonlyargs, *init.args.args][1:]
    defaults = {
        item.arg
        for item, value in zip(
            arguments[-len(init.args.defaults) :], init.args.defaults
        )
        if isinstance(value, ast.Constant) and value.value is None
    }
    required = len(arguments) - len(init.args.defaults)
    bindings, invalid = _virtual_init_bindings(init, defaults)
    invalid.update(_virtual_binding_mutations(methods, bindings))
    resolved = _awaited_virtual_bindings(
        invoke, bindings, invalid, methods, aliases, effective
    )
    guards = _virtual_scope_guards(invoke)
    return (
        {"methods": sorted(resolved), "required_arguments": required, "guards": guards}
        if resolved and guards is not None
        else {}
    )
