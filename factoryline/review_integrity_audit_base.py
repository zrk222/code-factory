"""Lower-layer helpers re-exported by the ``audit_log_flow``, ``review_integrity``, ``security_configuration`` analyzers."""

from __future__ import annotations

from .runtime_integrity_audit_base import _late_module
import ast
from .import_context_audit_base import (
    _security_scope_local_names as _security_scope_local_names,
)
from .security_effect_audit import _security_module_scope as _security_module_scope
from typing import Any
from . import _source_binding_helpers as _package_source_binding_helpers


source_signature, bind_source_call = _package_source_binding_helpers()


def source_binding_helpers():
    """Return the deduplicated package source-binding helpers plus source-call signature and binding utilities."""
    helpers = (*_package_source_binding_helpers(), source_signature, bind_source_call)
    return tuple(dict.fromkeys(helpers))


def _name(node: ast.AST | None) -> str:
    return ast.unparse(node) if node is not None else ""


def _resolve(node: ast.AST | None, aliases: dict[str, str]) -> str:
    name = _name(node)
    head, dot, tail = name.partition(".")
    return aliases.get(head, head) + dot + tail


def _click_provider_escapes(module, aliases):
    roots = {name for name, value in aliases.items() if value == "click"}
    commands = {name for name, value in aliases.items() if value == "click.command"}
    if not roots:
        return True
    nodes = tuple(ast.walk(module))
    calls = {node.func for node in nodes if isinstance(node, ast.Call)}
    parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
    from .test_callback_closure import _click_provider_node_escapes

    return any(
        _click_provider_node_escapes(node, roots, commands, calls, parents)
        for node in nodes
    )


def _lexical_nodes(node: ast.AST):
    from .security_effect_audit import _direct_ast_children
    from .review_audits_base import _body_nodes

    yield node
    for child in _direct_ast_children(node):
        yield from _body_nodes(child)


def _direct_vacuous_assertions(node, aliases, vacuous_check, remember):
    body = getattr(node, "body", None)
    if not isinstance(body, list):
        return set()
    known, vacuous = {}, set()
    for statement in body:
        if isinstance(statement, ast.Assert):
            if vacuous_check(statement.test, known):
                vacuous.add(id(statement))
            continue
        remember(statement, known)
    return vacuous


def _oracle_bound_names(statement: ast.AST) -> set[str]:
    from .review_audits_base import _body_nodes
    from .import_context_audit_base import _bound_names

    names = _bound_names(statement)
    for child in _body_nodes(statement):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(child.name)
        if isinstance(child, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in [*child.args.defaults, *child.args.kw_defaults]:
                if default is not None:
                    names.update(_oracle_bound_names(default))
    return names


def _registered_callback_functions(functions, aliases):
    local_names = {fn.name for fn in functions}
    used = {
        dec.id
        for fn in functions
        for dec in fn.decorator_list
        if isinstance(dec, ast.Name)
        and _resolve(dec, aliases) == dec.id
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
        and _resolve(decorator, aliases) == decorator.id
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


def _is_docstring(node: ast.stmt) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    )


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


def _targets(stmt: ast.AST) -> list[str]:
    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
    return [
        n.id
        for t in targets
        for n in ast.walk(t)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
    ]


def mock_patch_dict_slot(
    receiver,
    root,
    assertion,
    aliases,
    nodes,
    constructors,
    normalize,
    rebound,
    effective,
    root_name,
):
    """Prove an unchanged literal Mock slot inside a resolved patch.dict context."""
    while isinstance(receiver, ast.Attribute):
        receiver = receiver.value
    if (
        not isinstance(receiver, ast.Subscript)
        or root_name(receiver.value, None, {}) != root
        or not isinstance(receiver.slice, ast.Constant)
    ):
        return False
    context = _patch_dict_context(root, assertion, aliases, nodes, normalize, rebound)
    return context is not None and _literal_mock_slot(
        root,
        receiver.slice.value,
        context,
        assertion,
        aliases,
        nodes,
        constructors,
        normalize,
        rebound,
        effective,
    )


def _patch_dict_context(root, assertion, aliases, nodes, normalize, rebound):
    ancestors = getattr(assertion, "_oracle_ancestors", ())
    for node in nodes:
        if not isinstance(node, ast.With) or not any(
            parent is node for parent, _ in ancestors
        ):
            continue
        for item in node.items:
            call = item.context_expr
            if (
                not isinstance(call, ast.Call)
                or normalize(call, aliases) != "unittest.mock.patch.dict"
                or len(call.args) not in {1, 2}
                or call.keywords
                or not isinstance(call.args[-1], ast.Name)
                or call.args[-1].id != root
                or rebound(nodes, root, call.lineno, assertion.lineno)
            ):
                continue
            return call
    return None


def _literal_mock_slot(
    root,
    key,
    context,
    assertion,
    aliases,
    nodes,
    constructors,
    normalize,
    rebound,
    effective,
):
    for statement in nodes:
        if not isinstance(statement, ast.Assign) or statement.lineno >= context.lineno:
            continue
        if not any(
            isinstance(target, ast.Name) and target.id == root
            for target in statement.targets
        ):
            continue
        if not isinstance(statement.value, ast.Dict) or not effective(
            statement, aliases
        ):
            return False
        if rebound(nodes, root, statement.lineno, assertion.lineno):
            return False
        if not _mapping_use_is_confined(root, statement, context, assertion, nodes):
            return False
        keys = [
            node.value
            for node in statement.value.keys
            if isinstance(node, ast.Constant)
        ]
        if len(keys) != len(statement.value.keys) or len(set(keys)) != len(keys):
            return False
        return any(
            isinstance(key_node, ast.Constant)
            and key_node.value == key
            and isinstance(value, ast.Call)
            and normalize(value, aliases) in constructors
            for key_node, value in zip(statement.value.keys, statement.value.values)
        )
    return False


def _mapping_use_is_confined(root, statement, context, assertion, nodes):
    allowed = context.args[-1] if context.args else None
    start = (statement.end_lineno, statement.end_col_offset)
    end = (assertion.lineno, assertion.col_offset)
    return not any(
        isinstance(node, ast.Name)
        and node.id == root
        and isinstance(node.ctx, ast.Load)
        and start < (node.lineno, node.col_offset) < end
        and node is not allowed
        for item in nodes
        for node in ast.walk(item)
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


def _source_name_aliases(
    scope: ast.AST, roots: set[str], endpoint: ast.AST
) -> set[str]:
    """Resolve simple local Name aliases established before an AST endpoint."""
    aliases = set(roots)
    boundary = endpoint.lineno, endpoint.col_offset
    statements = sorted(
        (
            node
            for node in _test_nodes(scope)
            if isinstance(node, (ast.Assign, ast.AnnAssign))
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )
    for statement in statements:
        if (statement.lineno, statement.col_offset) >= boundary:
            break
        targets = set(_targets(statement)) - roots
        value = getattr(statement, "value", None)
        if isinstance(value, ast.Name) and value.id in aliases:
            aliases.update(targets)
        else:
            aliases.difference_update(targets)
    return aliases


def _virtual_default(value, defaults):
    if not isinstance(value, ast.IfExp) or not isinstance(value.test, ast.Compare):
        return None
    test = value.test
    if len(test.ops) != 1 or not isinstance(test.ops[0], ast.Is):
        return None
    if len(test.comparators) != 1 or not isinstance(test.comparators[0], ast.Constant):
        return None
    if test.comparators[0].value is not None or _name(test.left) not in defaults:
        return None
    if _name(value.orelse) != _name(test.left):
        return None
    name = _name(value.body)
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
            name = _name(target)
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
        _name(node)
        for name, method in methods.items()
        if name != "__init__"
        for node in ast.walk(method)
        if isinstance(node, ast.Attribute)
        and isinstance(node.ctx, (ast.Store, ast.Del))
        and _name(node) in bindings
    }


def _awaited_virtual_bindings(invoke, bindings, invalid, methods, aliases, effective):
    resolved = set()
    for node in _test_nodes(invoke):
        if not isinstance(node, ast.Await) or not isinstance(node.value, ast.Call):
            continue
        name = _name(node.value.func)
        method = bindings.get(name)
        if name not in invalid and method in methods and effective(node.value, aliases):
            resolved.add(method)
    return resolved


def _invalidate_mutable_constants(statement, known):
    from .review_audits_base import _body_nodes

    if any(
        isinstance(item, (ast.Call, ast.Subscript)) for item in _body_nodes(statement)
    ):
        for name, prior in list(known.items()):
            if isinstance(prior, (list, dict, set, tuple)):
                known.pop(name, None)


def remember_direct_constant_assignment(
    statement: ast.stmt, known: dict[str, Any]
) -> None:
    """Preserve the existing direct-assignment constant-folding behavior."""
    from .review_audits_base import _UNKNOWN_CONSTANT, _constant_value
    from .import_context_audit_base import _bound_names

    targets: list[ast.expr] = []
    value: Any = _UNKNOWN_CONSTANT
    _invalidate_mutable_constants(statement, known)
    if isinstance(statement, ast.Assign):
        value = _constant_value(statement.value, known)
        targets = statement.targets
    elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
        value = _constant_value(statement.value, known)
        targets = [statement.target]
    for name in _bound_names(statement):
        known.pop(name, None)
    if value is _UNKNOWN_CONSTANT:
        return
    for target in targets:
        if isinstance(target, ast.Name):
            known[target.id] = value


def _security_flow_bindings(node, aliases):
    """Read unconditional preceding bindings; uncertain branches invalidate them."""
    scope = getattr(node, "_security_lexical_scope", None) or getattr(
        node, "_oracle_scope", None
    )
    if scope is None:
        return dict(aliases), {}
    return _security_flow_scope_snapshots(scope, aliases).get(id(node), ({}, {}))


def _security_flow_scope_snapshots(scope, aliases):
    fast = getattr(scope, "_security_flow_fast", None)
    if fast is not None and fast[0] is aliases and len(aliases) == fast[1]:
        return fast[2]
    key = frozenset(aliases.items())
    cache = getattr(scope, "_security_flow_cache", {})
    if key not in cache:
        cache[key] = _security_flow_snapshots(scope, aliases)
        scope._security_flow_cache = cache
    res = cache[key]
    scope._security_flow_fast = (aliases, len(aliases), res)
    return res


def _security_scope_body(scope):
    if isinstance(
        scope,
        (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef),
    ):
        return scope.body
    if isinstance(scope, ast.Lambda):
        return [scope.body]
    return []


def _security_scope_initial(scope, aliases):
    if isinstance(scope, ast.Module):
        return {}, {}
    parent = getattr(scope, "_security_parent_scope", None)
    if parent is not None:
        _security_flow_scope_snapshots(parent, aliases)
    resolved, constants = _security_scope_base(scope, aliases)
    closure, shadowed = _security_scope_closure(scope)
    _security_remove_bindings(resolved, constants, shadowed)
    if closure is not None:
        resolved.update(closure[0])
        constants.update(closure[1])
    if getattr(scope, "_security_scope_kind", None) == "function":
        locals_ = (
            getattr(scope, "_security_local_names", set())
            | getattr(scope, "_security_parameter_names", set())
            | getattr(scope, "_security_nonlocal_names", set())
        )
        _security_remove_bindings(resolved, constants, locals_)
    return resolved, constants


def _security_scope_base(scope, aliases):
    if isinstance(scope, ast.ClassDef):
        seed = getattr(scope, "_security_scope_seed", ({}, {}))
        return dict(seed[0]), dict(seed[1])
    module = _security_module_scope(scope)
    if module is None:
        return {}, {}
    _security_flow_scope_snapshots(module, aliases)
    resolved, constants = getattr(module, "_security_flow_final", ({}, {}))
    return dict(resolved), dict(constants)


def _security_scope_closure(scope):
    closure = getattr(scope, "_security_closure_seed", None)
    closure_shadowed = getattr(scope, "_security_closure_shadowed", set())
    class_scope = getattr(scope, "_security_class_scope", None)
    if class_scope is not None:
        closure = getattr(class_scope, "_security_closure_seed", closure)
        closure_shadowed = getattr(
            class_scope, "_security_closure_shadowed", closure_shadowed
        )
    if closure is None and isinstance(scope, ast.ClassDef):
        closure = getattr(scope, "_security_scope_seed", None)
    return closure, closure_shadowed


def _security_remove_bindings(resolved, constants, names):
    for name in names:
        resolved.pop(name, None)
        constants.pop(name, None)


def _security_definition_seed(child, parent, resolved, constants, remaining):
    if isinstance(child, ast.ClassDef):
        child._security_scope_seed = (dict(resolved), dict(constants))
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            child._security_scope_shadowed = (
                set(getattr(parent, "_security_local_names", set()))
                | set(getattr(parent, "_security_parameter_names", set()))
                | set(getattr(parent, "_security_nonlocal_names", set()))
            )
        else:
            child._security_scope_shadowed = set()
    if not isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return
    from . import import_context_audit_base as audit

    stable_names = set(getattr(parent, "_security_local_names", set()))
    inherited_shadowed = set(getattr(parent, "_security_closure_shadowed", set()))
    stable_names.update(inherited_shadowed)
    shadowed_names = (
        stable_names
        | set(getattr(parent, "_security_parameter_names", set()))
        | set(getattr(parent, "_security_nonlocal_names", set()))
    )
    unstable = set(getattr(child, "_security_nonlocal_names", set()))
    for statement in remaining:
        unstable.update(audit._bound_names(statement))
    stable_names -= unstable
    child._security_closure_shadowed = shadowed_names
    child._security_closure_seed = (
        {name: resolved[name] for name in stable_names if name in resolved},
        {name: constants[name] for name in stable_names if name in constants},
    )


def _security_flow_snapshots(scope, aliases):
    from . import review_audits_base as audit

    resolved, constants = _security_scope_initial(scope, aliases)
    snapshots = {}
    body = _security_scope_body(scope)
    calls_by_statement = getattr(scope, "_security_calls_by_statement", {})
    for index, statement in enumerate(body):
        for call in calls_by_statement.get(id(statement), ()):
            snapshots[id(call)] = _security_flow_snapshot(call, resolved, constants)
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            _security_definition_seed(
                statement, scope, resolved, constants, body[index + 1 :]
            )
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            resolved.update(audit._security_aliases([statement]))
            continue
        _security_flow_assignment(statement, resolved, constants)
    scope._security_flow_final = (dict(resolved), dict(constants))
    return snapshots


def _security_flow_snapshot(node, resolved, constants):
    from . import review_audits_base as audit

    head = audit._call_name(node).split(".", 1)[0]
    shell = next((kw.value for kw in node.keywords if kw.arg == "shell"), None)
    names = {shell.id} if isinstance(shell, ast.Name) else set()
    return (
        {head: resolved[head]} if head in resolved else {},
        {name: constants[name] for name in names if name in constants},
    )


def _security_flow_factory_alias(value, resolved, call_name):
    if not isinstance(value, ast.Call):
        return None
    called = call_name(value.func)
    head, _, tail = called.partition(".")
    reference = resolved.get(head)
    if reference is None:
        return None
    factory = reference + ("." + tail if tail else "")
    if factory in {"logging.getLogger", "logging.Logger"}:
        return "logging.Logger"
    return factory if factory == "ruamel.yaml.YAML" else None


def _security_flow_assignment(statement, resolved, constants):
    from . import review_audits_base as audit, import_context_audit_base

    value = getattr(statement, "value", None)
    if isinstance(statement, (ast.Global, ast.Nonlocal)):
        for name in statement.names:
            resolved.pop(name, None)
            constants.pop(name, None)
        return
    name = audit._name(value) if isinstance(value, ast.AST) else ""
    head, _, tail = name.partition(".")
    reference = resolved.get(head)
    alias = reference + ("." + tail if tail else "") if reference else None
    factory_alias = _security_flow_factory_alias(value, resolved, audit._name)
    if factory_alias is not None:
        alias = factory_alias
    literal = value.value if isinstance(value, ast.Constant) else constants.get(name)
    bindings = import_context_audit_base._bound_names(statement)
    for binding in bindings:
        resolved.pop(binding, None)
        constants.pop(binding, None)
    if isinstance(statement, (ast.Assign, ast.AnnAssign)):
        targets = (
            statement.targets
            if isinstance(statement, ast.Assign)
            else [statement.target]
        )
        for target in targets:
            if not isinstance(target, ast.Name):
                continue
            if alias is not None:
                resolved[target.id] = alias
            if type(literal) is bool:
                constants[target.id] = literal


def shell_execution_enabled(node):
    """Return true only when shell execution is statically proven enabled."""
    from . import review_audits_base as audit

    shell = next((kw.value for kw in node.keywords if kw.arg == "shell"), None)
    if isinstance(shell, ast.Constant):
        return shell.value is True
    if not isinstance(shell, ast.Name):
        return False
    scope = getattr(node, "_security_lexical_scope", None)
    aliases = (
        audit._module_security_aliases(scope) if isinstance(scope, ast.Module) else {}
    )
    _resolved, constants = _security_flow_bindings(node, aliases)
    return constants.get(shell.id) is True


def weak_assertion_call_reason(node, aliases):
    """Explain weak assertion call shapes without changing their evidence class."""
    audit = _late_module("review_audits")

    if builtin_repr_type_check(node):
        return "repr type check does not verify the expected representation"
    if audit._click_callback_oracle(node, aliases) == "weak":
        return "invoked command callback exposes only a weak assertion"
    leaf = audit._normalized_call_name(node, aliases).rsplit(".", 1)[-1]
    return _weak_assertion_leaf_reason(node, leaf, aliases, audit)


def _weak_assertion_leaf_reason(node, leaf, aliases, audit):
    if leaf == "assertIsNotNone" or (
        leaf == "assertIs"
        and len(node.args) == 2
        and any(
            isinstance(arg, ast.Constant) and arg.value is None for arg in node.args
        )
    ):
        return "non-null assertion does not verify the expected behavior"
    if leaf in {"assert_called", "assert_called_once"}:
        weak_mock = not audit._mock_argument_oracle(node, aliases)
    else:
        weak_mock = leaf == "assert_called_once_with" and audit._mock_self_check(node)
    if weak_mock:
        return "mock invocation state does not verify its result or arguments"
    return None


def builtin_repr_type_check(node):
    """Match a repr type-only oracle only when its names resolve to builtins."""
    if not _builtin_repr_is_call(node, "isinstance", 2) or _builtin_repr_names_shadowed(
        node
    ):
        return False
    rendered, expected_type = node.args
    return (
        _builtin_repr_is_call(rendered, "repr", 1)
        and isinstance(expected_type, ast.Name)
        and expected_type.id == "str"
    )


def _builtin_repr_is_call(node, name, argument_count):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == name
        and len(node.args) == argument_count
        and not node.keywords
    )


def _builtin_repr_names_shadowed(node, names=None):
    from .review_audits_base import _scope_parameters

    builtin_names = names or {"isinstance", "repr", "str"}
    if builtin_names & set(getattr(node, "_security_shadowed_names", set())):
        return True
    scope = getattr(node, "_security_lexical_scope", None) or getattr(
        node, "_oracle_scope", None
    )
    if scope is None:
        return False
    scope_names = set(getattr(scope, "_security_local_names", set()))
    scope_names.update(_security_scope_local_names(scope))
    scope_names.update(getattr(scope, "_security_parameter_names", set()))
    scope_names.update(getattr(scope, "_security_nonlocal_names", set()))
    scope_names.update(_scope_parameters(scope))
    if builtin_names & scope_names:
        return True
    module = _security_module_scope(scope) or getattr(node, "_oracle_module", None)
    return bool(module and builtin_names & _security_scope_local_names(module))


def _canonical(node, aliases, expression=None):
    from .review_integrity_audit_base import _security_flow_bindings
    from .semantic_credential_sensor_audit_base import _security_scope_request_aliases
    from .review_audits_base import _name

    if expression is None:
        resolved, _ = _security_flow_bindings(node, aliases)
    else:
        resolved = _security_scope_request_aliases(
            getattr(node, "_security_lexical_scope", None),
            aliases,
            getattr(node, "_security_flow_statement", None),
        )
    raw = _name(node.func if expression is None else expression)
    head, _, tail = raw.partition(".")
    if head not in resolved or _relative_binding(node, head):
        return ""
    reference = resolved[head]
    return (
        raw
        if raw == reference or raw.startswith(reference + ".")
        else reference + ("." + tail if tail else "")
    )


def _relative_binding(node, head):
    from .security_effect_audit import _security_module_scope
    from .review_integrity_audit_base import _security_scope_body
    from .import_context_audit_base import _bound_names

    scope = getattr(node, "_security_lexical_scope", None)
    module = _security_module_scope(scope)
    for owner in (scope, module):
        relative = None
        for statement in _security_scope_body(owner):
            if owner is scope and statement is getattr(
                node, "_security_flow_statement", None
            ):
                break
            if isinstance(
                statement, (ast.Import, ast.ImportFrom)
            ) and head in _bound_names(statement):
                relative = bool(getattr(statement, "level", 0))
        if relative is not None:
            return relative
    return False
