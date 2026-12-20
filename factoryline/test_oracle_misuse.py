"""Bounded, source-local recognizers for concrete ineffective test oracles."""

from __future__ import annotations

from .late_binding_audit_base import _late_module
import ast

from . import review_integrity_audit_base as ri, test_callback_closure as callbacks
from hashlib import sha256
from pathlib import Path
from .test_oracle_misuse_audit_base import (
    _static_expression as _static_expression,
    always_truthy_assertion_reason as always_truthy_assertion_reason,
    weak_assertion_reason as weak_assertion_reason,
    _constant_truth_value as _constant_truth_value,
    _protocol_demand_summary as _protocol_demand_summary,
    _protocol_demand_visit as _protocol_demand_visit,
    _protocol_demand_target as _protocol_demand_target,
    _protocol_fresh_list_append as _protocol_fresh_list_append,
    _protocol_receiver_transfer as _protocol_receiver_transfer,
    _protocol_chain_bindings as _protocol_chain_bindings,
)
from .test_oracle_misuse_audit_base import (
    _BUILTIN_RANGE_CALL as _BUILTIN_RANGE_CALL,
    _inert_literal_call as _inert_literal_call,
    _inert_range_call as _inert_range_call,
    _inert_lambda_call as _inert_lambda_call,
    _static_inert_literal as _static_inert_literal,
    _inert_literal as _inert_literal,
    _inert_boolean_expression as _inert_boolean_expression,
    _inert_equality_expression as _inert_equality_expression,
    _inert_starred_list as _inert_starred_list,
    _inert_integer_arithmetic as _inert_integer_arithmetic,
    _inert_integer_operation as _inert_integer_operation,
    _inert_definition as _inert_definition,
    _captured_star_module_unambiguous as _captured_star_module_unambiguous,
    _closed_star_import_source as _closed_star_import_source,
    _module_namespace_access_closed as _module_namespace_access_closed,
    _completion_provider_captured as _completion_provider_captured,
    _docstring as _docstring,
    _local_bindings as _local_bindings,
    _source_profile_tree as _source_profile_tree,
    _source_none_guard as _source_none_guard,
    _source_virtual_call_is_hollow as _source_virtual_call_is_hollow,
    _source_callback_if as _source_callback_if,
    _source_virtual_test_case as _source_virtual_test_case,
    _source_method_completion as _source_method_completion,
    _source_scope_mapping_assignment as _source_scope_mapping_assignment,
    _source_self_method as _source_self_method,
    _source_virtual_base_closed as _source_virtual_base_closed,
    _source_test_call_values_closed as _source_test_call_values_closed,
    _source_virtual_init_bindings_closed as _source_virtual_init_bindings_closed,
    _source_module_creation_closed as _source_module_creation_closed,
    source_hollow_completion as source_hollow_completion,
    _source_callback_signature_closed as _source_callback_signature_closed,
    _source_import_rebinding as _source_import_rebinding,
    _source_partial_binding as _source_partial_binding,
    _source_callback_suite as _source_callback_suite,
    _source_profile_import_bound as _source_profile_import_bound,
    _source_import_binding_closed as _source_import_binding_closed,
    _source_forwarded_bindings as _source_forwarded_bindings,
    _source_call_actuals_closed as _source_call_actuals_closed,
    _source_virtual_dispatch_stmt as _source_virtual_dispatch_stmt,
    _source_callback_instance as _source_callback_instance,
    _source_callback_test_shape as _source_callback_test_shape,
    _source_callback_targets_closed as _source_callback_targets_closed,
    _source_scope_item_target as _source_scope_item_target,
    _source_callback_class_closed as _source_callback_class_closed,
    _source_method_signature_closed as _source_method_signature_closed,
    _source_virtual_order_closed as _source_virtual_order_closed,
    _source_virtual_constructors as _source_virtual_constructors,
    _source_partial_shape as _source_partial_shape,
    _source_class_methods as _source_class_methods,
    _source_assignment_target as _source_assignment_target,
    _source_test_import_closed as _source_test_import_closed,
    _source_literal_string_mapping as _source_literal_string_mapping,
    _source_virtual_call_binds as _source_virtual_call_binds,
    _source_profile_identity_closed as _source_profile_identity_closed,
    _source_virtual_test_flow as _source_virtual_test_flow,
    _source_virtual_dead_dispatch as _source_virtual_dead_dispatch,
    _source_virtual_class_closed as _source_virtual_class_closed,
    _source_class_creation_shape as _source_class_creation_shape,
    _source_method_reference_closed as _source_method_reference_closed,
    _source_callback_call as _source_callback_call,
    _source_virtual_call_binding as _source_virtual_call_binding,
    _source_virtual_dispatched_without_await as _source_virtual_dispatched_without_await,
    _source_arguments as _source_arguments,
    _source_safe_value as _source_safe_value,
    _source_virtual_hollow_test as _source_virtual_hollow_test,
    _source_callback_test as _source_callback_test,
    _source_callback_invocation as _source_callback_invocation,
    _source_virtual_guard_mismatch as _source_virtual_guard_mismatch,
    _source_callback_method_flow as _source_callback_method_flow,
    _source_init_completion_closed as _source_init_completion_closed,
    _source_virtual_test_shape as _source_virtual_test_shape,
    source_callback_flow_summary as source_callback_flow_summary,
    _source_init_value_closed as _source_init_value_closed,
    _source_callback_expression as _source_callback_expression,
    _source_test_definitions_closed as _source_test_definitions_closed,
    _source_virtual_signatures_closed as _source_virtual_signatures_closed,
    _source_plain_import_names as _source_plain_import_names,
    _source_virtual_scope_binding as _source_virtual_scope_binding,
    _source_virtual_dispatch_call as _source_virtual_dispatch_call,
    _source_name_rebound as _source_name_rebound,
    _source_virtual_scope_assignment as _source_virtual_scope_assignment,
    _source_formals_unique as _source_formals_unique,
    _source_default_closed as _source_default_closed,
    _source_virtual_weak_assertion as _source_virtual_weak_assertion,
    _source_virtual_constructor_bound as _source_virtual_constructor_bound,
    _source_method_defaults_closed as _source_method_defaults_closed,
    _source_virtual_empty_body as _source_virtual_empty_body,
    _source_single_import as _source_single_import,
    _source_virtual_call_values_closed as _source_virtual_call_values_closed,
    _source_callback_target_closed as _source_callback_target_closed,
    _source_virtual_scope_item_write as _source_virtual_scope_item_write,
    _source_virtual_test_calls as _source_virtual_test_calls,
    _source_virtual_return_branch as _source_virtual_return_branch,
    _source_virtual_base_structure as _source_virtual_base_structure,
    _source_virtual_guard_returns as _source_virtual_guard_returns,
    _source_module_statement_names as _source_module_statement_names,
    _source_callback_profile_hollow as _source_callback_profile_hollow,
    _source_virtual_scope_mapping as _source_virtual_scope_mapping,
    _source_init_assignment_closed as _source_init_assignment_closed,
    imported_testcase_subclasses as imported_testcase_subclasses,
    uninvoked_click_callback as uninvoked_click_callback,
)


def _exception_names():
    return (
        "BaseException",
        "Exception",
        "RuntimeError",
        "AssertionError",
        "ValueError",
        "TypeError",
        "Warning",
        "UserWarning",
        "DeprecationWarning",
    )


def discarded_comparison_reason(statement: ast.AST) -> str | None:
    """Explain a discarded comparison expression that never asserts or stores its result."""
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Compare):
        return (
            "comparison result is discarded instead of being asserted "
            "against an expectation"
        )
    return None


def retain_local_oracle_diagnostics(weak):
    """Retain only the selected local weak-oracle diagnostics from the broader weak-finding list."""
    prefixes = (
        "nonempty container assertion",
        "nonempty mapping assertion",
        "literal assertion is statically truthy",
        "comparison result is discarded",
        "local command callback with assertions is never invoked",
    )
    return [(child, reason) for child, reason in weak if reason.startswith(prefixes)]


def _builtins_completion_context():
    names = {name: f"builtins.{name}" for name in _exception_names()}
    bases = {
        "builtins.BaseException": None,
        "builtins.Exception": "builtins.BaseException",
    }
    bases.update(
        {name: "builtins.Exception" for name in names.values() if name not in bases}
    )
    for name in ("UserWarning", "DeprecationWarning"):
        bases[f"builtins.{name}"] = "builtins.Warning"
    names["range"] = "builtins.range"
    return names, bases


def _stored_names(module):
    stored = {
        n.id
        for n in ast.walk(module)
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))
    }
    for node in ast.walk(module):
        if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            if node.name:
                stored.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            stored.add(node.rest)
    return stored


def _module_bindings(module):
    definitions, imports = {}, {}
    for item in module.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            definitions[item.name] = definitions.get(item.name, 0) + 1
        if isinstance(item, ast.ImportFrom):
            for alias in item.names:
                if alias.name == "*":
                    exports = _closed_star_exports(module, item)
                    if exports is not None:
                        imports.update(
                            {name: [target] for name, target in exports.items()}
                        )
                        continue
                    for name in {*_exception_names(), "range", *imports}:
                        definitions[name] = definitions.get(name, 0) + 1
                    continue
                target = f"{item.module}.{alias.name}"
                imports.setdefault(alias.asname or alias.name, []).append(target)
        elif isinstance(item, ast.Import):
            for alias in item.names:
                imports.setdefault(
                    alias.asname or alias.name.split(".", 1)[0], []
                ).append(None)
    return definitions, imports


def _canonical_star_export(statement):
    if not isinstance(statement, ast.ImportFrom) or statement.level:
        return None
    if statement.module != "contextlib":
        return None
    exports = {}
    for alias in statement.names:
        name = alias.asname or alias.name
        if alias.name != "nullcontext" or name.startswith("_") or name in exports:
            return None
        exports[name] = "contextlib.nullcontext"
    return exports


def _closed_star_exports(module, statement):
    raw = _closed_star_import_source(module, statement)
    if not isinstance(raw, bytes) or not _completion_provider_captured(
        module, "contextlib"
    ):
        return None
    try:
        tree = ast.parse(raw)
    except (SyntaxError, ValueError, UnicodeDecodeError, RecursionError):
        return None
    exports = {}
    for item in tree.body:
        if _docstring(item) or isinstance(item, ast.Pass):
            continue
        selected = _canonical_star_export(item)
        if selected is None or exports.keys() & selected.keys():
            return None
        exports.update(selected)
    return exports


def _provider_transfer_target(statement):
    if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
        return None
    target = statement.targets[0]
    return target if isinstance(target, ast.Name) else None


def _provider_transfer_implicit_binding(node, name):
    if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return node.name == name
    if isinstance(node, ast.MatchMapping):
        return node.rest == name
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return name in node.names
    return False


def _provider_transfer_rebound(node, target, statement):
    if _provider_transfer_implicit_binding(node, target.id):
        return True
    if isinstance(node, ast.Name) and node.id == target.id:
        return isinstance(node.ctx, (ast.Store, ast.Del)) and node is not target
    if isinstance(node, ast.arg):
        return node.arg == target.id
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == target.id
    if isinstance(node, ast.alias):
        bound = node.asname or node.name.split(".", 1)[0]
        return bound == target.id and node.lineno > statement.lineno
    return False


def _provider_transfer_load_closed(node, parents, statement):
    call = parents.get(node)
    owner = parents.get(call)
    return (
        node.lineno > statement.lineno
        and isinstance(call, ast.Call)
        and call.func is node
        and isinstance(owner, ast.withitem)
        and owner.context_expr is call
    )


def _provider_transfer_closed(statement, module):
    target = _provider_transfer_target(statement)
    if target is None:
        return False
    parents = {
        child: node for node in ast.walk(module) for child in ast.iter_child_nodes(node)
    }
    for node in ast.walk(module):
        if _provider_transfer_rebound(node, target, statement):
            return False
        if (
            isinstance(node, ast.Name)
            and node.id == target.id
            and isinstance(node.ctx, ast.Load)
        ):
            if not _provider_transfer_load_closed(node, parents, statement):
                return False
    return True


def _completion_module_imports(module, provider):
    aliases = [
        alias
        for item in module.body
        if isinstance(item, ast.Import)
        for alias in item.names
    ]
    if any(alias.name.startswith(provider + ".") for alias in aliases):
        return None
    return [alias for alias in aliases if alias.name == provider]


def _provider_star_imports_closed(module, bound):
    for item in ast.walk(module):
        if not isinstance(item, ast.ImportFrom):
            continue
        if not any(alias.name == "*" for alias in item.names):
            continue
        exports = _closed_star_exports(module, item)
        if exports is None or bound in exports:
            return False
    return True


def _builtin_provider_reference_closed(outer, attr, in_test):
    if isinstance(outer, ast.ClassDef):
        return attr in outer.bases
    slots = {ast.Call: "func", ast.Raise: "exc", ast.ExceptHandler: "type"}
    return in_test and any(
        isinstance(outer, kind) and getattr(outer, slot) is attr
        for kind, slot in slots.items()
    )


def _provider_reference_transfer_closed(provider, attr, outer, module):
    return (
        provider == "contextlib"
        and attr.attr == "nullcontext"
        and isinstance(outer, ast.Assign)
        and outer.value is attr
        and _provider_transfer_closed(outer, module)
    )


def _provider_reference_closed(ref, parents, test_nodes, provider, attrs, module):
    attr = parents.get(ref)
    if (
        not isinstance(attr, ast.Attribute)
        or attr.value is not ref
        or attr.attr not in attrs
    ):
        return False
    outer = parents.get(attr)
    in_test = id(ref) in test_nodes
    if provider == "builtins":
        return _builtin_provider_reference_closed(outer, attr, in_test)
    direct = in_test and isinstance(outer, ast.Call) and outer.func is attr
    return direct or _provider_reference_transfer_closed(provider, attr, outer, module)


def _module_provider_aliases(module, test, module_name, attrs):
    imported = _completion_module_imports(module, module_name)
    if imported is None:
        return None
    parents = {
        child: parent
        for parent in ast.walk(module)
        for child in ast.iter_child_nodes(parent)
    }
    test_nodes = {id(child) for child in ast.walk(test)}
    aliases = {}
    for alias in imported:
        bound = alias.asname or alias.name
        if _module_binding_conflict(
            module, bound, alias
        ) or not _provider_star_imports_closed(module, bound):
            return None
        refs = [
            node
            for node in ast.walk(module)
            if isinstance(node, ast.Name) and node.id == bound
        ]
        if not all(
            _provider_reference_closed(
                ref, parents, test_nodes, module_name, attrs, module
            )
            for ref in refs
        ):
            return None
        aliases[bound] = module_name
    return aliases


def _imported_provider_names_closed(module, test, provider, allowed):
    if not any(
        isinstance(item, ast.ImportFrom) and item.module == provider
        for item in module.body
    ):
        return True
    parents = {
        child: parent
        for parent in ast.walk(module)
        for child in ast.iter_child_nodes(parent)
    }
    test_nodes = {id(child) for child in ast.walk(test)}
    stores = _stored_names(module)
    definitions, imports = _module_bindings(module)
    for item in module.body:
        if not isinstance(item, ast.ImportFrom) or item.module != provider:
            continue
        for alias in item.names:
            if alias.name == "*" or alias.name not in allowed:
                return False
            bound = alias.asname or alias.name
            if (
                bound in stores
                or definitions.get(bound)
                or len(imports.get(bound, ())) != 1
            ):
                return False
            refs = [
                node
                for node in ast.walk(module)
                if isinstance(node, ast.Name) and node.id == bound
            ]
            for ref in refs:
                parent = parents.get(ref)
                in_test = id(ref) in test_nodes
                if provider == "contextlib":
                    safe = (
                        in_test and isinstance(parent, ast.Call) and parent.func is ref
                    )
                else:
                    safe = in_test and (
                        (isinstance(parent, ast.Call) and parent.func is ref)
                        or (isinstance(parent, ast.Raise) and parent.exc is ref)
                        or (
                            isinstance(parent, ast.ExceptHandler) and parent.type is ref
                        )
                    )
                if not safe:
                    return False
    return True


def _completion_import_names(module, names, stores, providers):
    definitions, imports = _module_bindings(module)
    for name in set(names) & (stores | set(definitions) | set(imports)):
        names.pop(name, None)
    for name, targets in imports.items():
        if name in stores or name in definitions or len(targets) != 1:
            continue
        target = targets[0]
        if target in {
            "builtins.BaseException",
            "builtins.Exception",
            "builtins.RuntimeError",
            "builtins.AssertionError",
            "builtins.ValueError",
            "builtins.TypeError",
            "builtins.range",
            "contextlib.nullcontext",
            "contextlib.suppress",
        } and providers.get(target.split(".", 1)[0], False):
            names[name] = target
    return names


def _simple_exception_classes(module, names, bases, stores, test):
    definitions, imports = _module_bindings(module)
    test_nodes = {id(child) for child in ast.walk(test)}
    for item in module.body:
        if (
            not isinstance(item, ast.ClassDef)
            or item.name in stores
            or definitions.get(item.name) != 1
            or item.name in imports
        ):
            continue
        if item.name in _exception_names():
            names.pop(item.name, None)
            continue
        if (
            item.decorator_list
            or item.keywords
            or getattr(item, "type_params", ())
            or len(item.bases) != 1
        ):
            continue
        base = (
            names.get(item.bases[0].id) if isinstance(item.bases[0], ast.Name) else None
        )
        body = item.body[1:] if item.body and _docstring(item.body[0]) else item.body
        refs = [
            n for n in ast.walk(module) if isinstance(n, ast.Name) and n.id == item.name
        ]
        if (
            base in bases
            and len(body) == 1
            and isinstance(body[0], ast.Pass)
            and all(id(n) in test_nodes for n in refs)
        ):
            identity = f"local.{item.name}"
            names[item.name], bases[identity] = identity, base


def _inert_helper_stub(function):
    body = function.body
    if body and _docstring(body[0]):
        body = body[1:]
    if not body:
        return True
    if len(body) != 1:
        return False
    statement = body[0]
    return (
        isinstance(statement, ast.Pass)
        or isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
        and statement.value.value is Ellipsis
        or isinstance(statement, ast.Return)
        and (
            statement.value is None
            or isinstance(statement.value, ast.Constant)
            and type(statement.value.value)
            in (str, bytes, int, bool, float, complex, type(None))
        )
    )


def _inert_helper_signature(function):
    if not isinstance(function, ast.FunctionDef):
        return False
    args = function.args
    positional = (*args.posonlyargs, *args.args)
    return (
        isinstance(function, ast.FunctionDef)
        and not function.type_comment
        and _inert_definition(function)
        and len({argument.arg for argument in positional}) == len(positional)
        and not any(
            (
                args.vararg,
                args.kwonlyargs,
                args.kwarg,
                args.defaults,
                args.kw_defaults,
            )
        )
    )


def _inert_helper_call(call, function, known, literal_calls, helpers=None):
    if (
        not _inert_helper_signature(function)
        or not _inert_helper_stub(function)
        or any(isinstance(arg, ast.Starred) for arg in call.args)
        or call.keywords
        or len(call.args) != len((*function.args.posonlyargs, *function.args.args))
    ):
        return False
    helpers = helpers or {}
    return all(
        _inert_literal(arg, known, literal_calls)[0]
        or isinstance(arg, ast.Name)
        and arg.id not in known
        and isinstance(helpers.get(arg.id), (ast.FunctionDef, ast.AsyncFunctionDef))
        and _inert_definition(helpers[arg.id])
        for arg in call.args
    )


def _bound_name_identity_assertion(expression, function, namespace_closed):
    if not namespace_closed or not isinstance(
        function, (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        return False
    if (
        not isinstance(expression, ast.Compare)
        or len(expression.ops) != 1
        or not isinstance(expression.ops[0], ast.Is)
        or len(expression.comparators) != 1
    ):
        return False
    left, right = expression.left, expression.comparators[0]
    if (
        not isinstance(left, ast.Name)
        or not isinstance(right, ast.Name)
        or left.id != right.id
    ):
        return False
    args = function.args
    if args.vararg or args.kwarg:
        return False
    parameters = (*args.posonlyargs, *args.args, *args.kwonlyargs)
    names = [argument.arg for argument in parameters]
    if left.id not in names or len(names) != len(set(names)):
        return False
    if any(
        isinstance(node, (ast.Global, ast.Nonlocal)) and left.id in node.names
        for node in ast.walk(function)
    ):
        return False
    references = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Name) and node.id == left.id
    ]
    return (
        len(references) == 2
        and all(isinstance(reference.ctx, ast.Load) for reference in references)
        and {id(reference) for reference in references} == {id(left), id(right)}
    )


def _module_pass_context_closed(module, namespace_closed):
    if not any(
        isinstance(item, ast.FunctionDef) and _inert_helper_stub(item)
        for item in module.body
    ):
        return False
    if namespace_closed is None:
        namespace_closed = _module_namespace_access_closed(module)
    return bool(namespace_closed)


def _inert_coroutine_signature(function):
    if (
        not isinstance(function, ast.AsyncFunctionDef)
        or function.type_comment
        or not _inert_definition(function)
    ):
        return False
    args = function.args
    positional = (*args.posonlyargs, *args.args)
    return len({argument.arg for argument in positional}) == len(
        positional
    ) and not any(
        (
            args.vararg,
            args.kwonlyargs,
            args.kwarg,
            args.defaults,
            args.kw_defaults,
        )
    )


def _coroutine_call_arity_matches(call, function):
    return (
        _inert_coroutine_signature(function)
        and not call.keywords
        and not any(isinstance(argument, ast.Starred) for argument in call.args)
        and len(call.args) == len((*function.args.posonlyargs, *function.args.args))
    )


def _module_helper_kind(function):
    if isinstance(function, ast.FunctionDef):
        if _inert_helper_signature(function) and _inert_helper_stub(function):
            return "stub"
        if _callback_helper_parameter(function) is not None:
            return "callback"
        if _inert_helper_signature(function):
            return "source"
    if _inert_coroutine_signature(function):
        return "coroutine"
    return None


def _module_pass_helpers(
    module, stores, test, namespace_closed=None, *, include_callbacks=False
):
    if not include_callbacks and not _module_pass_context_closed(
        module, namespace_closed
    ):
        return {}
    if namespace_closed is None:
        namespace_closed = _module_namespace_access_closed(module)
    candidates = [
        (item, _module_helper_kind(item))
        for item in module.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    candidates = [
        (item, kind)
        for item, kind in candidates
        if kind is not None and (include_callbacks or kind == "stub")
    ]
    if (
        not namespace_closed
        or not candidates
        or any(
            isinstance(node, ast.ImportFrom)
            and any(alias.name == "*" for alias in node.names)
            for node in ast.walk(module)
        )
    ):
        return {}
    definitions, imports = _module_bindings(module)
    parents = {
        child: parent
        for parent in ast.walk(module)
        for child in ast.iter_child_nodes(parent)
    }
    test_nodes = {id(child) for child in ast.walk(test)}
    references = {}
    for node in ast.walk(module):
        if isinstance(node, ast.Name):
            references.setdefault(node.id, []).append(node)
    helpers = {}
    for item, kind in candidates:
        if (
            item.name in stores
            or _module_binding_conflict(module, item.name, item)
            or definitions.get(item.name) != 1
            or item.name in imports
        ):
            continue
        refs = references.get(item.name, ())
        if kind == "coroutine":
            closed = any(id(node) in test_nodes for node in refs) and all(
                isinstance(parents.get(node), ast.Call)
                and parents[node].func is node
                and _coroutine_call_arity_matches(parents[node], item)
                for node in refs
            )
        else:
            closed = _module_helper_references_closed(
                refs, parents, test_nodes, allow_assignment=kind == "stub"
            )
        if closed:
            helpers[item.name] = item
    return helpers


def _module_helper_references_closed(
    references, parents, test_nodes, *, allow_assignment=False
):
    if not references:
        return False
    for reference in references:
        if id(reference) not in test_nodes:
            return False
        parent = parents.get(reference)
        if isinstance(parent, ast.Call) and parent.func is reference:
            continue
        targets = (
            parent.targets
            if isinstance(parent, ast.Assign)
            else (parent.target,)
            if isinstance(parent, ast.AnnAssign)
            else ()
        )
        if not (
            allow_assignment
            and isinstance(parent, (ast.Assign, ast.AnnAssign))
            and parent.value is reference
            and len(targets) == 1
            and isinstance(targets[0], ast.Name)
        ):
            return False
    return True


def _module_mock_imports(module):
    imported_classes = []
    for node in ast.walk(module):
        if isinstance(node, ast.Import) and any(
            alias.name == "unittest" or alias.name.startswith("unittest.")
            for alias in node.names
        ):
            return ()
        if not isinstance(node, ast.ImportFrom) or not (
            node.module == "unittest" or (node.module or "").startswith("unittest.")
        ):
            continue
        if node not in module.body or node.level or node.module != "unittest.mock":
            return ()
        if any(alias.name not in {"Mock", "AsyncMock"} for alias in node.names):
            return ()
        imported_classes.extend(node.names)

    return imported_classes


def _captured_mock_owner_is_exclusive(module):
    context = getattr(module, "_security_oracle_context", {})
    capability_paths = context.get("mock_provider_capability_paths")
    root, sources = module._security_source_context
    if not isinstance(capability_paths, list) or len(capability_paths) != 1:
        return False
    captured = sources.get(root / capability_paths[0])
    if not isinstance(captured, bytes) or sha256(captured).hexdigest() != getattr(
        module, "_oracle_source_sha256", None
    ):
        return False
    return True


def _module_mock_constructors(module, test, namespace_closed):
    if not namespace_closed or any(
        isinstance(node, ast.ImportFrom)
        and any(alias.name == "*" for alias in node.names)
        for node in ast.walk(module)
    ):
        return {}
    definitions, imports = _module_bindings(module)
    stores = _stored_names(module)
    local_bindings = _local_bindings(test)
    parents = {
        child: parent
        for parent in ast.walk(module)
        for child in ast.iter_child_nodes(parent)
    }
    test_nodes = {id(child) for child in ast.walk(test)}
    references = {}
    for node in ast.walk(module):
        if isinstance(node, ast.Name):
            references.setdefault(node.id, []).append(node)
    imported_classes = _module_mock_imports(module)
    if not imported_classes:
        return {}
    from .type_intent_hollow import _captured_unittest_source_closed

    if not _captured_unittest_source_closed(module):
        return {}
    if not _captured_mock_owner_is_exclusive(module):
        return {}
    constructors = {}
    for alias in imported_classes:
        bound = alias.asname or alias.name
        target = f"unittest.mock.{alias.name}"
        if (
            bound in stores
            or bound in local_bindings
            or definitions.get(bound)
            or imports.get(bound) != [target]
            or _module_binding_conflict(module, bound, alias)
        ):
            return {}
        refs = references.get(bound, ())
        if not refs or not all(
            isinstance(node.ctx, ast.Load)
            and id(node) in test_nodes
            and isinstance(parents.get(node), ast.Call)
            and parents[node].func is node
            and not parents[node].args
            and not parents[node].keywords
            for node in refs
        ):
            return {}
        constructors[bound] = alias.name
    return constructors


def _module_binding_conflict(module, name, definition):
    for node in ast.walk(module):
        if node is definition:
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == name:
                return True
        elif isinstance(node, ast.alias):
            bound = node.asname or node.name.split(".", 1)[0]
            if bound == name:
                return True
        elif isinstance(node, ast.ExceptHandler) and node.name == name:
            return True
        elif (isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == name) or (
            isinstance(node, ast.MatchMapping) and node.rest == name
        ):
            return True
    return False


def _local_literal_returns(test, namespace_closed=None):
    context = _literal_return_context(test, namespace_closed)
    if context is None:
        return {}
    results = {}
    for function in context["candidates"]:
        summary = _literal_return_function_summary(
            function,
            context["definition_counts"],
            context["stores"],
            context["arguments"],
            context["imports"],
            context["references"],
            context["test_nodes"],
            context["parents"],
        )
        if summary is not None:
            results[function.name] = summary
    for statement in test.body:
        summary = _literal_empty_lambda_summary(
            statement,
            context["definitions"],
            context["arguments"],
            context["imports"],
            context["references"],
            context["test_nodes"],
            context["parents"],
        )
        if summary is not None:
            results[statement.targets[0].id] = summary
    return results


def _literal_return_context(test, namespace_closed=None):
    scope_data = _literal_return_scope(test, namespace_closed)
    if scope_data is None:
        return None
    scope, nodes, test_nodes = scope_data
    parents = {
        child: parent for parent in nodes for child in ast.iter_child_nodes(parent)
    }
    definitions = [
        node
        for node in nodes
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]
    definition_counts = {}
    for node in definitions:
        definition_counts[node.name] = definition_counts.get(node.name, 0) + 1
    references_by_name = {}
    for node in nodes:
        if isinstance(node, ast.Name):
            references_by_name.setdefault(node.id, []).append(node)
    test_call_names = {
        node.func.id
        for node in ast.walk(test)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    stores = {
        node.id
        for node in nodes
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))
    }
    arguments = {node.arg for node in nodes if isinstance(node, ast.arg)}
    imports = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            imports.update(
                alias.asname or alias.name.split(".", 1)[0] for alias in node.names
            )
        elif isinstance(node, ast.ImportFrom):
            imports.update(
                alias.asname or alias.name for alias in node.names if alias.name != "*"
            )
            if any(alias.name == "*" for alias in node.names):
                return None
    candidates = [
        node
        for node in definitions
        if isinstance(node, ast.FunctionDef)
        and node is not test
        and parents.get(node) in (test, scope)
        and node.name in test_call_names
    ]
    return {
        "candidates": candidates,
        "definitions": definitions,
        "definition_counts": definition_counts,
        "stores": stores,
        "arguments": arguments,
        "imports": imports,
        "references": references_by_name,
        "test_nodes": test_nodes,
        "parents": parents,
    }


def _literal_return_scope(test, namespace_closed=None):
    module = getattr(test, "_oracle_module", None)
    scope = module if isinstance(module, ast.Module) else test
    if namespace_closed is None:
        namespace_closed = _module_namespace_access_closed(scope)
    if not namespace_closed:
        return None
    test_nodes = {id(node) for node in ast.walk(test)}
    if len(test_nodes) > 512:
        return None
    nodes = tuple(ast.walk(scope))
    if len(nodes) > 2048:
        scope = test
        nodes = tuple(ast.walk(test))
    return scope, nodes, test_nodes


def _literal_return_function_summary(
    function,
    definition_counts,
    stores,
    arguments,
    imports,
    references_by_name,
    test_nodes,
    parents,
):
    name = function.name
    if definition_counts.get(name) != 1 or name in stores | arguments | imports:
        return None
    if not _literal_zero_arg_constant_return(function):
        return None
    if not _literal_direct_references_closed(
        references_by_name.get(name, []), test_nodes, parents
    ):
        return None
    return function, function.body[0].value.value


def _literal_zero_arg_constant_return(function):
    if function.decorator_list or getattr(function, "type_params", ()):
        return False
    if function.returns is not None or function.type_comment:
        return False
    args = function.args
    if any(
        (
            args.posonlyargs,
            args.args,
            args.vararg,
            args.kwonlyargs,
            args.kwarg,
            args.defaults,
            args.kw_defaults,
        )
    ):
        return False
    if len(function.body) != 1 or not isinstance(function.body[0], ast.Return):
        return False
    value = function.body[0].value
    return isinstance(value, ast.Constant) and type(value.value) in (
        str,
        bytes,
        int,
        bool,
        type(None),
    )


def _literal_direct_references_closed(references, test_nodes, parents, binding=None):
    if not references:
        return False
    return all(
        node is binding
        or (
            id(node) in test_nodes
            and isinstance(parents.get(node), ast.Call)
            and parents[node].func is node
        )
        for node in references
    )


def _literal_empty_lambda_summary(
    statement,
    definitions,
    arguments,
    imports,
    references_by_name,
    test_nodes,
    parents,
):
    if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
        return None
    target, function = statement.targets[0], statement.value
    if not isinstance(target, ast.Name) or not isinstance(function, ast.Lambda):
        return None
    name = target.id
    stores_for_name = [
        node
        for node in references_by_name.get(name, [])
        if isinstance(node.ctx, (ast.Store, ast.Del))
    ]
    if not _literal_empty_lambda(function):
        return None
    if not _literal_lambda_binding_closed(
        name, target, definitions, stores_for_name, arguments, imports
    ):
        return None
    if not _literal_direct_references_closed(
        references_by_name.get(name, []), test_nodes, parents, binding=target
    ):
        return None
    _, value = _static_inert_literal(function.body)
    return function, value


def _literal_empty_lambda(function):
    args = function.args
    parameters = (*args.posonlyargs, *args.args)
    if len(parameters) != 1 or args.vararg or args.kwonlyargs or args.kwarg:
        return False
    if args.defaults or args.kw_defaults:
        return False
    closed, value = _static_inert_literal(function.body)
    return closed and type(value) is list and not value


def _literal_lambda_binding_closed(
    name, target, definitions, stores, arguments, imports
):
    return (
        not any(node.name == name for node in definitions)
        and len(stores) == 1
        and stores[0] is target
        and name not in arguments
        and name not in imports
    )


def _canonical_completion_import(statement, providers):
    return isinstance(statement, ast.Import) and all(
        providers.get(alias.name, False) for alias in statement.names
    )


def _class_creation_context_closed(module, providers, stores):
    return (
        providers["builtins"]
        and "__name__" not in stores
        and not _module_binding_conflict(module, "__name__", None)
        and not _module_binding_conflict(module, "__builtins__", None)
        and all(
            isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            and _inert_definition(item)
            or _docstring(item)
            or isinstance(item, ast.Pass)
            or _canonical_completion_import(item, providers)
            for item in module.body
        )
        and all(
            _canonical_completion_import(item, providers)
            for item in ast.walk(module)
            if isinstance(item, (ast.Import, ast.ImportFrom))
        )
    )


def _completion_context(test):
    names, bases = _builtins_completion_context()
    module = getattr(test, "_oracle_module", None)
    if not isinstance(module, ast.Module):
        return {
            "names": {},
            "bases": {},
            "helpers": {},
            "modules": {},
            "mock_constructors": {},
            "mock_instances": {},
            "namespace_closed": False,
            "literal_functions": {},
            "literal_calls": {},
            "active_helpers": (),
            "swallowed_function_projections": {},
        }
    namespace_closed = _module_namespace_access_closed(module)
    stores = _stored_names(module)
    module_aliases = {
        "builtins": _module_provider_aliases(
            module, test, "builtins", {*_exception_names(), "range"}
        ),
        "contextlib": _module_provider_aliases(
            module, test, "contextlib", {"nullcontext", "suppress"}
        ),
        "warnings": _module_provider_aliases(
            module, test, "warnings", {"catch_warnings", "simplefilter"}
        ),
    }
    providers = {
        provider: namespace_closed
        and _completion_provider_captured(module, provider)
        and module_aliases[provider] is not None
        and _imported_provider_names_closed(module, test, provider, allowed)
        for provider, allowed in (
            ("builtins", {*_exception_names(), "range"}),
            ("contextlib", {"nullcontext", "suppress"}),
            ("warnings", {"catch_warnings", "simplefilter"}),
        )
    }
    providers["builtins"] = providers["builtins"] and not any(
        isinstance(n, ast.Name) and n.id == "__builtins__" for n in ast.walk(module)
    )
    if namespace_closed:
        if not providers["builtins"]:
            names, bases = {}, {}
        names = _completion_import_names(module, names, stores, providers)
        _simple_exception_classes(module, names, bases, stores, test)
        literal_functions = _local_literal_returns(test, namespace_closed)
        helpers = _module_pass_helpers(
            module, stores, test, namespace_closed, include_callbacks=True
        )
        mock_constructors = _module_mock_constructors(module, test, namespace_closed)
    else:
        names, bases, literal_functions, helpers, mock_constructors = {}, {}, {}, {}, {}
    literal_calls = {
        name: _BUILTIN_RANGE_CALL
        for name, identity in names.items()
        if identity == "builtins.range"
    }
    for name, (function, value) in literal_functions.items():
        if function in module.body:
            literal_calls[name] = value
    context = {
        "names": names,
        "bases": bases,
        "namespace_closed": namespace_closed,
        "class_creation_closed": _class_creation_context_closed(
            module, providers, stores
        ),
        "helpers": helpers,
        "literal_functions": literal_functions,
        "literal_calls": literal_calls,
        "active_helpers": (),
        "mock_constructors": mock_constructors,
        "mock_instances": {},
        "swallowed_function_projections": {},
        "modules": (
            {
                **(module_aliases["builtins"] if providers["builtins"] else {}),
                **(module_aliases["contextlib"] if providers["contextlib"] else {}),
                **(module_aliases["warnings"] if providers["warnings"] else {}),
            }
        ),
    }
    context["module"] = module
    context["names"].update(_module_manager_names(module, context))
    return context


def _manager_transfer(statement, context, known):
    module = context.get("module")
    if not isinstance(module, ast.Module):
        return None
    target = _provider_transfer_target(statement)
    if target is None or not _provider_transfer_closed(statement, module):
        return None
    identity = _completion_name(statement.value, context, known)
    return (target.id, identity) if identity == "contextlib.nullcontext" else None


def _module_manager_names(module, context):
    result = {}
    for statement in module.body:
        transfer = _manager_transfer(statement, context, {})
        if transfer is None:
            continue
        root = (
            statement.value.value.id
            if isinstance(statement.value, ast.Attribute)
            else None
        )
        if not any(
            isinstance(item, ast.Import)
            and item.lineno < statement.lineno
            and any((alias.asname or alias.name) == root for alias in item.names)
            for item in module.body
        ):
            continue
        result[transfer[0]] = transfer[1]
    return result


def _mock_constructor_kind(node, context):
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and not node.args
        and not node.keywords
    ):
        return context.get("mock_constructors", {}).get(node.func.id)
    return None


def _mock_state_assertion_call(node, context):
    if (
        not isinstance(node, ast.Call)
        or node.args
        or node.keywords
        or not isinstance(node.func, ast.Attribute)
        or not isinstance(node.func.value, ast.Name)
    ):
        return False
    state = context.get("mock_instances", {}).get(node.func.value.id)
    if state is None:
        return False
    kind, calls = state
    return (
        node.func.attr == "assert_not_called"
        and calls == 0
        or node.func.attr == "assert_called_once"
        and calls == 1
        or node.func.attr == "assert_called"
        and calls > 0
        or node.func.attr == "assert_not_awaited"
        and kind == "AsyncMock"
    )


def _inert_mock_call(node, context):
    if not isinstance(node, ast.Call) or node.args or node.keywords:
        return False
    if not isinstance(node.func, ast.Name):
        return _mock_state_assertion_call(node, context)
    state = context.get("mock_instances", {}).get(node.func.id)
    if state is None:
        return False
    kind, calls = state
    context["mock_instances"][node.func.id] = (kind, min(calls + 1, 2))
    return True


def _inert_assigned_coroutine_creation(node, known, context):
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
        return False
    helper = context.get("helpers", {}).get(node.func.id)
    if not _coroutine_call_arity_matches(node, helper):
        return False
    return all(
        _inert_literal(argument, known, context.get("literal_calls"))[0]
        or isinstance(argument, ast.Name)
        and argument.id not in known
        and argument.id in context.get("mock_instances", {})
        for argument in node.args
    )


def _completion_name(node, context, known):
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id not in known
    ):
        provider = context.get("modules", {}).get(node.value.id)
        if provider == "contextlib" and node.attr in {"nullcontext", "suppress"}:
            return f"contextlib.{node.attr}"
        if provider == "warnings" and node.attr in {"catch_warnings", "simplefilter"}:
            return f"warnings.{node.attr}"
        if provider == "builtins" and (
            f"builtins.{node.attr}" in context["bases"]
            or f"builtins.{node.attr}" in context["names"].values()
        ):
            return f"builtins.{node.attr}"
    return (
        context["names"].get(node.id)
        if isinstance(node, ast.Name) and node.id not in known
        else None
    )


def _completion_catches(raised, caught, bases):
    if isinstance(caught, tuple):
        return any(_completion_catches(raised, item, bases) for item in caught)
    while raised is not None:
        if raised == caught:
            return True
        raised = bases.get(raised)
    return False


def _helper_alias(stmt, helpers):
    return (
        isinstance(stmt, ast.Assign)
        and len(stmt.targets) == 1
        and isinstance(stmt.targets[0], ast.Name)
        and stmt.targets[0].id != "__builtins__"
        and isinstance(stmt.value, ast.Name)
        and stmt.value.id in helpers
    )


def _callback_helper_parameter(function):
    if (
        not isinstance(function, ast.FunctionDef)
        or not _inert_definition(function)
        or len(function.body) != 1
        or not isinstance(function.body[0], ast.Expr)
        or not isinstance(function.body[0].value, ast.Call)
    ):
        return None
    invoke = function.body[0].value
    if invoke.args or invoke.keywords:
        return None
    parameters = (*function.args.posonlyargs, *function.args.args)
    direct_parameter_call = (
        len(parameters) == 1
        and function.args.vararg is None
        and not function.args.kwonlyargs
        and function.args.kwarg is None
        and not function.args.defaults
        and not function.args.kw_defaults
        and isinstance(invoke.func, ast.Name)
        and invoke.func.id == parameters[0].arg
    )
    first_vararg_call = (
        not parameters
        and function.args.vararg is not None
        and not function.args.kwonlyargs
        and function.args.kwarg is None
        and not function.args.defaults
        and not function.args.kw_defaults
        and isinstance(invoke.func, ast.Subscript)
        and isinstance(invoke.func.value, ast.Name)
        and invoke.func.value.id == function.args.vararg.arg
        and isinstance(invoke.func.slice, ast.Constant)
        and type(invoke.func.slice.value) is int
        and invoke.func.slice.value == 0
    )
    if direct_parameter_call:
        return parameters[0].arg
    return function.args.vararg.arg if first_vararg_call else None


def _callback_helper(function, call, helpers):
    if call.keywords or len(call.args) != 1 or not isinstance(call.args[0], ast.Name):
        return None
    callback = helpers.get(call.args[0].id)
    if (
        not isinstance(callback, (ast.FunctionDef, ast.AsyncFunctionDef))
        or _function_needs_arguments(callback)
        or _callback_helper_parameter(function) is None
    ):
        return None
    return callback


def _run_inert_helper(helper, context, helpers):
    if not _inert_definition(helper):
        return "UNKNOWN", None
    # Local class helpers are registered only after their definition and its
    # implicit providers pass _definition_completion in this execution path.
    if isinstance(helper, (ast.AsyncFunctionDef, ast.ClassDef)):
        return "NORMAL", None
    active = context.get("active_helpers", ())
    identity = id(helper)
    if identity in active or len(active) >= 8 or _function_needs_arguments(helper):
        return "UNKNOWN", None
    nested_helpers = dict(helpers)
    nested = {
        **context,
        "active_helpers": (*active, identity),
        "helpers": nested_helpers,
        "names": dict(context.get("names", {})),
        "modules": dict(context.get("modules", {})),
        "literal_calls": dict(context.get("literal_calls", {})),
        "mock_constructors": dict(context.get("mock_constructors", {})),
        "mock_instances": dict(context.get("mock_instances", {})),
    }
    for name in _local_bindings(helper):
        for key in (
            "helpers",
            "names",
            "modules",
            "literal_calls",
            "mock_constructors",
            "mock_instances",
        ):
            nested[key].pop(name, None)
    result = _inert_suite(helper.body, nested, helpers=nested_helpers)
    captured = set(context["mock_instances"]) - _local_bindings(helper)
    for name in captured:
        context["mock_instances"].pop(name, None)
        if result[0] in {"NORMAL", "RETURN"} and name in nested["mock_instances"]:
            context["mock_instances"][name] = nested["mock_instances"][name]
    return ("NORMAL", None) if result[0] == "RETURN" else result


def _inert_warning_filter(node, known, context):
    if node.keywords or not 1 <= len(node.args) <= 2:
        return False
    closed, action = _inert_literal(node.args[0], known, context.get("literal_calls"))
    if not closed or type(action) is not str:
        return False
    if action not in {"error", "ignore", "always", "default", "module", "once"}:
        return False
    return len(node.args) == 1 or _completion_name(node.args[1], context, known) in {
        "builtins.Warning",
        "builtins.UserWarning",
        "builtins.DeprecationWarning",
    }


def _uncalled_mock_method_lookup(node, context):
    if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name):
        return False
    state = context.get("mock_instances", {}).get(node.value.id)
    if state is None or state[0] not in {"Mock", "AsyncMock"}:
        return False
    return node.attr in {
        "assert_called",
        "assert_called_once",
        "assert_called_with",
        "assert_called_once_with",
        "assert_any_call",
        "assert_has_calls",
        "assert_not_called",
    }


def _inert_created_expression(node, known, context):
    return (
        _uncalled_mock_method_lookup(node, context)
        or (isinstance(node, ast.Lambda) and _inert_definition(node))
        or (
            isinstance(node, ast.GeneratorExp)
            and _inert_empty_generator_creation(node, known, context)
        )
    )


def _inert_expression(node, known, helpers, context):
    if _inert_created_expression(node, known, context):
        return "NORMAL", None
    if not isinstance(node, ast.Call):
        return (
            ("NORMAL", None)
            if _inert_literal(node, known, context.get("literal_calls"))[0]
            else ("UNKNOWN", None)
        )
    if (
        isinstance(node.func, ast.Name)
        and node.func.id in helpers
        and node.func.id not in known
        and not node.keywords
    ):
        helper = helpers[node.func.id]
        if not node.args and not _function_needs_arguments(helper):
            return _run_inert_helper(helper, context, helpers)
        if _inert_helper_call(
            node, helper, known, context.get("literal_calls"), helpers
        ):
            return "NORMAL", None
        callback = _callback_helper(helper, node, helpers)
        if callback is not None:
            return _run_inert_helper(callback, context, helpers)
    if _mock_constructor_kind(node, context) is not None:
        return "NORMAL", None
    if _inert_mock_call(node, context):
        return "NORMAL", None
    if _inert_literal_call(node, context.get("literal_calls"), known) is not None:
        return "NORMAL", None
    return _canonical_call_completion(node, known, context)


def _canonical_call_completion(node, known, context):
    identity = _completion_name(node.func, context, known)
    if identity == "warnings.simplefilter" and _inert_warning_filter(
        node, known, context
    ):
        return "NORMAL", None
    args = (*node.args, *(kw.value for kw in node.keywords))
    return (
        ("NORMAL", None)
        if identity in context["bases"]
        and not node.keywords
        and all(
            _inert_literal(arg, known, context.get("literal_calls"))[0] for arg in args
        )
        else ("UNKNOWN", None)
    )


def _function_needs_arguments(function):
    if isinstance(function, ast.ClassDef):
        return False
    args = function.args
    return len((*args.posonlyargs, *args.args)) > len(args.defaults) or any(
        default is None for default in args.kw_defaults
    )


def _definition_completion(stmt, context):
    supported = _inert_definition(stmt) and (
        not isinstance(stmt, ast.ClassDef) or context.get("class_creation_closed")
    )
    return ("NORMAL", None) if supported else ("UNKNOWN", None)


def _simple_completion(stmt, known, helpers, context):
    unknown = ("UNKNOWN", None)
    if isinstance(stmt, ast.Pass):
        return "NORMAL", None
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return _function_definition_completion(stmt, helpers, context)
    if isinstance(stmt, ast.Expr):
        return _inert_expression(stmt.value, known, helpers, context)
    if isinstance(stmt, ast.Assert):
        closed, value = _inert_literal(stmt.test, known, context.get("literal_calls"))
        if not closed and _bound_name_identity_assertion(
            stmt.test, context.get("test_function"), context.get("namespace_closed")
        ):
            closed, value = True, True
        if closed and not value and stmt.msg is not None:
            message = _inert_expression(stmt.msg, known, helpers, context)
            if message[0] != "NORMAL":
                return message
        return (
            ("NORMAL", None)
            if closed and value
            else ("RAISE", "builtins.AssertionError")
            if closed
            else unknown
        )
    if isinstance(stmt, ast.Return):
        return (
            ("RETURN", None)
            if _inert_literal(stmt.value, known, context.get("literal_calls"))[0]
            else unknown
        )
    return unknown


def _raise_completion(stmt, known, context):
    if stmt.cause is not None:
        return "UNKNOWN", None
    expr = stmt.exc.func if isinstance(stmt.exc, ast.Call) else stmt.exc
    identity = _completion_name(expr, context, known)
    args = stmt.exc.args if isinstance(stmt.exc, ast.Call) else ()
    closed = identity in context["bases"] and all(
        _inert_literal(arg, known, context.get("literal_calls"))[0] for arg in args
    )
    if isinstance(stmt.exc, ast.Call):
        closed = closed and not stmt.exc.keywords
    return ("RAISE", identity) if closed else ("UNKNOWN", None)


def _assignment_completion(stmt, known, context):
    if _manager_transfer(stmt, context, known) is not None:
        return "NORMAL", None
    targets = getattr(stmt, "targets", ()) or (stmt.target,)
    closed = all(isinstance(target, ast.Name) for target in targets)
    if (
        isinstance(stmt, (ast.Assign, ast.AnnAssign))
        and len(targets) == 1
        and isinstance(targets[0], ast.Name)
        and _mock_constructor_kind(stmt.value, context) is not None
    ):
        return "NORMAL", None
    if (
        isinstance(stmt, (ast.Assign, ast.AnnAssign))
        and len(targets) == 1
        and isinstance(targets[0], ast.Name)
        and _inert_assigned_coroutine_creation(stmt.value, known, context)
    ):
        return "NORMAL", None
    if (
        isinstance(stmt, ast.Assign)
        and len(targets) == 1
        and isinstance(targets[0], ast.Name)
        and isinstance(stmt.value, ast.GeneratorExp)
        and _inert_empty_generator_creation(stmt.value, known, context)
    ):
        return "NORMAL", None
    if (
        isinstance(stmt, ast.Assign)
        and len(targets) == 1
        and isinstance(targets[0], ast.Name)
    ):
        literal = context.get("literal_functions", {}).get(targets[0].id)
        if (
            literal is not None
            and literal[0] is stmt.value
            and isinstance(stmt.value, ast.Lambda)
        ):
            return "NORMAL", None
    closed = (
        closed and _inert_literal(stmt.value, known, context.get("literal_calls"))[0]
    )
    return ("NORMAL", None) if closed else ("UNKNOWN", None)


def _conditional_completion(stmt, known, helpers, context):
    closed, value = _inert_literal(stmt.test, known, context.get("literal_calls"))
    if not closed:
        return "UNKNOWN", None
    return _inert_suite(stmt.body if value else stmt.orelse, context, known, helpers)


def _loop_completion(stmt, known, helpers, context):
    expr = stmt.iter if isinstance(stmt, ast.For) else stmt.test
    closed, value = _inert_literal(expr, known, context.get("literal_calls"))
    iterable_type = type(value) in (
        tuple,
        list,
        dict,
        set,
        str,
        bytes,
        range,
    )
    if not closed:
        return "UNKNOWN", None
    if isinstance(stmt, ast.While):
        return (
            _inert_suite(stmt.orelse, context, known, helpers)
            if not value
            else (
                "UNKNOWN",
                None,
            )
        )
    if not iterable_type:
        return "UNKNOWN", None
    try:
        size = len(value)
    except OverflowError:
        return "UNKNOWN", None
    if size == 0:
        return _inert_suite(stmt.orelse, context, known, helpers)
    if (
        isinstance(stmt.target, ast.Name)
        and stmt.body
        and isinstance(stmt.body[0], ast.Break)
    ):
        return "NORMAL", None
    return "UNKNOWN", None


def _inert_empty_generator_creation(node, known, context):
    if not isinstance(node, ast.GeneratorExp) or not node.generators:
        return False
    outer = node.generators[0]
    if outer.is_async:
        return False
    closed, value = _inert_literal(outer.iter, known, context.get("literal_calls"))
    if not closed or type(value) not in (tuple, list, dict, set, str, bytes, range):
        return False
    try:
        return len(value) == 0
    except OverflowError:
        return False


def _handler_identity(handler, known, context):
    if handler.type is None:
        return None
    caught = (
        tuple(_completion_name(n, context, known) for n in handler.type.elts)
        if isinstance(handler.type, ast.Tuple)
        else _completion_name(handler.type, context, known)
    )
    names = caught if isinstance(caught, tuple) else (caught,)
    return caught if all(name in context["bases"] for name in names) else None


def _try_completion(stmt, known, helpers, context):
    context["mock_instances"].clear()
    result = _inert_suite(stmt.body, context, known, helpers)
    if result[0] == "NORMAL":
        result = _inert_suite(stmt.orelse, context, {}, context["helpers"])
    elif result[0] == "RAISE":
        for handler in stmt.handlers:
            caught = _handler_identity(handler, {}, context)
            if handler.name is not None or caught is None:
                return "UNKNOWN", None
            if _completion_catches(result[1], caught, context["bases"]):
                result = _inert_suite(handler.body, context, {}, context["helpers"])
                break
    if stmt.finalbody:
        final = _inert_suite(stmt.finalbody, context, {}, context["helpers"])
        if result[0] == "UNKNOWN" or final[0] == "UNKNOWN":
            return "UNKNOWN", None
        if final[0] != "NORMAL":
            result = final
    return result


def _nullcontext_arguments_closed(arguments, known, context):
    """Prove evaluation of the optional stored enter result without invoking it."""
    if len(arguments) > 1:
        return False
    return all(
        _inert_literal(argument, known, context.get("literal_calls"))[0]
        or _completion_name(argument, context, known) in context["bases"]
        for argument in arguments
    )


def _with_completion(stmt, known, helpers, context):
    if len(stmt.items) != 1 or stmt.items[0].optional_vars is not None:
        return "UNKNOWN", None
    item = stmt.items[0].context_expr
    if not isinstance(item, ast.Call) or item.keywords:
        return "UNKNOWN", None
    manager = _completion_name(item.func, context, known)
    if manager == "warnings.catch_warnings" and not item.args:
        return _inert_suite(stmt.body, context, known, helpers)
    if manager == "contextlib.nullcontext" and _nullcontext_arguments_closed(
        item.args, known, context
    ):
        return _inert_suite(stmt.body, context, known, helpers)
    if manager != "contextlib.suppress" or not item.args:
        return "UNKNOWN", None
    caught = tuple(_completion_name(n, context, known) for n in item.args)
    if any(name not in context["bases"] for name in caught):
        return "UNKNOWN", None
    result = _inert_suite(stmt.body, context, known, helpers)
    if result[0] == "RAISE" and any(
        _completion_catches(result[1], name, context["bases"]) for name in caught
    ):
        return "NORMAL", None
    return result


def _captured_noop_import(statement, context):
    if not isinstance(statement, ast.ImportFrom) or len(statement.names) != 1:
        return None
    alias = statement.names[0]
    if alias.name == "*":
        return None
    module = context.get("module")
    if not isinstance(module, ast.Module):
        return None
    raw = _closed_star_import_source(module, statement)
    function = _captured_noop_definition(raw, alias.name)
    return (alias.asname or alias.name, function) if function is not None else None


def _captured_noop_definition(raw, symbol):
    if not isinstance(raw, bytes):
        return None
    try:
        tree = ast.parse(raw)
    except (SyntaxError, ValueError, UnicodeDecodeError, RecursionError):
        return None
    if len(tree.body) != 1:
        return None
    function = tree.body[0]
    if not _inert_helper_signature(function) or function.name != symbol:
        return None
    return function if _inert_helper_stub(function) else None


def _noop_import_completion(stmt, known, helpers, context):
    imported = _captured_noop_import(stmt, context)
    if imported is None:
        return "UNKNOWN", None
    name, function = imported
    helpers[name] = function
    known.pop(name, None)
    for key in (
        "names",
        "modules",
        "literal_calls",
        "mock_constructors",
        "mock_instances",
    ):
        context[key].pop(name, None)
    return "NORMAL", None


def _inert_statement(stmt, known, helpers, context):
    if isinstance(stmt, ast.ImportFrom):
        return _noop_import_completion(stmt, known, helpers, context)
    if isinstance(
        stmt,
        (
            ast.Pass,
            ast.FunctionDef,
            ast.AsyncFunctionDef,
            ast.ClassDef,
            ast.Expr,
            ast.Assert,
            ast.Return,
        ),
    ):
        return _simple_completion(stmt, known, helpers, context)
    if isinstance(stmt, ast.Raise):
        return _raise_completion(stmt, known, context)
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        if _helper_alias(stmt, helpers):
            return "NORMAL", None
        return _assignment_completion(stmt, known, context)
    if isinstance(stmt, ast.If):
        return _conditional_completion(stmt, known, helpers, context)
    if isinstance(stmt, (ast.For, ast.While)):
        return _loop_completion(stmt, known, helpers, context)
    if isinstance(stmt, ast.Try):
        return _try_completion(stmt, known, helpers, context)
    if isinstance(stmt, ast.With):
        return _with_completion(stmt, known, helpers, context)
    return "UNKNOWN", None


def _track_inert_definition(stmt, known, helpers, context):
    if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return
    stmt = context.get("swallowed_function_projections", {}).pop(id(stmt), stmt)
    helpers[stmt.name] = stmt
    known.pop(stmt.name, None)
    context["mock_instances"].pop(stmt.name, None)
    literal = context.get("literal_functions", {}).get(stmt.name)
    if literal is not None and literal[0] is stmt:
        context["literal_calls"][stmt.name] = literal[1]


def _track_inert_assignment(stmt, known, helpers, context):
    if not isinstance(stmt, (ast.Assign, ast.AnnAssign)) or stmt.value is None:
        return
    transfer = _manager_transfer(stmt, context, known)
    if transfer is not None:
        name, identity = transfer
        context["names"][name] = identity
        known.pop(name, None)
        helpers.pop(name, None)
        context["literal_calls"].pop(name, None)
        return
    for target in getattr(stmt, "targets", ()) or (stmt.target,):
        if not isinstance(target, ast.Name):
            continue
        mock_kind = _mock_constructor_kind(stmt.value, context)
        if mock_kind is not None:
            context["mock_instances"][target.id] = (mock_kind, 0)
            known.pop(target.id, None)
            helpers.pop(target.id, None)
            context["literal_calls"].pop(target.id, None)
            continue
        context["mock_instances"].pop(target.id, None)
        if _helper_alias(stmt, helpers):
            helpers[target.id] = helpers[stmt.value.id]
            known.pop(target.id, None)
        else:
            helpers.pop(target.id, None)
            literal = context.get("literal_functions", {}).get(target.id)
            if (
                literal is not None
                and literal[0] is stmt.value
                and isinstance(stmt.value, ast.Lambda)
            ):
                known.pop(target.id, None)
                context["literal_calls"][target.id] = (stmt.value, literal[1])
            else:
                context["literal_calls"].pop(target.id, None)
                closed, value = _inert_literal(
                    stmt.value, known, context["literal_calls"]
                )
                if closed:
                    known[target.id] = value
                else:
                    known.pop(target.id, None)


def _reset_inert_branch(stmt, known, context, literal_calls_before):
    if not isinstance(stmt, (ast.If, ast.For, ast.While, ast.Try, ast.With)):
        return None
    preserve_mock_instances = (
        isinstance(stmt, ast.If)
        and isinstance(stmt.test, ast.Constant)
        and stmt.test.value is False
        and not stmt.orelse
    )
    known.clear()
    context["literal_calls"] = literal_calls_before
    if not preserve_mock_instances:
        context["mock_instances"].clear()
    return dict(context["helpers"])


def _inert_suite(statements, context, known=None, helpers=None):
    caller_context = context
    context = {
        **context,
        "names": dict(context.get("names", {})),
        "literal_calls": dict(context.get("literal_calls", {})),
        "mock_instances": dict(context.get("mock_instances", {})),
    }
    known, helpers = (
        dict(known or {}),
        dict(context["helpers"] if helpers is None else helpers),
    )
    for stmt in statements:
        literal_calls_before = dict(context["literal_calls"])
        result = _inert_statement(stmt, known, helpers, context)
        if result[0] != "NORMAL":
            caller_context["mock_instances"] = (
                dict(context["mock_instances"]) if result[0] == "RETURN" else {}
            )
            return result
        _track_inert_definition(stmt, known, helpers, context)
        _track_inert_assignment(stmt, known, helpers, context)
        reset_helpers = _reset_inert_branch(stmt, known, context, literal_calls_before)
        if reset_helpers is not None:
            helpers = reset_helpers
    caller_context["mock_instances"] = dict(context["mock_instances"])
    return "NORMAL", None


def inert_test_completion(node):
    """Classify bounded test completion as NORMAL, RETURN, RAISE, or UNKNOWN after excluding local bindings from inherited context."""
    if (
        not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        or sum(1 for _ in ast.walk(node)) > 512
    ):
        return "UNKNOWN", None
    context = _completion_context(node)
    context["test_function"] = node
    for name in _local_bindings(node):
        context["names"].pop(name, None)
        context["helpers"].pop(name, None)
        context["modules"].pop(name, None)
        context["literal_calls"].pop(name, None)
        context["mock_constructors"].pop(name, None)
        context["mock_instances"].pop(name, None)
    for arg in (
        *node.args.posonlyargs,
        *node.args.args,
        *node.args.kwonlyargs,
        node.args.vararg,
        node.args.kwarg,
    ):
        if arg is not None:
            context["names"].pop(arg.arg, None)
    return _inert_suite(node.body, context)


def inert_test_body(node):
    """Report an inert test body only when completion analysis proves normal fallthrough or return."""
    return inert_test_completion(node)[0] in {"NORMAL", "RETURN"}


def _source_callback_profile(source, symbol, tree, audit):
    from . import review_integrity_audit_base as integrity

    classes = [
        item
        for item in tree.body
        if isinstance(item, ast.ClassDef) and item.name == symbol
    ]
    if len(classes) != 1:
        return None
    methods = audit._inherited_source_methods(classes[0], tree)
    function = methods.get("__call__")
    if not audit._source_methods_are_stable(methods) or not isinstance(
        function, ast.AsyncFunctionDef
    ):
        return None
    aliases = audit._module_security_aliases(tree)
    return {
        "parameters": [
            item.arg for item in [*function.args.posonlyargs, *function.args.args][1:]
        ],
        "invoked": sorted(
            audit._source_callback_parameters(function, methods, aliases=aliases)
        ),
        "call_method": "__call__",
        "source": source.as_posix(),
        "source_sha256": getattr(tree, "_oracle_source_sha256", None),
        "source_ast_sha256": audit._oracle_tree_fingerprint(tree),
        "symbol": symbol,
        "virtual_dispatch": integrity.virtual_dispatch_defaults(
            methods, aliases, audit._effective_assertion
        ),
    }


def source_callback_invokers(imports, snapshots, summaries=None):
    """Derive callback profiles from captured imported class definitions."""
    audit = _late_module("review_audits")

    summaries = {} if summaries is None else summaries
    invokers = {}
    for local, (source, symbol) in imports.items():
        if source not in snapshots or symbol is None:
            continue
        key = (source, symbol)
        if key in summaries:
            profile = summaries[key]
        else:
            profile = _source_callback_profile(source, symbol, snapshots[source], audit)
            summaries[key] = profile
        if profile is not None:
            invokers[local] = profile
    return invokers


def source_callback_snapshot_state(snapshots, fingerprints):
    """Retain captured callback trees with their source fingerprints."""
    return (
        {
            path.resolve(): (tree, fingerprints.get(path))
            for path, tree in snapshots.items()
        },
        {},
    )


def source_callback_snapshot_context(captured_imports, root, index, summaries=None):
    """Rebuild callback context using the captured in-workspace imports."""

    if not captured_imports:
        return {"callback_invokers": {}, "_callback_source_trees": {}}
    root = Path(root).resolve()
    imports = {}
    for local, value in captured_imports.items():
        if (
            not isinstance(value, (tuple, list))
            or len(value) != 2
            or not isinstance(value[0], str)
        ):
            continue
        source = (root / value[0]).resolve()
        if source in index and source.is_relative_to(root):
            imports[local] = (source, value[1])
    trees = {source: index[source][0] for source, _ in imports.values()}
    invokers = source_callback_invokers(imports, trees, summaries)
    return {
        "callback_invokers": invokers,
        "_callback_source_trees": {
            Path(profile["source"]).resolve().as_posix(): index[
                Path(profile["source"]).resolve()
            ]
            for profile in invokers.values()
        },
    }


def source_node_reachable(node):
    """Exclude calls in a branch whose literal condition proves it cannot run."""
    for parent, child in getattr(node, "_oracle_ancestors", ()):
        if not isinstance(parent, ast.If):
            continue
        closed, selected = _inert_literal(parent.test, {})
        if closed and (
            child in parent.body and not selected or child in parent.orelse and selected
        ):
            return False
    return True


def _project_swallowed_function(function, helpers):
    if not isinstance(function, ast.FunctionDef) or len(function.decorator_list) != 1:
        return None
    if _own_scope_yield(function) or not _plain_zero_arg_signature(
        function, decorated=True
    ):
        return None
    decorator = function.decorator_list[0]
    if not isinstance(decorator, ast.Name):
        return None
    wrapper = helpers.get(decorator.id)
    attempt = _swallower_try(wrapper) if wrapper is not None else None
    if attempt is None:
        return None
    projected = _swallowed_function_projection(function, attempt)
    return projected if _inert_definition(projected) else None


def _swallower_handler(attempt):
    if len(attempt.handlers) != 1 or attempt.orelse or attempt.finalbody:
        return False
    (handler,) = attempt.handlers
    if handler.name is not None or not isinstance(handler.type, ast.Name):
        return False
    if handler.type.id != "AssertionError" or len(handler.body) != 1:
        return False
    return isinstance(handler.body[0], ast.Pass)


def _own_scope_yield(function):
    pending = list(function.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            continue
        pending.extend(ast.iter_child_nodes(node))
    return False


def _swallower_try(wrapper):
    attempt = _wrapper_attempt(wrapper)
    if attempt is None:
        return None
    callback = wrapper.args.args[0].arg
    inner = wrapper.body[0]
    if inner.name == callback or callback == "AssertionError":
        return None
    return (
        attempt
        if _swallower_call(attempt, callback) and _swallower_handler(attempt)
        else None
    )


def _single_callback_function(function):
    if not isinstance(function, ast.FunctionDef) or not _inert_definition(function):
        return False
    args = function.args
    return (
        len(args.args) == 1
        and not any(
            (
                args.posonlyargs,
                args.vararg,
                args.kwonlyargs,
                args.kwarg,
                args.defaults,
                args.kw_defaults,
            )
        )
        and args.args[0].annotation is None
    )


def _wrapper_attempt(wrapper):
    if not _single_callback_function(wrapper) or len(wrapper.body) != 2:
        return None
    inner, returned = wrapper.body
    if not _plain_zero_arg_signature(inner) or len(inner.body) != 1:
        return None
    if not _returns_named_function(returned, inner):
        return None
    attempt = inner.body[0]
    return attempt if isinstance(attempt, ast.Try) else None


def _returns_named_function(statement, function):
    return (
        isinstance(statement, ast.Return)
        and isinstance(statement.value, ast.Name)
        and statement.value.id == function.name
    )


def _plain_zero_arg_signature(function, *, decorated=False):
    if not isinstance(function, ast.FunctionDef):
        return False
    args = function.args
    return not any(
        (
            function.decorator_list if not decorated else (),
            getattr(function, "type_params", ()),
            function.returns,
            args.posonlyargs,
            args.args,
            args.vararg,
            args.kwonlyargs,
            args.kwarg,
            args.defaults,
            args.kw_defaults,
            function.type_comment,
        )
    )


def _function_definition_completion(stmt, helpers, context):
    if _swallow_projection_statement(stmt, helpers, context):
        return "NORMAL", None
    return _definition_completion(stmt, context)


def _swallowed_function_projection(function, attempt):
    fields = {
        name: getattr(function, name)
        for name in function._fields
        if name not in {"body", "decorator_list"}
    }
    fields["body"] = [
        ast.Try(
            body=list(function.body),
            handlers=attempt.handlers,
            orelse=attempt.orelse,
            finalbody=attempt.finalbody,
        )
    ]
    fields["decorator_list"] = []
    projected = ast.FunctionDef(**fields)
    for name in function._attributes:
        setattr(projected, name, getattr(function, name, None))
    return projected


def _swallow_projection_statement(statement, helpers, context):
    if not isinstance(statement, ast.FunctionDef) or not statement.decorator_list:
        return False
    projected = _project_swallowed_function(statement, helpers)
    if projected is None:
        return False
    context["swallowed_function_projections"][id(statement)] = projected
    return True


def _swallower_call(attempt, callback):
    if len(attempt.body) != 1:
        return False
    statement = attempt.body[0]
    if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
        return False
    call = statement.value
    if not isinstance(call.func, ast.Name) or call.func.id != callback:
        return False
    return not call.args and not call.keywords


INERT_BODY_HELPERS = (
    _captured_noop_definition,
    _captured_noop_import,
    _noop_import_completion,
    _inert_created_expression,
    _uncalled_mock_method_lookup,
    _canonical_call_completion,
    _captured_star_module_unambiguous,
    _completion_module_imports,
    _provider_star_imports_closed,
    _builtin_provider_reference_closed,
    _provider_reference_transfer_closed,
    _provider_reference_closed,
    _provider_transfer_implicit_binding,
    _closed_star_import_source,
    _canonical_star_export,
    _closed_star_exports,
    _provider_transfer_target,
    _provider_transfer_rebound,
    _provider_transfer_load_closed,
    _provider_transfer_closed,
    _manager_transfer,
    _module_manager_names,
    _canonical_completion_import,
    _inert_warning_filter,
    _completion_provider_captured,
    _nullcontext_arguments_closed,
    _exception_names,
    _inert_literal,
    _inert_integer_arithmetic,
    _inert_integer_operation,
    _inert_definition,
    _class_creation_context_closed,
    _completion_context,
    _completion_name,
    _completion_catches,
    _docstring,
    _local_bindings,
    _builtins_completion_context,
    _stored_names,
    _module_bindings,
    _module_provider_aliases,
    _imported_provider_names_closed,
    _completion_import_names,
    _simple_exception_classes,
    _module_pass_context_closed,
    _module_pass_helpers,
    _inert_coroutine_signature,
    _coroutine_call_arity_matches,
    _module_mock_imports,
    _captured_mock_owner_is_exclusive,
    _module_mock_constructors,
    _module_helper_references_closed,
    _module_binding_conflict,
    _module_helper_kind,
    _inert_helper_stub,
    _inert_helper_signature,
    _inert_helper_call,
    _inert_literal_call,
    _inert_range_call,
    _inert_lambda_call,
    _static_inert_literal,
    _inert_boolean_expression,
    _inert_equality_expression,
    _inert_starred_list,
    _local_literal_returns,
    _module_namespace_access_closed,
    _literal_return_context,
    _literal_return_scope,
    _literal_return_function_summary,
    _literal_zero_arg_constant_return,
    _literal_direct_references_closed,
    _literal_empty_lambda_summary,
    _literal_empty_lambda,
    _literal_lambda_binding_closed,
    _helper_alias,
    _callback_helper_parameter,
    _callback_helper,
    _mock_constructor_kind,
    _mock_state_assertion_call,
    _inert_mock_call,
    _inert_assigned_coroutine_creation,
    _run_inert_helper,
    _track_inert_definition,
    _track_inert_assignment,
    _reset_inert_branch,
    _inert_expression,
    _function_needs_arguments,
    _simple_completion,
    _definition_completion,
    _bound_name_identity_assertion,
    _raise_completion,
    _assignment_completion,
    _conditional_completion,
    _loop_completion,
    _inert_empty_generator_creation,
    _handler_identity,
    _try_completion,
    _with_completion,
    _inert_statement,
    _inert_suite,
    inert_test_completion,
    inert_test_body,
    _source_profile_import_bound,
    _source_single_import,
    _source_test_import_closed,
    _source_plain_import_names,
    _source_callback_if,
    _source_callback_expression,
    _source_partial_shape,
    _source_call_actuals_closed,
    _source_method_reference_closed,
    _source_forwarded_bindings,
    _source_profile_identity_closed,
    _source_callback_signature_closed,
    _source_literal_string_mapping,
    _source_scope_mapping_assignment,
    _source_scope_item_target,
    _source_class_creation_shape,
    _source_virtual_order_closed,
    _source_import_binding_closed,
    _source_import_rebinding,
    _source_module_creation_closed,
    _source_module_statement_names,
    _source_init_completion_closed,
    _source_init_assignment_closed,
    _source_init_value_closed,
    _source_none_guard,
    source_callback_flow_summary,
    source_callback_invokers,
    source_callback_snapshot_context,
    source_callback_snapshot_state,
    _source_arguments,
    _source_formals_unique,
    _source_method_signature_closed,
    _source_method_defaults_closed,
    _source_default_closed,
    _source_callback_profile,
    _source_callback_suite,
    _source_partial_binding,
    _source_callback_call,
    _source_method_completion,
    _source_safe_value,
    _source_self_method,
    source_node_reachable,
    source_hollow_completion,
    _source_callback_profile_hollow,
    _source_callback_method_flow,
    _source_profile_tree,
    _source_callback_class_closed,
    _source_callback_test,
    _source_callback_instance,
    _source_callback_invocation,
    _source_callback_targets_closed,
    _source_assignment_target,
    _source_test_definitions_closed,
    _source_test_call_values_closed,
    _source_callback_test_shape,
    _source_callback_target_closed,
    _source_virtual_hollow_test,
    _source_virtual_class_closed,
    _source_virtual_test_flow,
    _source_virtual_test_case,
    _source_virtual_call_binding,
    _source_virtual_call_is_hollow,
    _source_virtual_base_closed,
    _source_virtual_base_structure,
    _source_virtual_init_bindings_closed,
    _source_virtual_signatures_closed,
    _source_class_methods,
    _source_virtual_constructors,
    _source_virtual_test_calls,
    _source_virtual_test_shape,
    _source_virtual_scope_assignment,
    _source_virtual_scope_binding,
    _source_virtual_scope_item_write,
    _source_virtual_call_values_closed,
    _source_name_rebound,
    _source_virtual_constructor_bound,
    _source_virtual_empty_body,
    _source_virtual_dispatch_call,
    _source_virtual_dispatched_without_await,
    _source_virtual_dead_dispatch,
    _source_virtual_call_binds,
    _source_virtual_guard_returns,
    _source_virtual_return_branch,
    _source_virtual_dispatch_stmt,
    _source_virtual_guard_mismatch,
    _source_virtual_scope_mapping,
    _source_virtual_weak_assertion,
    _swallowed_function_projection,
    _function_definition_completion,
    _plain_zero_arg_signature,
    _single_callback_function,
    _returns_named_function,
    _wrapper_attempt,
    _swallower_call,
    _swallower_handler,
    _swallower_try,
    _own_scope_yield,
    _project_swallowed_function,
    _swallow_projection_statement,
)


def _registry_kind(test, register, registry, callback, functions):
    if isinstance(register, ast.AsyncFunctionDef):
        return "empty"
    if _registry_rebound_identity_decorator(test, register, callback, functions):
        return "empty"
    body = [stmt for stmt in register.body if not ri._is_docstring(stmt)]
    param = register.args.args[0].arg
    if (
        len(body) == 1
        and isinstance(body[0], ast.Return)
        and isinstance(body[0].value, ast.Name)
        and body[0].value.id == param
    ):
        return "empty"
    if ri._callback_registration_body(register, registry):
        if len(callback.decorator_list) > 1:
            return "noop"
        return "callback"
    append = body[0].value if len(body) == 2 and isinstance(body[0], ast.Expr) else None
    if (
        isinstance(append, ast.Call)
        and isinstance(append.func, ast.Attribute)
        and append.func.attr == "append"
        and isinstance(append.func.value, ast.Name)
        and append.func.value.id == registry
        and len(append.args) == 1
        and not append.keywords
        and ri._registry_noop_lambda(append.args[0])
        and isinstance(body[1], ast.Return)
        and isinstance(body[1].value, ast.Name)
        and body[1].value.id == param
    ):
        return "noop"


def _registry_rebound_identity_decorator(test, register, callback, functions):
    if len(functions) != 2 or len(callback.decorator_list) != 1:
        return False
    body = [stmt for stmt in test.body if not ri._is_docstring(stmt)]
    return (
        len(body) >= 4
        and body[0] is not register
        and body[1] is register
        and isinstance(body[2], ast.Assign)
        and len(body[2].targets) == 1
        and isinstance(body[2].targets[0], ast.Name)
        and body[2].targets[0].id == register.name
        and ri._registry_identity_lambda(body[2].value, register.args.args[0].arg)
        and body[3] is callback
        and isinstance(callback.decorator_list[0], ast.Name)
        and callback.decorator_list[0].id == register.name
    )


def _registry_callback_has_no_freevars(test, callback):
    try:
        module = ast.Module(body=[test], type_ignores=[])
        code = compile(module, "<callback-closure-proof>", "exec")
    except (MemoryError, RecursionError, SyntaxError, TypeError, ValueError):
        return False
    pending = [code]
    matches = []
    while pending:
        current = pending.pop()
        pending.extend(
            value for value in current.co_consts if isinstance(value, type(code))
        )
        if current.co_name == callback.name:
            matches.append(current)
    return len(matches) == 1 and not matches[0].co_freevars


def _registry_callback_code_compatible(test, callback):
    args = callback.args if isinstance(callback, ast.FunctionDef) else None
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
        and not any(
            isinstance(node, (ast.Yield, ast.YieldFrom, ast.Await))
            for node in ri._lexical_nodes(callback)
        )
        and _registry_callback_has_no_freevars(test, callback)
    )


def _registry_noop_code_assignment(stmt, target, test, callback):
    return bool(
        isinstance(stmt, ast.Assign)
        and len(stmt.targets) == 1
        and isinstance(stmt.targets[0], ast.Attribute)
        and stmt.targets[0].attr == "__code__"
        and isinstance(stmt.targets[0].value, ast.Name)
        and stmt.targets[0].value.id == target
        and isinstance(stmt.value, ast.Attribute)
        and stmt.value.attr == "__code__"
        and isinstance(stmt.value.value, ast.Lambda)
        and ri._registry_noop_lambda(stmt.value.value)
        and _registry_callback_code_compatible(test, callback)
    )


def _registry_callback_never_executes_or_asserts(callback):
    if isinstance(callback, ast.AsyncFunctionDef) or any(
        isinstance(node, (ast.Yield, ast.YieldFrom))
        for node in ri._lexical_nodes(callback)
    ):
        return True
    body = [stmt for stmt in callback.body if not ri._is_docstring(stmt)]
    return bool(
        len(body) == 1
        and isinstance(body[0], ast.If)
        and isinstance(body[0].test, ast.Constant)
        and body[0].test.value is False
        and not body[0].orelse
        and len(body[0].body) == 1
        and isinstance(body[0].body[0], ast.Assert)
        or len(body) == 2
        and isinstance(body[0], ast.Return)
        and body[0].value is None
        and isinstance(body[1], ast.Assert)
    )


def _registry_early_return(stmt):
    return bool(
        isinstance(stmt, ast.If)
        and isinstance(stmt.test, ast.Constant)
        and stmt.test.value is True
        and len(stmt.body) == 1
        and isinstance(stmt.body[0], ast.Return)
        and stmt.body[0].value is None
        and not stmt.orelse
    )


def _registry_update(stmt, registry, aliases, state, reserved, callback, test):
    if (
        isinstance(stmt, ast.Assign)
        and len(stmt.targets) == 1
        and isinstance(stmt.targets[0], ast.Name)
    ):
        name = stmt.targets[0].id
        if (
            name == registry
            and isinstance(stmt.value, ast.List)
            and not stmt.value.elts
        ):
            return "empty" if len(aliases) == 1 else None
        if isinstance(stmt.value, ast.Name) and stmt.value.id in aliases:
            if name in reserved and name != registry:
                return None
            aliases.add(name)
            return state
        return None
    if (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Call)
        and isinstance(stmt.value.func, ast.Attribute)
        and stmt.value.func.attr == "clear"
        and isinstance(stmt.value.func.value, ast.Name)
        and stmt.value.func.value.id in aliases
        and not stmt.value.args
        and not stmt.value.keywords
    ):
        return "empty"
    if _registry_noop_code_assignment(stmt, callback.name, test, callback):
        return state if state == "empty" else "noop"
    return state if isinstance(stmt, ast.Pass) else None


def _registry_call(stmt, target):
    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
        return None
    call = stmt.value
    return (
        call
        if isinstance(call.func, ast.Name)
        and call.func.id == target
        and len(call.args) == 1
        and isinstance(call.args[0], ast.Constant)
        and not call.keywords
        else None
    )


def _registry_body_prefix(test, initial, register, callback, functions):
    body = [stmt for stmt in test.body if not ri._is_docstring(stmt)]
    wrappers = [fn for fn in functions if fn not in (register, callback)]
    rebound = _registry_rebound_identity_decorator(test, register, callback, functions)
    prefix = [initial, register]
    if rebound:
        prefix.extend((body[2], callback))
    else:
        prefix.extend((*wrappers, callback))
    if body[: len(prefix)] != prefix:
        return None
    return body, wrappers, rebound


def _registry_skip_definition(
    stmt, initial, register, callback, wrappers, rebound, body
):
    return bool(
        stmt in (initial, register, callback, *wrappers)
        or rebound
        and stmt is body[2]
        or ri._is_docstring(stmt)
    )


def _registry_loop_inert(test, stmt, registry, aliases, reserved, state, callback):
    guarded = isinstance(stmt, ast.Try)
    loop = stmt.body[0] if guarded and len(stmt.body) == 1 else stmt
    if (
        not isinstance(loop, ast.For)
        or loop.orelse
        or not isinstance(loop.target, ast.Name)
    ):
        return False
    target = loop.target.id
    if target in reserved or target in aliases:
        return False
    if guarded and (
        stmt.orelse
        or stmt.finalbody
        or len(stmt.handlers) != 1
        or not isinstance(stmt.handlers[0].type, ast.Name)
        or stmt.handlers[0].type.id != "AssertionError"
        or stmt.handlers[0].name is not None
        or not all(isinstance(node, ast.Pass) for node in stmt.handlers[0].body)
    ):
        return False
    known_iter = (
        isinstance(loop.iter, ast.List)
        and not loop.iter.elts
        or (isinstance(loop.iter, ast.Name) and loop.iter.id in aliases)
    )
    if not known_iter:
        return False
    if not loop.body:
        return True
    if (
        len(loop.body) == 3
        and isinstance(loop.body[0], ast.Assign)
        and len(loop.body[0].targets) == 1
        and isinstance(loop.body[0].targets[0], ast.Name)
        and loop.body[0].targets[0].id not in reserved | aliases | {target}
        and isinstance(loop.body[0].value, ast.Name)
        and loop.body[0].value.id == target
        and _registry_noop_code_assignment(
            loop.body[1], loop.body[0].targets[0].id, test, callback
        )
        and _registry_call(loop.body[2], target) is not None
    ):
        return True
    if isinstance(loop.body[0], ast.Break):
        return (
            len(loop.body) == 1
            or len(loop.body) == 2
            and _registry_call(loop.body[1], target) is not None
        )
    dead = loop.body[0]
    if (
        len(loop.body) == 1
        and isinstance(dead, ast.If)
        and isinstance(dead.test, ast.Constant)
        and dead.test.value is False
        and not dead.orelse
        and len(dead.body) == 1
        and _registry_call(dead.body[0], target)
    ):
        return True
    call = _registry_call(loop.body[-1], target)
    if call is None:
        return False
    rebound = (
        len(loop.body) == 2
        and isinstance(loop.body[0], ast.Assign)
        and len(loop.body[0].targets) == 1
        and isinstance(loop.body[0].targets[0], ast.Name)
        and loop.body[0].targets[0].id == target
        and ri._registry_noop_lambda(loop.body[0].value)
    )
    canonical = len(loop.body) == 1 or rebound
    empty = isinstance(loop.iter, ast.List) or state == "empty"
    caught = (
        guarded
        and isinstance(loop.iter, ast.Name)
        and loop.iter.id == registry
        and state == "callback"
        and ri._registry_swallowed_assertion(test, callback, call)
    )
    return bool(
        canonical
        and (
            empty
            or rebound
            or state == "noop"
            or caught
            or state == "callback"
            and _registry_callback_never_executes_or_asserts(callback)
        )
    )


def inert_registered_callback_body(test):
    """Prove inertness only for a bounded, closed local callback registry."""
    context = ri._callback_registry_context(
        test, {}, closed=True, inert_kind=_registry_kind
    )
    if context is None:
        return False
    initial, registry, register, callbacks, functions, state = context
    callback = callbacks[0]
    owned = {registry, register.name, callback.name, register.args.args[0].arg}
    if (
        len(owned) != 4
        or getattr(register, "type_params", ())
        or getattr(callback, "type_params", ())
    ):
        return False
    prefix = _registry_body_prefix(test, initial, register, callback, functions)
    if prefix is None:
        return False
    body, wrappers, rebound = prefix
    reserved = owned
    aliases = {registry}
    for stmt in test.body:
        if _registry_skip_definition(
            stmt, initial, register, callback, wrappers, rebound, body
        ):
            continue
        if isinstance(stmt, ast.Return) and stmt.value is None:
            return True
        if _registry_early_return(stmt):
            return True
        updated = _registry_update(
            stmt, registry, aliases, state, reserved, callback, test
        )
        if updated is not None:
            state = updated
            continue
        if not _registry_loop_inert(
            test, stmt, registry, aliases, reserved, state, callback
        ):
            return False
    return True


_REGISTRY_LOCAL_HELPERS = (
    _registry_kind,
    _registry_rebound_identity_decorator,
    _registry_callback_has_no_freevars,
    _registry_callback_code_compatible,
    _registry_noop_code_assignment,
    _registry_callback_never_executes_or_asserts,
    _registry_early_return,
    _registry_body_prefix,
    _registry_skip_definition,
    _registry_update,
    _registry_call,
    _registry_loop_inert,
)


def obviously_empty_test_body(node: ast.AST) -> bool:
    """Combine inert-test, registered-callback, and source-proven unittest checks to identify an obviously empty test body."""
    from .type_intent_hollow import source_proven_unittest_vacuity

    return (
        inert_test_body(node)
        or inert_registered_callback_body(node)
        or source_proven_unittest_vacuity(node)
    )


CALLBACK_HELPERS = (
    *callbacks.CACHE_HELPERS,
    ri._click_provider_escapes,
    uninvoked_click_callback,
    inert_registered_callback_body,
    obviously_empty_test_body,
    *_REGISTRY_LOCAL_HELPERS,
    *ri._CALLBACK_REGISTRY_HELPERS,
)
