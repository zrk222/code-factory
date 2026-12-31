"""Three fail-closed senior-review controls: intent/diff, freshness, and policy ownership."""

from __future__ import annotations
from concurrent.futures import CancelledError, wait
from multiprocessing import Pipe
from threading import Event
from time import monotonic
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from . import runtime_audit_stateful as worker_state
from .runtime_audit_stateful import (
    _database_utf8,
    _PROVIDER_ROOTS,
    _STOCK_AST_PARSE,
    _ScanDrainTimeout,
    _drain_scan_siblings,
    _owned_import_roots,
    _spawn_replica_limit,
    _spawn_snapshots,
    _sources_cache_digest,
    _cacheable_replica,
)

import hashlib
import sys
import io
import re
import ast
from contextlib import nullcontext
from . import import_context
from .import_context import (
    record_sql_parameter_call,
    replay_sql_parameter_calls,
    sql_scope_source_sink_findings,
    _security_observable_scopes,
    _security_structural_oversized,
    _security_loop_block_findings as _security_loop_block_findings,
    _bound_names as _bound_names,
    _security_call_leaf as _security_call_leaf,
    bind_security_call_scopes as bind_security_call_scopes,
    _security_ast_span_contains as _security_ast_span_contains,
    _bind_security_scope_node as _bind_security_scope_node,
    _bind_security_function as _bind_security_function,
    _bind_security_class as _bind_security_class,
    _function_annotations as _function_annotations,
    _security_scope_local_names as _security_scope_local_names,
    _security_scope_nonlocal_names as _security_scope_nonlocal_names,
    _security_scope_declared_names as _security_scope_declared_names,
    _security_module_scope as _security_module_scope,
    _security_apply_import_bindings as _security_apply_import_bindings,
    encode_structural_context as encode_structural_context,
    decode_structural_context as decode_structural_context,
)
import tokenize
from collections.abc import Mapping
from .runtime_audit_integrity import (
    assigned_sync_function_call as assigned_sync_function_call,
    test_execution_findings as test_execution_findings,
    native_test_probe as native_test_probe,
    _oracle_call_candidates as _oracle_call_candidates,
    _oracle_stable_call as _oracle_stable_call,
    _later_test_binding as _later_test_binding,
    _asserted_coroutine_call as _asserted_coroutine_call,
    _unawaited_coroutine_finding as _unawaited_coroutine_finding,
    _nearest_native_function_scope as _nearest_native_function_scope,
    _native_call_probe_lines as _native_call_probe_lines,
    native_execution_helpers as native_execution_helpers,
    runtime_callback_coverage as runtime_callback_coverage,
    _LiteralConsumers as _LiteralConsumers,
)
from pathlib import Path
from typing import Any
from .runtime_audit_common import RuntimeAuditError
from .release_route_integrity import (
    verify_intent_diff as verify_intent_diff,
    verify_policy_pack as verify_policy_pack,
    verify_receipt_freshness as verify_receipt_freshness,
)
from .source_provenance import NativeOraclePayload as NativeOraclePayload
from . import _source_binding_helpers as _package_source_binding_helpers
from . import _fresh_tree_index
from .security_effect_audit import (
    TLS_VERIFY_PROVIDERS as _TLS_VERIFY_PROVIDERS,
    flow_taints,
)
from .primitive_observation_binding import (
    credential_context_cache_schema as credential_context_cache_schema,
    valid_source_span,
)

from .semantic_credential_sensor import (
    _security_scope_request_aliases as _security_scope_request_aliases,
    _security_statement_operand_flow as _security_statement_operand_flow,
)

from .finite_capture import (
    assignment_return_reader as _assignment_return_reader,
    _security_merge_exit_states as _security_merge_exit_states,
    _security_merge_branch_states as _security_merge_branch_states,
    security_helper_return_tainted as _security_helper_return_tainted,
    _security_transfer_assignment_targets as _security_transfer_assignment_targets,
    _SecurityFlowState as _SecurityFlowState,
    _security_merge_structural_states as _security_merge_structural_states,
    _security_structural_expression as _security_structural_expression,
    _security_store_structural_targets as _security_store_structural_targets,
)

from .captured_security_audit import (
    _NATIVE_INPUT_EPOCH_BINDINGS as _NATIVE_INPUT_EPOCH_BINDINGS,
    _security_request_binary_decode_kind as _security_request_binary_decode_kind,
    _security_bind_local_native_input_precondition as _security_bind_local_native_input_precondition,
    _security_local_request_provider_identity_uncertain as _security_local_request_provider_identity_uncertain,
    _security_shell_call_shape_for_flow as _security_shell_call_shape_for_flow,
    _security_local_provider_identity_uncertain as _security_local_provider_identity_uncertain,
    _native_input_inventory_epoch as _captured_input_inventory_epoch,
)
from . import audit_action_refs
from .audit_action_refs import _with_captured_operand_proof
from .finite_capture import security_literal_branch_blocks
from .primitive_observation_binding import (
    bind_fixed_program_workspace as bind_workspace,
)
from .primitive_observation_binding import closed_declaration_binding
from .primitive_observation_binding import finite_eval_binding
from .primitive_observation_binding import fixed_primitive_binding
from .primitive_observation_binding import fixed_program_builtin_identity
from .primitive_observation_binding import fixed_program_witness as witness
from .primitive_observation_binding import (
    fixed_program_workspace_helpers as workspace_helpers,
)
from .source_provenance import credential_consumer_helpers as helpers
from .source_provenance import public_symbolic_findings
from functools import partial

_valid_source_span = valid_source_span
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


def _oracle_checks():
    from . import test_oracle_misuse

    return test_oracle_misuse


def _click_provider_escapes(module, aliases):
    return _oracle_checks()._click_provider_escapes(module, aliases)


def _lexical_nodes(node: ast.AST):
    from .review_audits import _body_nodes

    yield node
    for child in import_context._direct_ast_children(node):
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


def import_smoke_oracle(node: ast.AST) -> bool:
    """Recognize import-availability/export smoke tests, not semantic coverage."""
    return _oracle_checks().import_smoke_oracle(node)


def _structural_oracle_context(
    tree: ast.Module, imports: dict, snapshots: dict
) -> dict:
    return _oracle_checks()._structural_oracle_context(tree, imports, snapshots)


def annotated_callable_oracle(node: ast.AST, context: dict) -> bool:
    """Identify typed-stub construction only when the callee class is source-bound."""
    return _oracle_checks().annotated_callable_oracle(node, context)


def structural_oracle_status(node: ast.AST, context: dict) -> str | None:
    """Return the proven structural test behavior, or None when evidence is insufficient."""
    return _oracle_checks().structural_oracle_status(node, context)


def structural_oracle_finding(
    node: ast.AST, relative: str, context: dict
) -> dict | bool | None:
    """Map a structural oracle to an exemption or an explicitly unverified finding."""
    return _oracle_checks().structural_oracle_finding(node, relative, context)


def benchmark_configuration(root, files, read_bytes, limit):
    """Bind exact CodSpeed argv targets; malformed or missing inputs grant nothing."""
    return _oracle_checks().benchmark_configuration(root, files, read_bytes, limit)


def oracle_configuration(root, files, typecheck_inputs, read_bytes, limit):
    """Combine bounded type-checker and benchmark configuration identities."""
    return _oracle_checks().oracle_configuration(
        root, files, typecheck_inputs, read_bytes, limit
    )


def bind_benchmark_context(contexts, snapshots, benchmark_sources):
    """Bind module markers and immutable loop bounds without running project code."""
    return _oracle_checks().bind_benchmark_context(
        contexts, snapshots, benchmark_sources
    )


def _oracle_bound_names(statement: ast.AST) -> set[str]:
    return _oracle_checks()._oracle_bound_names(statement)


def callback_argument(call: ast.Call, function: ast.AST, parameter: str) -> str | None:
    """Return an explicitly supplied name from a valid source call binding."""
    try:
        value = bind_source_call(call, function, apply_defaults=False).get(parameter)
    except ValueError:
        return None
    return value.id if isinstance(value, ast.Name) else None


def _callback_registry_mutated(
    test: ast.AST, name: str, initial: ast.AST, append: ast.AST
) -> bool:
    for node in ast.walk(test):
        if node is initial.targets[0]:
            continue
        if (
            isinstance(node, ast.Name)
            and node.id == name
            and isinstance(node.ctx, (ast.Store, ast.Del))
        ):
            return True
        if (
            isinstance(node, (ast.Assign, ast.AnnAssign))
            and isinstance(node.value, ast.Name)
            and node.value.id == name
        ):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == name:
                if node is not append.value:
                    return True
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            if node.value.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
                return True
    return False


def _callback_catches_assertion(function: ast.AST) -> bool:
    for node in ast.walk(function):
        if not isinstance(node, ast.Try):
            continue
        for handler in node.handlers:
            if handler.type is None:
                return True
            caught = {
                item.id for item in ast.walk(handler.type) if isinstance(item, ast.Name)
            }
            if caught & {"AssertionError", "Exception", "BaseException"}:
                return True
    return False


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


def _callback_has_live_assertion(
    callback, aliases, strong_assertion, effective_assertion
):
    if _callback_catches_assertion(callback):
        return False
    nodes = list(_lexical_nodes(callback))
    if any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in nodes):
        return False
    return strong_assertion(callback, aliases) and any(
        isinstance(node, ast.Assert) and effective_assertion(node, aliases)
        for node in nodes
    )


def _callback_registry_dispatch(test, registry, registration, register, callbacks):
    names = {fn.name for fn in callbacks}
    if any(
        isinstance(node, ast.Name)
        and (
            (node.id == register.name and isinstance(node.ctx, (ast.Store, ast.Del)))
            or (
                node.id in names
                and isinstance(node.ctx, (ast.Load, ast.Store, ast.Del))
            )
        )
        for node in ast.walk(test)
    ):
        return False
    for loop in (node for node in test.body if isinstance(node, ast.For)):
        if not (
            isinstance(loop.iter, ast.Name)
            and loop.iter.id == registry
            and isinstance(loop.target, ast.Name)
        ):
            continue
        target = loop.target.id
        if any(
            isinstance(
                node,
                (ast.Try, ast.With, ast.Break, ast.Continue, ast.Return, ast.Raise),
            )
            for statement in loop.body
            for node in ast.walk(statement)
        ):
            continue
        if any(
            isinstance(node, ast.Name)
            and node.id == target
            and isinstance(node.ctx, (ast.Store, ast.Del))
            for statement in loop.body
            for node in ast.walk(statement)
        ):
            continue
        if any(
            isinstance(statement, (ast.Return, ast.Raise))
            and statement.lineno < loop.lineno
            for statement in test.body
        ):
            continue
        allowed_before = {id(register), *(id(fn) for fn in callbacks)}
        if any(
            statement.lineno < loop.lineno
            and id(statement) not in allowed_before
            and not (
                isinstance(statement, ast.Assign)
                and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
                and statement.targets[0].id == registry
            )
            and not _is_docstring(statement)
            for statement in test.body
        ):
            continue
        calls = [
            statement.value
            for statement in loop.body
            if isinstance(statement, ast.Expr)
            and isinstance(statement.value, ast.Call)
            and isinstance(statement.value.func, ast.Name)
            and statement.value.func.id == target
        ]
        if (
            len(calls) != len([s for s in loop.body if not _is_docstring(s)])
            or not calls
        ):
            continue
        if any(
            isinstance(node, ast.Name)
            and node.id == registry
            and isinstance(node.ctx, ast.Load)
            and id(node) not in {id(registration.value.func.value), id(loop.iter)}
            for node in ast.walk(test)
        ):
            continue
        return True
    return False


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


def registered_callback_oracle(test, aliases, strong_assertion, effective_assertion):
    """Prove direct local append-registry dispatch; unsupported syntax is unproven."""
    context = _callback_registry_context(test, aliases)
    if context is None:
        return False
    initial, registry, register, callbacks, _functions, _state = context
    registration = _callback_registration_body(register, registry)
    if registration is None or _callback_registry_mutated(
        test, registry, initial, registration
    ):
        return False
    if any(
        not _callback_has_live_assertion(
            fn, aliases, strong_assertion, effective_assertion
        )
        for fn in callbacks
    ):
        return False
    return _callback_registry_dispatch(
        test, registry, registration, register, callbacks
    )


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


def _fixture_name(fn: ast.AST, aliases: dict[str, str]) -> str | None:
    for dec in getattr(fn, "decorator_list", ()):
        call = dec if isinstance(dec, ast.Call) else None
        if _resolve(call.func if call else dec, aliases) in {
            "pytest.fixture",
            "_pytest.fixture",
        }:
            return (
                next(
                    (
                        k.value.value
                        for k in (call.keywords if call else ())
                        if k.arg == "name"
                        and isinstance(k.value, ast.Constant)
                        and isinstance(k.value.value, str)
                    ),
                    None,
                )
                or fn.name
            )
    return None


def _fixture_step(
    stmt: ast.AST, app: str | None, testing: bool, aliases: dict
) -> tuple[str | None, bool]:
    if (
        app
        and isinstance(stmt, (ast.If, ast.Try, ast.For, ast.While, ast.With))
        and _mutated(ast.Module(body=[stmt], type_ignores=[]), {app})
    ):
        return app, False
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        value, names = stmt.value, _targets(stmt)
        if (
            isinstance(value, ast.Call)
            and _resolve(value.func, aliases) == "flask.Flask"
        ):
            return names[0] if len(names) == 1 else None, False
        if app and app in names:
            return None, False
        if app and any(
            _name(t).endswith((".testing", ".config['TESTING']", '.config["TESTING"]'))
            and _name(t).rsplit(".", 1)[0] == app
            for t in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target])
        ):
            return app, isinstance(value, ast.Constant) and value.value is True
    if (
        isinstance(stmt, ast.Expr)
        and app is not None
        and isinstance(stmt.value, ast.Call)
        and _name(stmt.value.func) == app + ".config.update"
    ):
        if stmt.value.args or any(
            keyword.arg is None for keyword in stmt.value.keywords
        ):
            return app, False
        setting = next(
            (k.value for k in stmt.value.keywords if k.arg == "TESTING"), None
        )
        if setting is not None:
            return app, isinstance(setting, ast.Constant) and setting.value is True
    return app, testing


def _fixture_terminal(
    stmt: ast.AST, app: str | None, testing: bool, aliases: dict
) -> bool | None:
    if isinstance(stmt, ast.Return):
        value = stmt.value
    elif isinstance(stmt, ast.Expr) and isinstance(
        stmt.value, (ast.Yield, ast.YieldFrom)
    ):
        value = stmt.value.value
    else:
        return None
    if value is None:
        return False
    return testing if isinstance(value, ast.Name) and value.id == app else False


def _fixture_testing(fn: ast.AST, aliases: dict[str, str]) -> bool:
    shadowed = {
        item.arg for item in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    }
    aliases = {name: value for name, value in aliases.items() if name not in shadowed}
    app, testing = None, False
    for stmt in getattr(fn, "body", ()):
        app, testing = _fixture_step(stmt, app, testing, aliases)
        result = _fixture_terminal(stmt, app, testing, aliases)
        if result is not None:
            return result
    return False


def flask_fixture_apps(tree: ast.AST, aliases: dict[str, str]) -> dict[str, bool]:
    """Summarize testing-enabled Flask fixture source; does not prove runtime execution."""
    return {
        name: _fixture_testing(fn, aliases)
        for fn in getattr(tree, "body", ())
        if (name := _fixture_name(fn, aliases))
    }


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


def _flask_alias_roots(test: ast.AST, roots: set[str]) -> set[str]:
    aliases = set(roots)
    changed = True
    while changed:
        changed = False
        for stmt in _test_nodes(test):
            if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                continue
            value = getattr(stmt, "value", None)
            source = _dispatch_root(value)
            if source in aliases:
                before = len(aliases)
                aliases.update(_targets(stmt))
                changed |= len(aliases) != before
    return aliases


def _mutated(test: ast.AST, apps: set[str], roots: set[str] | None = None) -> bool:
    roots = roots or apps
    for n in _test_nodes(test):
        if (
            isinstance(n, ast.Name)
            and n.id in apps
            and isinstance(n.ctx, (ast.Store, ast.Del))
        ):
            return True
        if (
            isinstance(n, ast.Attribute)
            and _dispatch_root(n.value) in roots
            and (
                isinstance(n.ctx, (ast.Store, ast.Del))
                or n.attr in {"config", "testing"}
            )
        ):
            return True
        if (
            isinstance(n, ast.Subscript)
            and isinstance(n.ctx, (ast.Store, ast.Del))
            and _dispatch_root(n) in roots
        ):
            return True
        if (
            isinstance(n, ast.Call)
            and n.args
            and _dispatch_root(n.args[0]) in roots
            and _resolve(n.func, {}) in {"setattr", "delattr"}
        ):
            return True
    return False


def _route(fn: ast.AST, aliases: dict[str, str], apps: set[str], effective):
    if len(fn.decorator_list) != 1:
        return None
    dec = fn.decorator_list[0]
    if (
        not isinstance(dec, ast.Call)
        or len(dec.args) != 1
        or dec.keywords
        or not isinstance(dec.func, ast.Attribute)
    ):
        return None
    path = dec.args[0]
    if (
        dec.func.attr != "route"
        or _name(dec.func.value) not in apps
        or not isinstance(path, ast.Constant)
        or not isinstance(path.value, str)
        or any(ch in path.value for ch in "<>")
        or not effective(dec, aliases)
    ):
        return None
    return path.value


def _flask_routes(test: ast.AST, aliases: dict, apps: set[str], effective) -> dict:
    routes = {}
    for fn in (
        n
        for n in ast.walk(test)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        path = _route(fn, aliases, apps, effective)
        if path is not None:
            routes.setdefault(path, []).append(fn)
    return routes


def _flask_clients(
    test: ast.AST, apps: set[str], effective, aliases: dict
) -> tuple[dict, set]:
    clients, bad, other = {}, set(), set()
    for stmt in _test_nodes(test):
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            continue
        value, targets = stmt.value, _targets(stmt)
        if len(targets) != 1:
            other.update(targets)
            continue
        app = (
            value.func.value.id
            if isinstance(value, ast.Call)
            and not value.args
            and not value.keywords
            and isinstance(value.func, ast.Attribute)
            and value.func.attr == "test_client"
            and isinstance(value.func.value, ast.Name)
            and value.func.value.id in apps
            and effective(value, aliases)
            else None
        )
        target = targets[0]
        if app:
            if target in clients and clients[target] != app:
                bad.add(target)
            clients[target] = app
        else:
            other.add(target)
    return clients, bad | (other & clients.keys())


def _literal_client_get(call, clients, bad):
    if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
        return False
    if call.func.attr != "get" or len(call.args) != 1 or call.keywords:
        return False
    if not isinstance(call.func.value, ast.Name):
        return False
    return call.func.value.id in clients and call.func.value.id not in bad


def _effective_get_path(call, clients, bad, aliases, effective):
    if not _literal_client_get(call, clients, bad):
        return None
    path = call.args[0]
    if not isinstance(path, ast.Constant) or not isinstance(path.value, str):
        return None
    return path.value if effective(call, aliases) else None


def _dispatch_root(node):
    while True:
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and node.args
        ):
            node = node.args[0]
        else:
            break
    return node.id if isinstance(node, ast.Name) else None


def _flask_dispatch_mutated(test, apps, clients):
    app_roots = _flask_alias_roots(test, apps)
    client_roots = _flask_alias_roots(test, set(clients))
    roots = app_roots | client_roots
    for node in _test_nodes(test):
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            if (
                isinstance(node.ctx, (ast.Store, ast.Del))
                and _dispatch_root(node) in roots
            ):
                return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            root = _dispatch_root(node.func)
            if root in app_roots and node.func.attr not in {
                "route",
                "test_client",
            }:
                return True
            if root in client_roots and node.func.attr != "get":
                return True
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            if isinstance(node.value, (ast.Attribute, ast.Subscript)):
                if _dispatch_root(node.value) in roots:
                    return True
    return False


def flask_invoked_callbacks(
    test: ast.AST,
    aliases: dict[str, str],
    apps: set[str],
    strong_callback_names: set[str],
    effective,
) -> set[str]:
    """Credit only local literal routes reached by an effective exact GET on a proven app.

    This bounded AST summary does not prove Flask runtime dispatch.
    """
    if not apps or _mutated(test, apps):
        return set()
    routes = _flask_routes(test, aliases, apps, effective)
    clients, bad = _flask_clients(test, apps, effective, aliases)
    if _mutated(test, apps, _flask_alias_roots(test, apps | set(clients))):
        return set()
    if _flask_dispatch_mutated(test, apps, clients):
        return set()
    invoked = set()
    for call in _test_nodes(test):
        path = _effective_get_path(call, clients, bad, aliases, effective)
        if path is None:
            continue
        callbacks = routes.get(path, ())
        if (
            len(callbacks) == 1
            and callbacks[0].name in strong_callback_names
            and callbacks[0].lineno < call.lineno
        ):
            invoked.add(callbacks[0].name)
    return invoked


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


_IMPLEMENTATION_PLACEHOLDERS = {
    "coming soon",
    "demo_only",
    "fixme",
    "not implemented",
    "not implemented yet",
    "placeholder",
    "tbd",
    "todo",
}
_MOCK_APIS = {
    "unittest.mock.AsyncMock",
    "unittest.mock.MagicMock",
    "unittest.mock.Mock",
    "unittest.mock.NonCallableMagicMock",
    "unittest.mock.NonCallableMock",
    "unittest.mock.PropertyMock",
    "unittest.mock.create_autospec",
    "unittest.mock.mock_open",
    "unittest.mock.patch",
    "unittest.mock.patch.dict",
    "unittest.mock.patch.multiple",
    "unittest.mock.patch.object",
    "pytest.MonkeyPatch",
}
_OMISSION_COMMENT = re.compile(
    r"\b(?:TODO|FIXME|XXX)\b(?:\s*[:\-]\s*|\s+)"
    r"(?:implement|add|finish|complete|replace|remove|validate|handle|support|wire)\b",
    re.IGNORECASE,
)


def _implementation_imports(nodes: list[ast.AST]) -> dict[str, str]:
    resolved: dict[str, str] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for item in node.names:
                local = item.asname or item.name.split(".", 1)[0]
                target = item.name if item.asname else local
                resolved[local] = target
        elif isinstance(node, ast.ImportFrom) and node.module:
            module = "." * node.level + node.module
            for item in node.names:
                if item.name == "*":
                    continue
                local = item.asname or item.name
                target = f"{module}.{item.name}"
                resolved[local] = target
    return resolved


def _implementation_scope_nodes(scope: ast.AST) -> list[ast.AST]:
    mod = sys.modules.get("factoryline.review_audits")
    if mod is None:
        from . import review_audits as mod
    body_nodes = mod._body_nodes
    body = getattr(scope, "body", ())
    stmts = body if isinstance(body, (list, tuple)) else [body]
    return [node for stmt in stmts for node in body_nodes(stmt)]


def _implementation_bound_names(scope: ast.AST, nodes=None) -> set[str]:
    nodes = _implementation_scope_nodes(scope) if nodes is None else nodes
    names = {
        node.id
        for node in nodes
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))
    }
    definitions = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    names.update(
        n.name
        for n in nodes
        if isinstance(n, definitions)
        or (isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name)
    )
    names.update(
        node.rest for node in nodes if isinstance(node, ast.MatchMapping) and node.rest
    )
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        names.update(
            item.arg
            for item in ast.iter_child_nodes(scope.args)
            if isinstance(item, ast.arg)
        )
    return names


def _implementation_scope_aliases(
    scope: ast.AST, inherited: dict[str, str]
) -> dict[str, str]:
    nodes = _implementation_scope_nodes(scope)
    imports = _implementation_imports(nodes)
    bound = _implementation_bound_names(scope, nodes)
    return {
        name: value
        for name, value in {**inherited, **imports}.items()
        if name not in bound
    }


def _implementation_call_name(node: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return f"{_implementation_call_name(node.value, aliases)}.{node.attr}"
    if isinstance(node, ast.Subscript):
        return _implementation_call_name(node.value, aliases)
    return ""


def _implementation_parents(tree: ast.AST, *, with_nodes=False):
    nodes, by_id = _fresh_tree_index(tree)
    parents = {n: by_id[id(n)] for n in nodes if id(n) in by_id}
    return (parents, nodes) if with_nodes else parents


def _implementation_scope_chain(
    node: ast.AST, parents: dict[ast.AST, ast.AST]
) -> list[ast.AST]:
    scopes = []
    parent = parents.get(node)
    while parent is not None:
        if isinstance(
            parent,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        ):
            scopes.append(parent)
        parent = parents.get(parent)
    return list(reversed(scopes))


def _implementation_fixture_scope(
    scope: ast.AST, parents: dict[ast.AST, ast.AST]
) -> bool:
    if not scope.decorator_list:
        return False
    module: ast.AST = scope
    while module in parents:
        module = parents[module]
    fcache = getattr(module, "_implementation_fixture_cache", None)
    if fcache is not None and scope in fcache:
        return fcache[scope]
    mod_imp = getattr(module, "_implementation_module_imports", None)
    if mod_imp is None:
        mod_imp = _implementation_imports(module.body)
    aliases = _implementation_aliases_for(module, parents, mod_imp, module)
    aliases.setdefault("pytest", "")
    aliases.setdefault("_pytest", "")
    result = bool(
        _implementation_decorator_names(scope, aliases)
        & {"pytest.fixture", "_pytest.fixture"}
    )
    if fcache is not None:
        fcache[scope] = result
    return result


def _implementation_aliases_for(
    node: ast.AST,
    parents: dict[ast.AST, ast.AST],
    module_aliases: dict[str, str],
    module: ast.Module,
) -> dict[str, str]:
    cache = getattr(module, "_implementation_alias_cache", None)
    scopes = tuple(_implementation_scope_chain(node, parents))
    key = (scopes, tuple(module_aliases.items())) if cache is not None else None
    if cache is not None and key in cache:
        return dict(cache[key])
    aliases = _implementation_scope_aliases(module, module_aliases)
    for scope in scopes:
        aliases = _implementation_scope_aliases(scope, aliases)
    if cache is not None:
        cache[key] = dict(aliases)
    return aliases


def _implementation_is_test_path(relative: str) -> bool:
    path = Path(relative.replace("\\", "/"))
    name = path.name.casefold()
    return (
        path.suffix.casefold() == ".pyi"
        or name == "conftest.py"
        or name.startswith("test_")
        or name.endswith("_test.py")
        or any(part.casefold() in {"test", "tests"} for part in path.parts)
    )


def _implementation_is_test_function(
    node: ast.AST, parents: dict[ast.AST, ast.AST]
) -> bool:
    return (
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
        or any(
            isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            and scope.name.startswith("test_")
            for scope in _implementation_scope_chain(node, parents)
        )
        or any(
            isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            and _implementation_fixture_scope(scope, parents)
            for scope in _implementation_scope_chain(node, parents)
        )
    )


def _implementation_docstring_body(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[ast.stmt]:
    start = 1 if ast.get_docstring(node, clean=False) is not None else 0
    return list(node.body[start:])


def _implementation_static_interface(
    node: ast.AST,
    parents: dict[ast.AST, ast.AST],
    aliases: dict[str, str],
    tree: ast.Module,
) -> bool:
    child, parent = node, parents.get(node)
    while parent is not None:
        if isinstance(parent, ast.ClassDef) and any(
            _implementation_call_name(base, aliases)
            in {"typing.Protocol", "typing_extensions.Protocol"}
            for base in parent.bases
        ):
            return True
        if isinstance(parent, ast.If) and child in parent.body:
            condition_aliases = _implementation_aliases_for(
                parent.test, parents, {}, tree
            )
            scopes = (tree, *_implementation_scope_chain(parent.test, parents))
            writes = any(
                isinstance(item, ast.Attribute)
                and item.attr == "TYPE_CHECKING"
                and isinstance(item.ctx, (ast.Store, ast.Del))
                for scope in scopes
                for item in _implementation_scope_nodes(scope)
            )
            if (
                not writes
                and _implementation_call_name(parent.test, condition_aliases)
                == "typing.TYPE_CHECKING"
            ):
                return True
        child, parent = parent, parents.get(parent)
    return False


def _implementation_decorator_names(
    node: ast.FunctionDef | ast.AsyncFunctionDef, aliases: dict[str, str]
) -> set[str]:
    return {
        _implementation_call_name(
            decorator.func if isinstance(decorator, ast.Call) else decorator,
            aliases,
        )
        for decorator in node.decorator_list
    }


def _implementation_placeholder_raise(node: ast.stmt) -> bool:
    if not isinstance(node, ast.Raise) or node.exc is None:
        return False
    value = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
    return ast.unparse(value) in {"NotImplementedError", "builtins.NotImplementedError"}


def _implementation_comment_findings(
    relative: str,
    source: str,
    tree: ast.Module,
    parents: dict[ast.AST, ast.AST],
    module_aliases: dict[str, str],
    nodes=None,
) -> list[dict[str, Any]]:
    if "#" not in source or not _OMISSION_COMMENT.search(source):
        return []
    findings, excluded_lines = [], set()
    for node in ast.walk(tree) if nodes is None else nodes:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        aliases = _implementation_aliases_for(node, parents, module_aliases, tree)
        decorators = _implementation_decorator_names(node, aliases)
        if not node.name.startswith("test_") and not decorators.intersection(
            {"pytest.fixture", "_pytest.fixture"}
        ):
            continue
        excluded_lines.update(
            range(node.lineno, getattr(node, "end_lineno", node.lineno) + 1)
        )
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for token in tokens:
            if (
                token.type == tokenize.COMMENT
                and token.start[0] not in excluded_lines
                and _OMISSION_COMMENT.search(token.string)
            ):
                findings.append(
                    {
                        "code": "QUALITY_OMISSION_MARKER",
                        "severity": "MEDIUM",
                        "path": relative,
                        "line": token.start[0],
                        "column": token.start[1],
                        "message": "An actionable omission marker appears in a source comment; review whether the work is still outstanding.",
                        "facts": {
                            "rule": "omission-marker",
                            "intent": "UNKNOWN_REVIEW_REQUIRED",
                            "action": "Confirm the marker is resolved or document why it remains intentional.",
                        },
                    }
                )
    except (IndentationError, tokenize.TokenError):
        return findings
    return findings


def _implementation_is_exempt(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    parents: dict[ast.AST, ast.AST],
    aliases: dict[str, str],
    tree: ast.Module,
) -> bool:
    from .intent_quality import _http_logging_hook, intentional_implementation_contract

    decorators = _implementation_decorator_names(node, aliases)
    exempt_decorators = {
        "abc.abstractmethod",
        "builtins.abstractmethod",
        "typing.overload",
        "typing_extensions.overload",
        "pytest.fixture",
        "_pytest.fixture",
    }
    return (
        node.name in {"__init_subclass__", "__subclasshook__"}
        or bool(decorators & exempt_decorators)
        or _implementation_static_interface(node, parents, aliases, tree)
        or intentional_implementation_contract(node, parents, aliases)
        or _http_logging_hook(node, parents, tree)
    )


def _implementation_stub_statement(statement: ast.stmt) -> bool:
    if isinstance(statement, ast.Pass) or _implementation_placeholder_raise(statement):
        return True
    return (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
        and statement.value.value is Ellipsis
    )


def _implementation_stub_finding(relative: str, node: ast.AST) -> dict[str, Any]:
    return {
        "code": "QUALITY_EMPTY_IMPLEMENTATION",
        "severity": "MEDIUM",
        "path": relative,
        "line": node.lineno,
        "column": node.col_offset,
        "message": "The function body contains only a stub statement; review whether this production implementation is intentionally incomplete.",
        "facts": {
            "rule": "production-empty-body",
            "symbol": node.name,
            "intent": "UNKNOWN_REVIEW_REQUIRED",
            "action": "Implement the behavior or document the intentional extension point.",
        },
    }


def _implementation_return_finding(
    relative: str, function: ast.AST, statement: ast.Return
) -> dict[str, Any] | None:
    if not isinstance(statement.value, ast.Constant) or not isinstance(
        statement.value.value, str
    ):
        return None
    sentinel = statement.value.value
    if sentinel.strip().casefold() not in _IMPLEMENTATION_PLACEHOLDERS:
        return None
    return {
        "code": "QUALITY_PLACEHOLDER_OUTPUT",
        "severity": "MEDIUM",
        "path": relative,
        "line": statement.lineno,
        "column": statement.col_offset,
        "message": "The function returns an exact placeholder string; review whether this is intended output.",
        "facts": {
            "rule": "explicit-static-output-sentinel",
            "symbol": function.name,
            "sentinel": sentinel,
            "intent": "UNKNOWN_REVIEW_REQUIRED",
            "action": "Replace the sentinel with a real result or document the bounded preview contract.",
        },
    }


def _implementation_function_nodes(function: ast.FunctionDef | ast.AsyncFunctionDef):
    pending = list(function.body)
    while pending:
        node = pending.pop()
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            continue
        yield node
        pending.extend(ast.iter_child_nodes(node))


def _implementation_function_findings(
    relative: str,
    tree: ast.Module,
    parents: dict[ast.AST, ast.AST],
    module_aliases: dict[str, str],
    nodes=None,
) -> list[dict[str, Any]]:
    findings = []
    for node in ast.walk(tree) if nodes is None else nodes:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if _implementation_is_test_function(node, parents):
            continue
        aliases = _implementation_aliases_for(node, parents, module_aliases, tree)
        if _implementation_is_exempt(node, parents, aliases, tree):
            continue
        body = _implementation_docstring_body(node)
        if len(body) == 1 and _implementation_stub_statement(body[0]):
            findings.append(_implementation_stub_finding(relative, node))
        for child in _implementation_function_nodes(node):
            if isinstance(child, ast.Return):
                finding = _implementation_return_finding(relative, node, child)
                if finding is not None:
                    findings.append(finding)
    return findings


def _implementation_mock_findings(
    relative: str,
    tree: ast.Module,
    parents: dict[ast.AST, ast.AST],
    module_aliases: dict[str, str],
) -> list[dict[str, Any]]:
    return _fast_implementation_mock_findings(
        relative,
        tree,
        parents,
        module_aliases,
        _MOCK_APIS,
        _implementation_scope_aliases,
        _implementation_call_name,
        _implementation_fixture_scope,
    )


def implementation_completeness_findings(
    relative: str,
    tree: ast.AST,
    source: str | bytes,
    aliases: Mapping[str, str] | None = None,
    test_source: bool = False,
) -> list[dict[str, Any]]:
    """Return bounded review signals for explicit Python implementation omissions.

    Findings describe candidates for review and do not establish defect, runtime
    behavior, or complete placeholder coverage.
    """
    if not isinstance(tree, ast.Module):
        return []
    if isinstance(source, bytes):
        try:
            encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
            source = source.decode(encoding)
        except (SyntaxError, UnicodeDecodeError, LookupError) as exc:
            raise ValueError("source bytes have an invalid Python encoding") from exc
    elif not isinstance(source, str):
        raise TypeError("source must be str or bytes")
    if test_source or _implementation_is_test_path(relative):
        return []
    pairs = (aliases or {}).items()
    supplied = {k: v for k, v in pairs if isinstance(k, str) and isinstance(v, str)}
    mod_imports = _implementation_imports(tree.body)
    module_aliases = {**mod_imports, **supplied}
    parents, nodes = _implementation_parents(tree, with_nodes=True)
    tree._implementation_alias_cache = {}
    tree._implementation_fixture_cache = {}
    tree._implementation_module_imports = mod_imports
    try:
        findings = _implementation_comment_findings(
            relative, source, tree, parents, module_aliases, nodes
        )
        args = relative, tree, parents, module_aliases
        findings.extend(_implementation_function_findings(*args, nodes))
        findings.extend(_implementation_mock_findings(*args))
        return sorted(
            findings,
            key=lambda item: (
                item["line"],
                item["column"],
                item["code"],
                item["facts"].get("symbol", item["facts"].get("api", "")),
            ),
        )
    finally:
        for attr in (
            "_implementation_alias_cache",
            "_implementation_fixture_cache",
            "_implementation_module_imports",
        ):
            tree.__dict__.pop(attr, None)


def _invalidate_mutable_constants(statement, known):
    from .review_audits import _body_nodes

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
    from .review_audits import (
        _UNKNOWN_CONSTANT,
        _bound_names,
        _constant_value,
    )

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


def tls_verification_disabled(call: str, node: ast.Call) -> bool:
    """Recognize explicit verification bypasses on known TLS API boundaries."""
    if call == "ssl._create_unverified_context":
        return True
    if call not in _TLS_VERIFY_PROVIDERS:
        return False
    return any(
        keyword.arg == "verify"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is False
        for keyword in node.keywords
    )


def session_tls_findings(relative, node, aliases, emit):
    """Recognize verify=False assignments only on a direct, unrebound Session."""
    if not isinstance(node.value, ast.Constant) or node.value.value is not False:
        return []
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    scope = getattr(node, "_security_lexical_scope", None) or getattr(
        node, "_oracle_scope", None
    )
    constructors = _session_tls_constructor_map(scope, node, aliases)
    if constructors is None:
        return []
    return [
        emit(
            "SECURITY_TLS_VERIFY_DISABLED",
            relative,
            node,
            "TLS certificate verification is disabled on a proven Requests session.",
            "HIGH",
            call="requests.Session.verify",
            receiver=target.value.id,
        )
        for target in targets
        if isinstance(target, ast.Attribute)
        and target.attr == "verify"
        and isinstance(target.value, ast.Name)
        and target.value.id in constructors
    ]


def _session_tls_constructor_map(scope, node, aliases):
    from . import review_audits as audit

    constructors = {}
    for statement in getattr(scope, "body", []):
        if statement is node:
            return constructors
        bindings = audit._bound_names(statement)
        constructors = {
            name: value for name, value in constructors.items() if name not in bindings
        }
        if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call):
            call = security_call_name(statement.value, aliases)
            resolved, _ = _security_flow_bindings(statement.value, aliases)
            head = audit._call_name(statement.value).split(".", 1)[0]
            if call == "requests.Session" and head in resolved:
                constructors.update(
                    {
                        target.id: call
                        for target in statement.targets
                        if isinstance(target, ast.Name)
                    }
                )
    return None


def security_assignment_findings(relative, node, aliases):
    """Combine literal diagnostics with proven session verification changes."""
    from . import intent_quality, review_audits as audit

    literal_findings = intent_quality._literal_assignment_diagnostics(
        relative,
        node,
        aliases,
        audit._literal_assignment_diagnostics(relative, node, aliases),
    )

    literal_findings = public_symbolic_findings(
        relative, node, literal_findings, sys.modules[__name__]
    )
    literal_findings = [
        _with_captured_operand_proof(relative, node, row) for row in literal_findings
    ]
    return literal_findings + session_tls_findings(
        relative, node, aliases, audit._security_finding
    )


_REDIRECT_EXCEPTION_TYPES = {
    "HTTPMultipleChoices",
    "HTTPMovedPermanently",
    "HTTPFound",
    "HTTPSeeOther",
    "HTTPUseProxy",
    "HTTPTemporaryRedirect",
    "HTTPPermanentRedirect",
}


def redirect_source_findings(relative, tree, aliases, nodes):
    """Find bounded request-path flows into imported redirect exception APIs."""
    api = _redirect_api_bindings(tree)
    if not api["requests"] or not api["redirects"]:
        return []
    functions = [
        node
        for node in nodes
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    helpers = _redirect_clone_summaries(functions, api)
    findings = []
    for function in functions:
        function_api = _redirect_scope_api(api, function)
        requests = _redirect_request_parameters(function, function_api["requests"])
        sinks = _redirect_sink_parameters(function, function_api)
        if not requests or not sinks:
            continue
        findings.extend(
            _redirect_function_flow(
                relative, function, requests, sinks, api, helpers, aliases
            )
        )
    return findings


def _redirect_api_bindings(tree):
    api = {"requests": set(), "redirects": set(), "moves": set(), "regex": set()}
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            _redirect_add_import_bindings(node, api)
        else:
            _redirect_remove_api_bindings(node, api)
    return api


def _redirect_remove_api_bindings(node, api):
    from . import review_audits as audit

    names = audit._bound_names(node)
    for values in api.values():
        values.difference_update(names)


def _redirect_scope_api(api, function):
    scoped = {key: values.copy() for key, values in api.items()}
    bound = _security_scope_local_names(function)
    bound.update(
        item.arg
        for item in [
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        ]
    )
    for values in scoped.values():
        values.difference_update(bound)
    return scoped


def _redirect_add_import_bindings(node, api):
    if isinstance(node, ast.Import):
        api["regex"].update(
            item.asname or "re" for item in node.names if item.name == "re"
        )
    if isinstance(node, ast.ImportFrom):
        _redirect_add_from_bindings(node, api)


def _redirect_add_from_bindings(node, api):
    module = node.module or ""
    if _redirect_request_import(node, module):
        api["requests"].update(
            item.asname or item.name for item in node.names if item.name == "Request"
        )
    if _redirect_exception_import(node, module):
        for item in node.names:
            if item.name in _REDIRECT_EXCEPTION_TYPES | {"HTTPMove"}:
                local = item.asname or item.name
                if item.name == "HTTPMove":
                    api["moves"].add(local)
                else:
                    api["redirects"].add(local)


def _redirect_request_import(node, module):
    return module in {"aiohttp.web_request", "aiohttp.web"} or bool(
        node.level and module == "web_request"
    )


def _redirect_exception_import(node, module):
    return module in {"aiohttp.web_exceptions", "aiohttp.web"} or bool(
        node.level and module == "web_exceptions"
    )


def _redirect_request_parameters(function, request_types):
    parameters = [
        *function.args.posonlyargs,
        *function.args.args,
        *function.args.kwonlyargs,
    ]
    return {
        parameter.arg
        for parameter in parameters
        if isinstance(parameter.annotation, ast.Name)
        and parameter.annotation.id in request_types
    }


def _redirect_clone_summaries(functions, api):
    summaries = {}
    for function in functions:
        summary = _redirect_clone_summary(function, api["requests"])
        if summary is not None or _redirect_clone_assignment(
            function, _redirect_request_parameters(function, api["requests"])
        ):
            summaries[function.name] = summary
    return summaries


def _redirect_clone_summary(function, request_types):
    requests = _redirect_request_parameters(function, request_types)
    if not requests:
        return None
    result = _redirect_clone_assignment(function, set(requests))
    if result is None:
        return None
    clone_name, path_name = result
    if not _redirect_clone_binding_stable(function, clone_name):
        return None
    positions, return_safe = _redirect_return_positions(function, clone_name, requests)
    if positions is None or len(positions) != 1:
        return None
    clone_index, success_index = next(iter(positions))
    return (
        function.name,
        _redirect_parameter_index(function, path_name),
        path_name,
        clone_index,
        success_index,
        return_safe,
    )


def _redirect_clone_binding_stable(function, clone_name):
    writes = 0
    for node in _redirect_walk_body(function):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if clone_name in _redirect_target_names(targets):
                writes += 1
    return writes == 1


def _redirect_clone_assignment(function, aliases):
    result = None
    for node in _redirect_walk_body(function):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name):
            if node.value.id in aliases:
                aliases.update(_redirect_target_names(node.targets))
        if not _redirect_clone_uses_request(node, aliases):
            continue
        path = next((kw.value for kw in node.keywords if kw.arg == "rel_url"), None)
        assignment = getattr(node, "_security_flow_statement", None)
        if isinstance(path, ast.Name) and isinstance(assignment, ast.Assign):
            targets = _redirect_target_names(assignment.targets)
            if len(targets) == 1 and isinstance(assignment.value, ast.Call):
                result = next(iter(targets)), path.id
    return result


def _redirect_clone_uses_request(node, aliases):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "clone"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in aliases
    )


def _redirect_parameter_index(function, name):
    parameters = [
        *function.args.posonlyargs,
        *function.args.args,
    ]
    return next(
        (index for index, item in enumerate(parameters) if item.arg == name), -1
    )


def _redirect_walk_body(function):
    pending = list(function.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield node
        pending.extend(ast.iter_child_nodes(node))


def _redirect_target_names(targets):
    return {
        node.id
        for target in targets
        for node in ast.walk(target)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    }


def _redirect_return_positions(function, clone_name, requests):
    positions = set()
    return_safe = True
    for node in _redirect_walk_body(function):
        has_success, current, safe = _redirect_success_return_pair(
            node, clone_name, requests
        )
        if not has_success:
            continue
        if current is None or (positions and positions != {current}):
            return None, False
        positions.add(current)
        return_safe = return_safe and safe
    return positions, return_safe


def _redirect_success_return_pair(node, clone_name, requests):
    if not isinstance(node, ast.Return):
        return False, None, False
    if _redirect_explicit_failure_return(node.value):
        return False, None, False
    if not isinstance(node.value, (ast.Tuple, ast.List)):
        return True, None, False
    return _redirect_tuple_return_pair(node.value.elts, clone_name, requests)


def _redirect_tuple_return_pair(elements, clone_name, requests):
    candidates = [
        index
        for index, item in enumerate(elements)
        if isinstance(item, ast.Name) and item.id in requests | {clone_name}
    ]
    if len(candidates) != 1:
        return True, None, False
    request_index = candidates[0]
    statuses = [index for index in range(len(elements)) if index != request_index]
    if len(statuses) != 1:
        return True, None, False
    success_index = statuses[0]
    success = elements[success_index]
    if isinstance(success, ast.Constant) and success.value is False:
        return False, None, False
    if isinstance(success, ast.Constant) and not success.value:
        return False, None, False
    pair = request_index, success_index
    return True, pair, elements[request_index].id == clone_name


def _redirect_explicit_failure_return(value):
    return isinstance(value, ast.Constant) and value.value is False


def _redirect_sink_parameters(function, api):
    scopes = [function]
    parent = getattr(function, "_security_parent_scope", None)
    while isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
        scopes.append(parent)
        parent = getattr(parent, "_security_parent_scope", None)
    sinks = set().union(*(_redirect_scope_sink_names(scope, api) for scope in scopes))
    return sinks | api["redirects"]


def _redirect_scope_sink_names(scope, api):
    try:
        parameters = source_signature(scope).parameters.values()
    except ValueError:
        return set()
    return {
        p.name for p in parameters if _redirect_is_sink_parameter(p, p.default, api)
    }


def _redirect_is_sink_parameter(parameter, default, api):
    annotation = parameter.annotation
    if not isinstance(annotation, ast.Subscript):
        return False
    item = annotation.slice
    return (
        _name(annotation.value).split(".")[-1] == "Type"
        and isinstance(item, ast.Name)
        and item.id in api["moves"]
        and isinstance(default, ast.Name)
        and default.id in api["redirects"]
    )


def _redirect_function_flow(relative, function, requests, sinks, api, helpers, aliases):
    bound = _security_scope_local_names(function)
    bound.update(
        item.arg
        for item in [
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        ]
    )
    helpers = {
        name: None if name in bound else summary for name, summary in helpers.items()
    }
    state = {"requests": set(requests), "values": {}, "lists": {}, "guarded": {}}
    return _redirect_flow_block(
        relative, function.body, state, sinks, api, helpers, aliases, function
    )[1]


def _redirect_flow_block(
    relative, statements, state, sinks, api, helpers, aliases, function
):
    findings = []
    current = _redirect_copy_state(state)
    for statement in statements:
        if isinstance(statement, ast.If):
            results = [
                _redirect_flow_block(
                    relative,
                    block,
                    _redirect_guard_branch(current, statement.test, truth),
                    sinks,
                    api,
                    helpers,
                    aliases,
                    function,
                )
                for block, truth in (
                    (statement.body, True),
                    (statement.orelse, False),
                )
            ]
            current = _redirect_merge_states([row[0] for row in results])
            findings.extend(item for row in results for item in row[1])
            continue
        if isinstance(statement, (ast.For, ast.AsyncFor)):
            loop_state, loop_findings = _redirect_for_flow(
                relative,
                statement,
                current,
                sinks,
                api,
                helpers,
                aliases,
                function,
            )
            findings.extend(loop_findings)
            current = loop_state
            continue
        findings.extend(
            _redirect_statement_sinks(
                relative, statement, current, sinks, api, function
            )
        )
        findings.extend(
            _redirect_apply_statement(statement, current, api, helpers, aliases)
        )
    return current, findings


def _redirect_for_flow(
    relative, statement, state, sinks, api, helpers, aliases, function
):
    findings = []
    current = state
    for _ in range(3):
        nested = _redirect_copy_state(current)
        iterable = _redirect_expression_state(statement.iter, current, api, aliases)
        list_name = statement.iter.id if isinstance(statement.iter, ast.Name) else None
        status = current["lists"].get(list_name, iterable)
        if status in {"path", "url", "unsafe"}:
            for name in _redirect_target_names([statement.target]):
                nested["values"][name] = status
        nested, found = _redirect_flow_block(
            relative, statement.body, nested, sinks, api, helpers, aliases, function
        )
        findings.extend(found)
        merged = _redirect_merge_states([state, nested])
        if merged == current:
            break
        current = merged
    unique = {}
    for finding in findings:
        key = (finding.get("code"), finding.get("line"), finding.get("sink"))
        unique[key] = finding
    return current, list(unique.values())


def _redirect_copy_state(state):
    return {key: value.copy() for key, value in state.items()}


def _redirect_guard_branch(state, test, truth):
    name = test.id if isinstance(test, ast.Name) else None
    if (
        isinstance(test, ast.UnaryOp)
        and isinstance(test.op, ast.Not)
        and isinstance(test.operand, ast.Name)
    ):
        name = test.operand.id
        truth = not truth
    for request, (guard, status) in state["guarded"].items():
        if name == guard:
            if truth and status == "safe":
                state["requests"].discard(request)
            else:
                state["requests"].add(request)
        else:
            state["requests"].add(request)
    return state


def _redirect_merge_states(states):
    merged = {"requests": set(), "values": {}, "lists": {}, "guarded": {}}
    for key in merged:
        names = set().union(*(state[key] for state in states))
        if key == "requests":
            merged[key] = names
            continue
        if key == "guarded":
            for name in names:
                values = {state[key].get(name) for state in states}
                if len(values) == 1:
                    merged[key][name] = next(iter(values))
            continue
        for name in names:
            values = {state[key].get(name) for state in states}
            merged[key][name] = _redirect_merge_status(*values)
    return merged


def _redirect_expression_state(node, state, api, aliases):
    source = _redirect_source_kind(node, state)
    if source is not None:
        return source
    if isinstance(node, ast.Name):
        return state["values"].get(node.id)
    statuses = _redirect_child_statuses(node, state, api, aliases)
    return _redirect_merge_status(*statuses)


def _redirect_source_kind(node, state):
    if isinstance(node, ast.Attribute):
        return _redirect_request_attribute(node, state)
    if isinstance(node, ast.Call):
        return _redirect_query_value(node, state)


def _redirect_request_attribute(node, state):
    if not isinstance(node.value, ast.Name) or node.value.id not in state["requests"]:
        return None
    return {"raw_path": "path", "url": "url"}.get(node.attr)


def _redirect_query_value(node, state):
    if not isinstance(node.func, ast.Attribute) or node.func.attr != "get":
        return None
    query = node.func.value
    if not isinstance(query, ast.Attribute) or query.attr != "query":
        return None
    request = query.value
    return (
        "url"
        if isinstance(request, ast.Name) and request.id in state["requests"]
        else None
    )


def _redirect_child_statuses(node, state, api, aliases):
    return {
        value
        for child in ast.iter_child_nodes(node)
        if (value := _redirect_expression_state(child, state, api, aliases)) is not None
    }


def _redirect_is_sanitizer(node, state, api, aliases):
    if not isinstance(node, ast.Call) or len(node.args) != 3 or node.keywords:
        return False
    from .review_audits import security_call_name

    pattern, replacement, value = node.args
    return (
        security_call_name(node, aliases) == "re.sub"
        and bool(api["regex"])
        and isinstance(pattern, ast.Constant)
        and pattern.value == "^//+"
        and isinstance(replacement, ast.Constant)
        and replacement.value == "/"
        and _redirect_expression_state(value, state, api, aliases) == "path"
    )


def _redirect_apply_statement(statement, state, api, helpers, aliases):
    _redirect_record_append(statement, state, api, aliases)
    if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
        return []
    value = statement.value
    targets = (
        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    )
    names = _redirect_target_names(targets)
    call = value.value if isinstance(value, ast.Await) else value
    if _redirect_is_clone_helper_call(call, helpers):
        _redirect_invalidate_guards(names, state)
        summary = helpers[call.func.id]
        if summary is None:
            _redirect_mark_unknown_clone_result(targets, state)
        else:
            _redirect_apply_clone_call(call, targets, summary, state)
        return []
    _redirect_apply_assignment(value, targets, names, state, api, aliases)
    return []


def _redirect_apply_assignment(value, targets, names, state, api, aliases):
    _redirect_invalidate_guards(names, state)
    _redirect_transfer_request_aliases(value, names, state)
    status = (
        "safe"
        if _redirect_is_sanitizer(value, state, api, aliases)
        else _redirect_expression_state(value, state, api, aliases)
    )
    split_values = _redirect_split_values(value, targets, state, api, aliases)
    _redirect_store_values(names, status, split_values, value, state)


def _redirect_transfer_request_aliases(value, names, state):
    for name in names:
        state["requests"].discard(name)
    if isinstance(value, ast.Name) and value.id in state["requests"]:
        state["requests"].update(name for name in names if name != value.id)


def _redirect_store_values(names, status, split_values, value, state):
    for name in names:
        state["values"].pop(name, None)
        state["lists"].pop(name, None)
    if split_values:
        state["values"].update(split_values)
    elif isinstance(value, (ast.List, ast.Tuple)) and status is not None:
        for name in names:
            state["lists"][name] = status
    elif status is not None:
        for name in names:
            state["values"][name] = status


def _redirect_invalidate_guards(names, state):
    state["guarded"] = {
        request: binding
        for request, binding in state["guarded"].items()
        if request not in names and binding[0] not in names
    }


def _redirect_record_append(statement, state, api, aliases):
    if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
        return
    call = statement.value
    if not isinstance(call.func, ast.Attribute) or call.func.attr != "append":
        return
    name = _name(call.func.value)
    status = (
        _redirect_expression_state(call.args[0], state, api, aliases)
        if call.args
        else None
    )
    if status is not None:
        state["lists"][name] = _redirect_merge_status(state["lists"].get(name), status)


def _redirect_is_clone_helper_call(call, helpers):
    return (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id in helpers
    )


def _redirect_mark_unknown_clone_result(targets, state):
    target = (
        targets[0]
        if len(targets) == 1 and isinstance(targets[0], (ast.Tuple, ast.List))
        else None
    )
    if target is None:
        return
    state["requests"].update(
        item.id for item in target.elts if isinstance(item, ast.Name)
    )


def _redirect_split_values(value, targets, state, api, aliases):
    if not _redirect_is_query_split(value, state, api, aliases):
        return {}
    target = (
        targets[0] if len(targets) == 1 and isinstance(targets[0], ast.Tuple) else None
    )
    if target is None or len(target.elts) != 2:
        return {}
    first, second = target.elts
    if not isinstance(first, ast.Name) or not isinstance(second, ast.Name):
        return {}
    return {first.id: "unsafe", second.id: "safe"}


def _redirect_is_query_split(value, state, api, aliases):
    if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute):
        return False
    if value.func.attr != "split" or not value.args:
        return False
    delimiter = value.args[0]
    return (
        isinstance(delimiter, ast.Constant)
        and delimiter.value == "?"
        and _redirect_expression_state(value.func.value, state, api, aliases) == "path"
    )


def _redirect_apply_clone_call(call, targets, summary, state):
    _helper, path_index, path_name, tuple_index, success_index, return_safe = summary
    actual = _redirect_call_argument(call, path_index, path_name)
    status = state["values"].get(actual) if actual else None
    target = (
        targets[0]
        if len(targets) == 1 and isinstance(targets[0], (ast.Tuple, ast.List))
        else None
    )
    if target is None or tuple_index >= len(target.elts):
        return
    request_target = target.elts[tuple_index]
    success_target = target.elts[success_index]
    if not isinstance(request_target, ast.Name) or not isinstance(
        success_target, ast.Name
    ):
        return
    state["requests"].add(request_target.id)
    state["guarded"][request_target.id] = (
        success_target.id,
        status if return_safe else "unsafe",
    )


def _redirect_call_argument(call, index, name):
    if 0 <= index < len(call.args) and isinstance(call.args[index], ast.Name):
        return call.args[index].id
    keyword_value = next(
        (
            keyword.value.id
            for keyword in call.keywords
            if keyword.arg == name and isinstance(keyword.value, ast.Name)
        ),
        None,
    )
    if keyword_value is not None:
        return keyword_value
    return None


def _redirect_statement_sinks(relative, statement, state, sinks, api, function):
    from . import review_audits as audit

    findings = []
    for node in ast.walk(statement):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        imported_sink = node.func.id in api["redirects"]
        if not imported_sink and (
            node.func.id not in sinks or not isinstance(statement, ast.Raise)
        ):
            continue
        if not _redirect_sink_argument_unsafe(node, state, api):
            continue
        findings.append(
            audit._security_finding(
                "SECURITY_OPEN_REDIRECT",
                relative,
                node,
                "A request-derived path reaches an aiohttp redirect response without a proven leading-slash normalization.",
                "HIGH",
                cwe="CWE-601",
                source="aiohttp Request.raw_path",
                sink=node.func.id,
                flow="request clone helper and returned tuple slot",
            )
        )
    return findings


def _redirect_sink_argument_unsafe(call, state, api):
    values = [*call.args, *(keyword.value for keyword in call.keywords)]
    return any(
        _redirect_expression_state(value, state, api, {}) in {"path", "url", "unsafe"}
        for value in values
    )


def _redirect_merge_status(*values):
    if "url" in values:
        return "url"
    if set(values) & {"path", "unsafe"}:
        return "path"
    return "safe" if set(values) == {"safe"} else "unknown"


def _security_flow_bindings(node, aliases):
    """Read unconditional preceding bindings; uncertain branches invalidate them."""
    scope = getattr(node, "_security_lexical_scope", None) or getattr(
        node, "_oracle_scope", None
    )
    if scope is None:
        return dict(aliases), {}
    return _security_flow_scope_snapshots(scope, aliases).get(id(node), ({}, {}))


def _mod(name: str):
    mod = sys.modules.get(f"factoryline.{name}")
    if mod is None:
        import importlib

        mod = importlib.import_module(f"factoryline.{name}")
    return mod


def _security_flow_scope_snapshots(scope, aliases):
    fast = getattr(scope, "_security_flow_fast", None)
    if fast is not None and fast[0] == aliases:
        return fast[1]
    key = frozenset(aliases.items())
    cache = getattr(scope, "_security_flow_cache", {})
    if key not in cache:
        cache[key] = _security_flow_snapshots(scope, aliases)
        scope._security_flow_cache = cache
    res = cache[key]
    scope._security_flow_fast = (dict(aliases), res)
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
    from . import review_audits as audit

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
    from . import review_audits as audit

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
    from . import review_audits as audit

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
    from . import review_audits as audit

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
    bindings = audit._bound_names(statement)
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


def security_call_name(node, aliases):
    """Resolve a call through preceding imports and stable local aliases.

    Calls whose names are shadowed in their lexical scope are left unresolved
    when their raw spelling would otherwise trigger a security diagnostic.
    """
    from . import review_audits as audit

    resolved, _constants = _security_flow_bindings(node, aliases)
    name = audit._call_name(node)
    head, _, tail = name.partition(".")
    if head in resolved:
        reference = resolved[head]
        if name == reference or name.startswith(reference + "."):
            return name
        return reference + ("." + tail if tail else "")
    if head in aliases:
        return ""
    if head in getattr(node, "_security_shadowed_names", set()):
        if audit._security_call_finding(name, "", node) is not None:
            return ""
    return name


def local_security_snapshot_batch(audit, tree, context):
    """Validate queries together when a file falls back to its own capture."""
    source = getattr(tree, "_security_source_model", None)
    if source is not None and (context or {}).get("_security_source_model") is None:
        return audit._security_snapshot_analysis_batch({"source": source})
    return nullcontext()


def security_source_sink_findings(relative, tree, nodes, aliases):
    """Return bounded static findings for proven request and parameter sink flows."""
    from . import intent_quality

    bind_security_call_scopes(tree, nodes)
    memo = intent_quality._new_security_request_alias_memo(tree)
    if memo is not None:
        memo["provider_nodes"] = nodes
    token = intent_quality._SECURITY_REQUEST_ALIAS_MEMO.set(memo)
    try:
        return _security_source_sink_findings_bound(relative, tree, nodes, aliases)
    finally:
        intent_quality._SECURITY_REQUEST_ALIAS_MEMO.reset(token)


def security_precondition_providers_confirmed(module):
    """Resolve provider stability once, only for a bound proof candidate."""
    state = getattr(module, "_security_precondition_providers_stable", False)
    if state is None:
        from . import intent_quality
        from .review_audits import _security_aliases
        from .semantic_credential_sensor import security_precondition_providers_stable

        memo = intent_quality._SECURITY_REQUEST_ALIAS_MEMO.get()
        nodes = memo.get("provider_nodes") if memo and memo["tree"] is module else None
        if nodes is None:
            nodes = list(ast.walk(module))
        state = security_precondition_providers_stable(
            module, _security_aliases(nodes), nodes
        )
        module._security_precondition_providers_stable = state
    return state is True


def _security_source_sink_findings_bound(relative, tree, nodes, aliases):
    """Analyze one bound tree while its private alias memo is active."""
    from .audit_log_flow import audit_log_source_findings
    from .import_context import SQL_EXEC_METHODS, sql_alias_findings

    tree._security_precondition_providers_stable = None

    helpers = _security_connector_cursor_helpers(tree, aliases)
    findings = []
    scopes = [
        node
        for node in nodes
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    observable = _security_observable_scopes(nodes, aliases)
    for scope in scopes:
        if observable is not None and id(scope) not in observable:
            continue
        findings.extend(
            _security_scope_source_sink_findings(relative, scope, aliases, helpers)
        )
    findings.extend(
        replay_sql_parameter_calls(
            relative, aliases, helpers, _security_scope_source_sink_findings
        )
    )
    findings.extend(audit_log_source_findings(relative, tree, nodes, aliases))
    if any(isinstance(n, ast.Attribute) and n.attr in SQL_EXEC_METHODS for n in nodes):
        eligible = (s for s in scopes if observable is None or id(s) in observable)
        make_finding = _mod("review_audits")._security_finding
        findings.extend(sql_alias_findings(tree, eligible, relative, make_finding))
    unique = {}
    for finding in findings:
        key = tuple(finding.get(field) for field in ("code", "path", "line", "column"))
        if key not in unique or finding.get("facts", {}).get("security_precondition"):
            unique[key] = finding
            # Retain the original key so proven caller facts take precedence.
            if finding.get("facts", {}).get("receiver_kind") == "generic_db":
                finding["code"] = "SECURITY_SQL_RECEIVER_UNRESOLVED"
    return list(unique.values())


def _security_connector_cursor_helpers(tree, aliases):
    from . import review_audits as audit

    helpers = {}
    for statement in tree.body:
        names = audit._bound_names(statement)
        for name in names:
            helpers.pop(name, None)
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            kind = _security_function_connector_return_kind(statement, aliases, helpers)
            if kind:
                helpers[statement.name] = kind
    return helpers


def _security_function_connector_return_kind(function, aliases, helpers):
    connections = set()
    cursors = set()
    for statement in function.body:
        kind = _security_return_kind(statement, aliases, helpers, connections, cursors)
        if kind:
            returns = [n for n in _lexical_nodes(function) if isinstance(n, ast.Return)]
            if (
                not function.decorator_list
                and returns == [statement]
                and function.body[-1] is statement
            ):
                return kind
            return kind[0], "sql"
        _security_track_connector_assignment(
            statement, aliases, helpers, connections, cursors
        )
    return ""


def _security_return_kind(statement, aliases, helpers, connections, cursors):
    return _mod("intent_quality").sql_return_kind(
        statement,
        aliases,
        helpers,
        connections,
        cursors,
        _security_sql_connection_driver,
        _security_sql_cursor_driver,
        _security_helper_call,
    )


def _security_track_connector_assignment(
    statement, aliases, helpers, connections, cursors
):
    _mod("intent_quality").track_sql_assignment(
        statement,
        aliases,
        helpers,
        connections,
        cursors,
        lambda value: _security_sql_connection_driver(value, aliases, connections),
        lambda value: _security_sql_cursor_driver(
            value, aliases, connections, cursors, helpers
        ),
        _security_helper_call,
    )


def _security_sql_connection_driver(node, aliases, connections):
    return _mod("intent_quality").scoped_sql_connection_driver(
        node, aliases, connections, _security_scope_request_aliases, security_call_name
    )


def _security_sql_cursor_driver(node, aliases, connections, cursors, helpers):
    return _mod("intent_quality").scoped_sql_driver(
        node,
        aliases,
        connections,
        cursors,
        helpers,
        _security_scope_request_aliases,
        security_call_name,
        _security_helper_call,
        _security_call_leaf,
    )


def _security_helper_call(node, kind, aliases, helpers):
    if not isinstance(node, ast.Call):
        return None
    name = security_call_name(node, aliases)
    role, driver = helpers.get(name, (None, None))
    return driver if role == kind and _security_call_unshadowed(node, name) else None


def _security_scope_source_sink_findings(
    relative, scope, aliases, helpers, injected=()
):
    return sql_scope_source_sink_findings(
        sys.modules[__name__], relative, scope, aliases, helpers, injected
    )


def _security_bind_flow_targets(expr, names, state, aliases):
    requests = state[0]
    flow = isinstance(requests, _SecurityFlowState)
    view = requests.supported_view() if flow else requests
    structural = _security_structural_expression(expr, requests, aliases)
    tainted, via_params = flow_taints(
        _security_expr_tainted, expr, requests, state[2], aliases, structural, None
    )
    confirmed = tainted
    if view is not requests:
        confirmed = view is not None and _security_expr_tainted(
            expr, view, set(), aliases
        )
    for values in state:
        values.difference_update(names)
    _security_clear_upload_tags(state[0], names, state[1])
    for index, flag in zip((0, 2), (tainted, via_params)):
        state[index].update(names if flag else ())
    if flow:
        requests.bound.update(names)
        requests.proven.update(names if confirmed else ())


def _security_clear_flow_names(flow, bound):
    for names in flow:
        names.difference_update(bound)
    _security_clear_upload_tags(flow[0], bound, flow[1])


def _security_analyze_source_sink_block(
    relative,
    body,
    scope,
    aliases,
    requests,
    password_fields,
    parameters,
    connection_names,
    cursor_names,
    helpers,
    *,
    _with_exits=False,
):
    findings, exits = [], {}
    continuing = True
    if not isinstance(requests, _SecurityFlowState):
        requests = _SecurityFlowState(
            requests, bound=getattr(scope, "_security_parameter_names", ())
        )
    flow = (requests, password_fields, parameters, connection_names, cursor_names)

    def walk(block, state):
        return _security_analyze_source_sink_block(
            relative, block, scope, aliases, *state, helpers, _with_exits=True
        )

    def inspect(expr, state):
        return _security_statement_call_findings(
            relative, expr, scope, aliases, state[0], *state[2:], helpers
        )

    bind_targets = partial(_security_bind_flow_targets, aliases=aliases)
    invalidate_structural_statement = _mod(
        "credential_role_identity_effects"
    ).invalidate_structural_statement
    sqlalchemy_with_findings = _mod("intent_quality").sqlalchemy_with_findings
    try_star = getattr(ast, "TryStar", ast.Try)
    handlers = {
        ast.If: _security_if_block_findings,
        ast.For: _security_loop_block_findings,
        ast.AsyncFor: _security_loop_block_findings,
        ast.While: _security_loop_block_findings,
        ast.Try: _security_try_block_flow,
        try_star: _security_try_block_flow,
        ast.With: _security_with_block_findings,
        ast.AsyncWith: _security_with_block_findings,
        ast.Match: _security_match_block_findings,
    }
    for statement in body:
        stmt_type = type(statement)
        inert = (
            stmt_type in (ast.Pass, ast.Break, ast.Continue)
            or (
                stmt_type in (ast.Assign, ast.AnnAssign)
                and isinstance(getattr(statement, "value", None), ast.Constant)
                and all(
                    isinstance(target, ast.Name)
                    for target in getattr(
                        statement, "targets", [getattr(statement, "target", None)]
                    )
                )
            )
            or stmt_type is ast.Return
            and (
                statement.value is None
                or isinstance(statement.value, ast.Constant)
                or isinstance(statement.value, ast.Name)
                and statement.value.id in getattr(requests, "bound", set())
            )
        )
        if not inert and stmt_type not in (ast.Try, try_star):
            _security_merge_exit_states(
                exits, {"raise": [requests.unresolved(), *flow[1:]]}
            )
        incoming_flow = _security_statement_operand_flow(statement, scope, flow)
        invalidate_structural_statement(statement, getattr(requests, "values", {}))
        value = getattr(statement, "test", getattr(statement, "value", None))
        if value is not None:
            password_finding = _security_password_comparison_finding(
                relative, value, password_fields, aliases, scope, statement
            )
            if password_finding is not None:
                findings.append(password_finding)
        with_findings = (
            sqlalchemy_with_findings(
                statement,
                aliases,
                scope,
                connection_names,
                cursor_names,
                security_call_name,
                lambda statements: walk(statements, flow),
            )
            if stmt_type in (ast.With, ast.AsyncWith)
            else None
        )
        handler = handlers.get(stmt_type)
        emitted, outgoing = (
            with_findings
            if with_findings is not None
            else handler(statement, flow, walk, inspect, bind_targets)
            if handler is not None
            else _security_leaf_block_findings(
                statement, flow, incoming_flow, inspect, aliases, helpers
            )
        )
        findings.extend(emitted)
        _security_merge_exit_states(
            exits, {key: value for key, value in outgoing.items() if key != "normal"}
        )
        if "normal" not in outgoing:
            continuing = False
            break
        _security_merge_branch_states(flow, [outgoing["normal"]])
    if continuing:
        _security_merge_exit_states(exits, {"normal": flow})
    return (findings, exits) if _with_exits else findings


_TERMINAL_KINDS = {
    ast.Return: "return",
    ast.Raise: "raise",
    ast.Break: "break",
    ast.Continue: "continue",
}


def _security_leaf_block_findings(
    statement, flow, incoming_flow, inspect, aliases, helpers
):
    """Give ordinary statements the same outcome contract as structured blocks."""
    audit = sys.modules.get("factoryline.review_audits")
    if audit is None:
        from . import review_audits as audit

    findings, requests = [], flow[0]
    if isinstance(statement, ast.Assert):
        findings.extend(inspect(statement.test, incoming_flow))
        truth = audit._constant_truth_value(statement.test, {})
        if truth is not True and statement.msg is not None:
            findings.extend(inspect(statement.msg, incoming_flow))
        return findings, {"raise" if truth is False else "normal": flow}
    assignment = isinstance(statement, (ast.Assign, ast.AnnAssign, ast.AugAssign))
    expression = isinstance(statement, (ast.Expr, ast.Return, ast.Raise))
    if assignment or expression:
        findings.extend(inspect(statement, incoming_flow))
    if assignment:
        requests.assign(
            statement, aliases, flow[1:], helpers, _security_flow_source_assignment
        )
    elif not expression:
        bound = audit._bound_names(statement)
        _security_clear_flow_names(flow, bound)
        if isinstance(statement, ast.Delete):
            requests.bound.difference_update(bound)
    return findings, {_TERMINAL_KINDS.get(type(statement), "normal"): flow}


def _security_alternative_blocks(blocks, states, walk, prepare=None):
    findings, exits = [], {}
    for index, body in enumerate(blocks):
        branch = [values.copy() for values in states]
        if prepare:
            prepare(index, branch)
        emitted, outgoing = walk(body, branch)
        findings.extend(emitted)
        _security_merge_exit_states(exits, outgoing)
    return findings, exits


def _security_caught_block_findings(handler, raised, walk, inspect):
    """Unknown handler matching and exception-alias lifetime belong to one block."""
    findings = []
    caught = [values.copy() for values in raised]
    if handler.type is not None:
        caught[0] = caught[0].unresolved()
        findings.extend(inspect(handler.type, caught))
    if handler.name:
        for state in caught:
            state.discard(handler.name)
    emitted, outgoing = walk(handler.body, caught)
    if handler.name:
        for state in outgoing.values():
            _security_clear_flow_names(state, {handler.name})
            state[0].bound.discard(handler.name)
    return [*findings, *emitted], outgoing


def _security_try_findings(statement, states, walk, inspect, bind_targets=None):
    findings, body = walk(statement.body, [values.copy() for values in states])
    exits = {
        key: value for key, value in body.items() if key not in {"normal", "raise"}
    }
    if "normal" in body:
        emitted, outgoing = walk(statement.orelse, body["normal"])
        findings.extend(emitted)
        _security_merge_exit_states(exits, outgoing)
    if "raise" in body:
        if not any(handler.type is None for handler in statement.handlers):
            _security_merge_exit_states(exits, {"raise": body["raise"]})
        for handler in statement.handlers:
            emitted, outgoing = _security_caught_block_findings(
                handler, body["raise"], walk, inspect
            )
            findings.extend(emitted)
            _security_merge_exit_states(exits, outgoing)
    if not statement.finalbody:
        return findings, exits
    final_exits = {}
    for kind, state in exits.items():
        emitted, outgoing = walk(statement.finalbody, state)
        findings.extend(emitted)
        _security_merge_exit_states(
            final_exits,
            {key: value for key, value in outgoing.items() if key != "normal"},
        )
        if "normal" in outgoing:
            _security_merge_exit_states(final_exits, {kind: outgoing["normal"]})
    return findings, final_exits


_security_try_block_flow = _security_try_findings


def _security_if_block_findings(statement, flow, walk, inspect, bind_targets):
    findings = inspect(statement.test, flow)
    emitted, exits = _security_alternative_blocks(
        security_literal_branch_blocks(statement, flow[0].values), flow, walk
    )
    return [*findings, *emitted], exits


def _security_with_block_findings(statement, flow, walk, inspect, bind_targets):
    findings, entered = [], [values.copy() for values in flow]
    for item in statement.items:
        findings.extend(inspect(item.context_expr, entered))
        if item.optional_vars is not None:
            from . import review_audits as audit

            bind_targets(
                item.context_expr, audit._bound_names(item.optional_vars), entered
            )
    emitted, exits = walk(statement.body, entered)
    findings.extend(emitted)
    if "raise" in exits:
        # Opaque __exit__ may suppress an exception, never a return/break/continue.
        _security_merge_exit_states(
            exits, {"normal": [exits["raise"][0].unresolved(), *exits["raise"][1:]]}
        )
    return findings, exits


def _security_match_block_findings(statement, flow, walk, inspect, bind_targets):
    findings, exits = inspect(statement.subject, flow), {}
    remaining = True
    for case in statement.cases:
        wildcard = (
            isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None
        )
        pattern = case.pattern
        test = None
        if isinstance(pattern, (ast.MatchValue, ast.MatchSingleton)):
            value = (
                pattern.value
                if isinstance(pattern, ast.MatchValue)
                else ast.Constant(pattern.value)
            )
            operation = (
                ast.Is() if isinstance(pattern, ast.MatchSingleton) else ast.Eq()
            )
            test = ast.Compare(
                left=statement.subject, ops=[operation], comparators=[value]
            )
        selection = security_literal_branch_blocks(
            ast.If(test=test or ast.Constant(True), body=case.body, orelse=[]),
            flow[0].values,
            singleton_identity=isinstance(pattern, ast.MatchSingleton),
        )
        if not selection[0] and len(selection) == 1:
            continue
        branch = [state.copy() for state in flow]
        if not wildcard and (test is None or len(selection) != 1):
            branch[0] = branch[0].unresolved()
        bind_targets(statement.subject, _bound_names(pattern), branch)
        if case.guard is not None:
            findings.extend(inspect(case.guard, branch))
        blocks = security_literal_branch_blocks(
            ast.If(test=case.guard or ast.Constant(True), body=case.body, orelse=[]),
            branch[0].values,
        )
        emitted, outgoing = _security_alternative_blocks(blocks, branch, walk)
        findings.extend(emitted)
        _security_merge_exit_states(exits, outgoing)
        if (
            (wildcard or test is not None and len(selection) == 1)
            and len(blocks) == 1
            and blocks[0] is case.body
        ):
            remaining = False
            break
    if remaining:
        _security_merge_exit_states(exits, {"normal": flow})
    return findings, exits


def _scoped_statement_calls(statement, scope):
    calls_map = getattr(scope, "_security_calls_by_statement", None)
    if (
        calls_map is not None
        and isinstance(statement, ast.stmt)
        and getattr(statement, "_security_parent", None) is scope
        and isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        return calls_map.get(id(statement), ())
    return [
        node
        for node in _lexical_nodes(statement)
        if isinstance(node, ast.Call)
        and getattr(node, "_security_lexical_scope", None) is scope
    ]


def _security_statement_call_findings(
    relative,
    statement,
    scope,
    aliases,
    requests,
    parameters,
    connections,
    cursors,
    helpers,
):
    scoped_calls = _scoped_statement_calls(statement, scope)
    if not scoped_calls:
        return []
    audit = _mod("review_audits")
    bind_staged_command_activation_precondition = _mod(
        "credential_role_paths"
    ).bind_staged_command_activation_precondition
    security_forward_helper_sources = _mod(
        "finite_capture"
    ).security_forward_helper_sources
    sensor = _mod("semantic_credential_sensor")
    bind_native_input_precondition = sensor.bind_native_input_precondition
    bind_request_sink_precondition = sensor.bind_request_sink_precondition

    structural_values = dict(getattr(requests, "values", {}))
    for call in scoped_calls:
        call._security_structural_values = structural_values
    findings = []
    supported = requests.supported_view()
    for call in scoped_calls:
        canonical = security_call_name(call, aliases)
        record_sql_parameter_call(
            sys.modules[__name__], call, aliases, connections, cursors, helpers
        )
        if supported is not None:
            security_forward_helper_sources(relative, call, aliases, supported, helpers)
        primitive = audit._security_call_finding(canonical, relative, call)
        bind_native_input_precondition(
            call, canonical, primitive, scope, requests, aliases
        )
        if (
            primitive is not None
            and getattr(call, "_security_supported_precondition", None) is None
        ):
            _security_bind_local_native_input_precondition(
                call,
                canonical,
                primitive,
                scope,
                requests,
                aliases,
                audit=sys.modules[__name__],
            )
            if (
                primitive.get("code") == "SECURITY_OS_COMMAND"
                and getattr(call, "_security_supported_precondition", None) is None
            ):
                bind_staged_command_activation_precondition(primitive, call, aliases)
        finding = _security_source_sink_call(
            relative, call, aliases, requests, parameters, connections, cursors, helpers
        )
        if finding is not None:
            bind_request_sink_precondition(
                finding, call, aliases, requests, connections, cursors, helpers
            )
            findings.append(finding)
    return findings


def _security_source_sink_call(
    relative,
    call,
    aliases,
    requests,
    parameters,
    connection_names,
    cursor_names,
    helpers,
):
    from . import review_audits as audit

    name = security_call_name(call, aliases)
    if _security_unsafe_flask_file_save(call, aliases, requests):
        return audit._security_finding(
            "SECURITY_PATH_TRAVERSAL",
            relative,
            call,
            "An uploaded filename reaches Flask FileStorage.save without secure_filename sanitization.",
            "HIGH",
            call="flask.FileStorage.save",
        )
    if _security_unsafe_open(call, requests, aliases):
        return audit._security_finding(
            "SECURITY_PATH_TRAVERSAL",
            relative,
            call,
            "Request-derived path reaches open without a proven containment check.",
            "HIGH",
            call="open",
        )
    sql_driver = _security_unsafe_sql(
        call,
        name,
        parameters,
        requests,
        aliases,
        connection_names,
        cursor_names,
        helpers,
    )
    if sql_driver:
        from .intent_quality import sql_injection_finding

        return sql_injection_finding(
            audit._security_finding, relative, call, sql_driver
        )
    if _security_unsafe_request_url(call, name, requests, aliases):
        return audit._security_finding(
            "SECURITY_SSRF",
            relative,
            call,
            "Request-derived URL reaches a Requests outbound call without a parsed-host allowlist.",
            "HIGH",
            call=name,
        )
    return None


def _security_clear_upload_tags(
    requests, names, password_fields, statement=None, collection=False
):
    requests.difference_update(
        item
        for item in tuple(requests)
        if isinstance(item, tuple) and len(item) == 2 and item[1] in names
    )
    from .intent_quality import _track_credential_request_collection

    _track_credential_request_collection(names, statement, password_fields, collection)


def _security_unsafe_flask_file_save(call, aliases, requests):
    if not isinstance(call.func, ast.Attribute) or call.func.attr != "save":
        return False
    receiver = call.func.value
    if not (
        isinstance(receiver, ast.Name) and ("flask-upload", receiver.id) in requests
    ):
        return False
    destination = (
        call.args[0]
        if call.args
        else next(
            (keyword.value for keyword in call.keywords if keyword.arg == "dst"), None
        )
    )
    return _security_upload_path_expression(
        destination,
        aliases,
        requests,
        getattr(call, "_security_lexical_scope", None),
        call,
    )


def _security_upload_path_expression(
    node, aliases, requests, scope, flow_statement, effect_evidence=None, seen=None
):
    from .credential_role_paths import upload_path_expression

    return upload_path_expression(
        node, aliases, requests, scope, flow_statement, effect_evidence, seen
    )


def _security_is_proven_secure_filename(call, aliases):
    return _security_proven_callee(call, aliases, "werkzeug.utils.secure_filename")


def _security_proven_callee(call, aliases, expected):
    from .intent_quality import sanitizer_provider_unchanged

    return security_call_name(
        call, aliases
    ) == expected and sanitizer_provider_unchanged(
        call, aliases, expected, _security_module_scope
    )


def _security_flask_upload_expression(node, aliases, scope, flow_statement):
    from .intent_quality import flask_upload_expression

    return flask_upload_expression(
        node, aliases, scope, flow_statement, _security_flask_request_collection
    )


def _security_flask_request_collection(
    node, aliases, scope, flow_statement, collection
):
    from .intent_quality import flask_request_collection

    return flask_request_collection(
        node,
        aliases,
        scope,
        flow_statement,
        collection,
        _security_scope_request_aliases,
    )


def _security_unsafe_open(call, requests, aliases):
    from .intent_quality import unsafe_open

    return unsafe_open(
        call, requests, aliases, _security_expr_tainted, _security_proven_callee
    )


def _security_unsafe_sql(
    call, name, parameters, requests, aliases, connection_names, cursor_names, helpers
):
    from .intent_quality import scoped_unsafe_sql_driver

    return scoped_unsafe_sql_driver(
        call,
        requests,
        parameters,
        aliases,
        connection_names,
        cursor_names,
        _security_scope_request_aliases,
        security_call_name,
        helpers,
        _security_sql_cursor_driver,
        _security_helper_call,
        _security_expr_tainted,
    )


def _security_unsafe_request_url(call, name, tainted, aliases):
    from .intent_quality import unsafe_request_url

    return unsafe_request_url(
        call,
        name,
        tainted,
        aliases,
        _security_expr_tainted,
        _security_parsed_host_allowlist,
    )


def _security_parsed_host_allowlist(call, aliases):
    from .intent_quality import parsed_host_allowlist

    return parsed_host_allowlist(
        call, aliases, security_call_name, _security_proven_callee
    )


def _security_password_comparison_finding(
    relative, test, password_fields, aliases, scope=None, flow_statement=None
):
    return _mod("intent_quality").password_comparison_finding(
        relative,
        test,
        password_fields,
        aliases,
        scope,
        flow_statement,
        _security_password_source,
        _security_hardcoded_password_literal,
    )


def _security_hardcoded_password_literal(node):
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return False
    return bool(node.value.strip())


def _security_password_source(
    node, password_fields, aliases, scope=None, flow_statement=None
):
    if isinstance(node, ast.Name):
        return node.id in password_fields
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _security_password_source(
            node.left, password_fields, aliases, scope, flow_statement
        ) or _security_password_source(
            node.right, password_fields, aliases, scope, flow_statement
        )
    return _mod("intent_quality").credential_password_request_value(
        node,
        password_fields,
        aliases,
        scope,
        flow_statement,
        _security_request_args,
        _security_django_request_parameter,
    )


def _security_django_request_parameter(node, aliases, scope=None, flow_statement=None):
    return _mod("intent_quality").django_request_parameter(
        node, aliases, scope, flow_statement, _security_scope_request_aliases
    )


def _security_expr_tainted(
    node, requests, parameters, aliases, structural=None, helper_reader=None
):
    if structural is None:
        structural = _security_structural_expression(node, requests, aliases)
    if structural is not None and not structural.unknown:
        return bool(structural.roots)
    if structural is not None and _security_structural_oversized(structural):
        return True
    if isinstance(node, ast.Name):
        return node.id in requests or node.id in parameters
    if isinstance(node, ast.Call):
        return _security_call_source_tainted(
            node, requests, parameters, aliases, helper_reader
        )
    if isinstance(node, (ast.Attribute, ast.Subscript)):
        from .semantic_credential_sensor import http_request_payload

        return http_request_payload(
            node,
            aliases,
            getattr(node, "_security_lexical_scope", None),
            getattr(node, "_security_flow_statement", None),
            _security_scope_request_aliases,
        )
    if isinstance(node, ast.JoinedStr):
        return any(
            _security_expr_tainted(value.value, requests, parameters, aliases)
            for value in node.values
            if isinstance(value, ast.FormattedValue)
        )
    if isinstance(node, ast.FormattedValue):
        return _security_expr_tainted(node.value, requests, parameters, aliases)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div, ast.Mod)):
        return _security_expr_tainted(
            node.left, requests, parameters, aliases
        ) or _security_expr_tainted(node.right, requests, parameters, aliases)
    return False


def _security_call_source_tainted(
    node, requests, parameters, aliases, helper_reader=None
):
    from .review_audits import _name
    from .semantic_credential_sensor import (
        http_request_payload,
        request_payload_value_kind,
    )

    name = security_call_name(node, aliases) if aliases else ""
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in {"decode", "encode"}
        and not node.args
        and not node.keywords
        and request_payload_value_kind(
            node,
            requests,
            aliases,
            _security_scope_request_aliases,
            getattr(node, "_security_lexical_scope", None),
            getattr(node, "_security_flow_statement", None),
        )
        is not None
    ):
        return True
    if http_request_payload(
        node,
        aliases,
        getattr(node, "_security_lexical_scope", None),
        getattr(node, "_security_flow_statement", None),
        _security_scope_request_aliases,
    ):
        return True
    if name in {"os.path.join", "pathlib.Path", "pathlib.PurePath"} or _name(
        node.func
    ).endswith("secure_filename"):
        return any(
            _security_expr_tainted(arg, requests, parameters, aliases)
            for arg in node.args
        )
    definition = _security_local_helper_definition(node)
    return definition is not None and _security_helper_return_tainted(
        node, definition, requests, parameters, aliases, helper_reader
    )


def _security_local_helper_definition(call):
    if not isinstance(call.func, ast.Name):
        return None
    name = call.func.id
    scope = current = getattr(call, "_security_lexical_scope", None)
    flow_stmt = getattr(call, "_security_flow_statement", None)
    while scope is not None:
        has_func, full_bindings, steps = _security_scope_helper_table(
            scope, _security_scope_body
        )
        local = getattr(scope, "_security_local_names", set()) | getattr(
            scope, "_security_parameter_names", set()
        )
        if isinstance(scope, ast.Module) or name in local:
            if not has_func:
                return None
            return (
                _security_prefix_helper_binding(steps, flow_stmt, name)
                if scope is current
                else full_bindings.get(name)
            )
        if name in _security_scope_declared_names(scope, ast.Global):
            scope = _security_module_scope(scope)
        else:
            current, scope = scope, getattr(scope, "_security_parent_scope", None)
    return None


def _security_request_args(node, aliases, scope=None, flow_statement=None):
    return any(
        _security_flask_request_collection(node, aliases, scope, flow_statement, part)
        for part in ("args", "form")
    ) or _security_django_request_parameter(node, aliases, scope, flow_statement)


def _security_flow_source_assignment(
    statement,
    aliases,
    requests,
    password_fields,
    parameters,
    connection_names,
    cursor_names,
    helpers,
):
    audit = sys.modules.get("factoryline.review_audits")
    intent_quality = sys.modules.get("factoryline.intent_quality")
    sensor = sys.modules.get("factoryline.semantic_credential_sensor")
    if audit is None or intent_quality is None or sensor is None:
        from . import intent_quality, review_audits as audit
        from . import semantic_credential_sensor as sensor
    request_payload_value_kind = sensor.request_payload_value_kind
    value = getattr(statement, "value", None)
    if isinstance(statement, ast.AugAssign):
        value = ast.BinOp(left=statement.target, op=statement.op, right=value)
    bindings = audit._bound_names(statement)
    scope = getattr(statement, "_security_lexical_scope", None)

    structural = _security_structural_expression(value, requests, aliases)
    helper_reader = _assignment_return_reader(value, requests, aliases)
    value_kind = request_payload_value_kind(
        value,
        requests,
        aliases,
        _security_scope_request_aliases,
        scope,
        statement,
        fact=structural,
        helper_reader=helper_reader,
    )
    binary_decode = _security_request_binary_decode_kind(
        value, requests, aliases, scope, statement, audit=sys.modules[__name__]
    )
    if value_kind is None:
        value_kind = binary_decode
    request_collection = intent_quality._credential_request_collection(
        value, password_fields, _security_request_args, aliases, scope, statement
    )
    taint = _security_expr_tainted
    source, parameter = flow_taints(
        taint, value, requests, parameters, aliases, structural, helper_reader
    )
    password = isinstance(value, ast.AST) and _security_password_source(
        value, password_fields, aliases, scope, statement
    )
    flags = source, password, parameter
    if binary_decode == "bytes":
        flags = (True, flags[1], True)
    upload_object = isinstance(value, ast.AST) and (
        _security_flask_upload_expression(value, aliases, scope, statement)
        or (isinstance(value, ast.Name) and ("flask-upload", value.id) in requests)
    )
    upload_path = isinstance(value, ast.AST) and _security_upload_path_expression(
        value, aliases, requests, scope, statement
    )
    safe_upload_leaf = isinstance(
        value, ast.Call
    ) and _security_is_proven_secure_filename(value, aliases)
    known = (requests, password_fields, parameters, connection_names, cursor_names)
    for names in known:
        names.difference_update(bindings)
    intent_quality.track_sql_assignment(
        statement,
        aliases,
        helpers,
        connection_names,
        cursor_names,
        lambda value: _security_sql_connection_driver(value, aliases, connection_names),
        lambda value: _security_sql_cursor_driver(
            value, aliases, connection_names, cursor_names, helpers
        ),
        _security_helper_call,
    )
    _security_clear_upload_tags(
        requests, bindings, password_fields, statement, request_collection
    )
    _security_transfer_assignment_targets(
        statement,
        requests,
        value_kind,
        flags,
        known,
        (upload_object, upload_path, safe_upload_leaf),
    )
    if isinstance(requests, _SecurityFlowState) and structural is not None:
        _security_store_structural_targets(statement, requests.values, structural)


def _security_call_unshadowed(node, name):
    from .review_audits import _call_name

    raw = _call_name(node)
    head = raw.split(".", 1)[0]
    return head == name and head not in getattr(node, "_security_shadowed_names", set())


def shell_execution_enabled(node):
    """Return true only when shell execution is statically proven enabled."""
    from . import review_audits as audit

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


def runtime_finding_coverage(workspace, finding, row, schema, config_sources):
    """Keep incomplete callback and parameter-case evidence visible in findings."""
    from . import review_audits as audit

    unknown = finding["code"] == "QUALITY_UNKNOWN_TEST_ORACLE"
    if row is None or (unknown and schema != "factory.test-oracle-verification.v3"):
        return False
    if finding["code"] != "QUALITY_HOLLOW_TEST" and not unknown:
        return False
    loaded = _runtime_finding_node(workspace, row)
    if loaded is None:
        return False
    tree, node = loaded
    cases = row["baseline"]["case_ids"]
    parameterized = _runtime_test_is_parameterized(cases, node)
    from .runtime_audit_integrity import _runtime_completion_only_eligible

    if not unknown and _runtime_completion_only_eligible(
        schema, finding.get("facts", {}).get("runtime_oracle_eligible"), parameterized
    ):
        return True
    qualname = cases[0].split("[", 1)[0].split("::", 1)[1].replace("::", ".")
    coverage = runtime_callback_coverage(
        node,
        row,
        verified_schema=schema,
        test_qualname=qualname,
        current_config_manifest={
            item["path"]: item["sha256"] for item in config_sources
        },
        strong_assertion=audit._strong_local_assertion,
        effective_assertion=audit._effective_assertion,
        aliases=audit._module_security_aliases(tree),
    )
    finding["facts"]["runtime_case_coverage"] = coverage
    return coverage["eligible"]


def _runtime_finding_node(workspace, row):
    from . import review_audits as audit

    try:
        raw = audit._security_source_bytes(workspace, row["path"])
        if hashlib.sha256(raw).hexdigest() != row["test_sha256"]:
            return None
        tree = ast.parse(raw)
        node = next(
            (
                item
                for item in ast.walk(tree)
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and item.lineno == row["line"]
                and item.name == row["symbol"]
            ),
            None,
        )
    except (OSError, KeyError, SyntaxError, TypeError, ValueError):
        return None
    if node is None:
        return None
    return tree, node


def _runtime_test_is_parameterized(cases, node):
    return any("[" in case for case in cases) or any(
        "parametrize" in ast.unparse(decorator) for decorator in node.decorator_list
    )


def weak_assertion_call_reason(node, aliases):
    """Explain weak assertion call shapes without changing their evidence class."""
    from . import review_audits as audit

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
    from .review_audits import _scope_parameters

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


def _completion_only_oracle(node: ast.AST) -> bool:
    """Runtime mutation evidence may credit calls, never ineffective assertions."""
    children = list(ast.walk(node))[1:]
    disallowed = (
        ast.Assert,
        ast.Raise,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.Lambda,
    )
    if any(isinstance(child, disallowed) for child in children):
        return False
    calls = [child for child in children if isinstance(child, ast.Call)]
    return bool(calls) and not any(
        "assert" in ast.unparse(call.func).lower()
        or "fail" in ast.unparse(call.func).lower()
        for call in calls
    )


def discarded_assertion_error_findings(relative, function):
    """Identify an inert exception construction, without claiming its path ran."""
    from .review_audits import _body_nodes, _handler_reraises, _security_finding

    findings = []
    for handler in _body_nodes(ast.Module(body=function.body, type_ignores=[])):
        if not isinstance(handler, ast.ExceptHandler) or _handler_reraises(handler):
            continue
        for statement in handler.body:
            if not _discarded_builtin_assertion_error(statement):
                continue
            findings.append(
                _security_finding(
                    "QUALITY_WEAK_TEST_ORACLE",
                    relative,
                    statement,
                    "This handler constructs and discards AssertionError instead of raising it; if reached, this statement does not reject the behavior.",
                    "MEDIUM",
                    symbol=function.name,
                    reasons=["discarded AssertionError construction"],
                    evidence_scope="local_statement_semantics",
                    execution_state="NOT_ESTABLISHED",
                    whole_test_oracle="UNASSESSED",
                )
            )
    return findings


def _discarded_builtin_assertion_error(statement):
    if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
        return False
    call = statement.value
    if not (
        isinstance(call.func, ast.Name)
        and call.func.id == "AssertionError"
        and not call.keywords
        and len(call.args) <= 1
        and all(isinstance(arg, ast.Constant) for arg in call.args)
    ) or _builtin_repr_names_shadowed(call, {"AssertionError"}):
        return False
    module = _security_module_scope(getattr(call, "_security_lexical_scope", None))
    if module is None:
        return False
    # Dynamic or explicitly mutated builtin providers do not support this model.
    return not any(
        isinstance(item, ast.ImportFrom)
        and (item.module == "builtins" or any(a.name == "*" for a in item.names))
        or isinstance(item, ast.Import)
        and any(a.name == "builtins" for a in item.names)
        or isinstance(item, ast.Name)
        and item.id
        in {"__builtins__", "globals", "locals", "vars", "exec", "eval", "getattr"}
        or isinstance(item, ast.Attribute)
        and (
            item.attr
            in {
                "__dict__",
                "__globals__",
                "__builtins__",
                "__getattribute__",
                "setattr",
                "delattr",
                "getattr",
            }
            or item.attr == "AssertionError"
            and isinstance(item.ctx, (ast.Store, ast.Del))
        )
        or isinstance(item, ast.Call)
        and isinstance(item.func, ast.Name)
        and item.func.id in {"setattr", "delattr", "exec", "eval"}
        for item in ast.walk(module)
    )


def fixed_program_witness(relative, node, call_name):
    """Build a fixed-program witness through the shared primitive-observation validator."""

    return witness(sys.modules[__name__], relative, node, call_name)


def bind_fixed_program_workspace(
    root, contexts, snapshots, files, source_bytes=None, imports=None
):
    """Populate fixed-program workspace evidence through the shared source and consumer binders."""

    return bind_workspace(
        sys.modules[__name__], root, contexts, snapshots, files, source_bytes, imports
    )


def fixed_program_workspace_helpers():
    """Expose the helper functions used to build fixed-program and credential-consumer workspace evidence."""

    return workspace_helpers(sys.modules[__name__])


def _fixed_program_builtin_identity(node, module, call_name):
    return fixed_program_builtin_identity(
        sys.modules[__name__], node, module, call_name
    )


def partition_proven_primitive_observations(core, _verifier_native_rows=None):
    """Partition primitive observations using this module as integrity context."""
    from .primitive_observation_binding import (
        partition_proven_primitive_observations as partition,
    )

    return partition(core, sys.modules[__name__], _verifier_native_rows)


def _fixed_primitive_binding(finding, sources, bindings, source_bytes=None):
    return fixed_primitive_binding(
        finding, sources, bindings, sys.modules[__name__], source_bytes
    )


def bind_credential_consumers(
    root, snapshots, imports, contexts, source_bytes, *, inventory
):
    """Bind credential-consumer evidence through the shared provenance analyzer using this module as its audit context."""
    from .source_provenance import bind_credential_consumers as bind

    return bind(
        sys.modules[__name__],
        root,
        snapshots,
        imports,
        contexts,
        source_bytes,
        inventory=inventory,
    )


def credential_consumer_helpers():
    """Expose the source-binding and evidence helpers required by credential-consumer analysis."""

    return helpers(sys.modules[__name__])


def _closed_declaration_binding(finding):
    return closed_declaration_binding(finding, sys.modules[__name__])


def _finite_eval_binding(finding):
    return finite_eval_binding(finding, sys.modules[__name__])


def _native_input_inventory_epoch():
    return _captured_input_inventory_epoch(_native_input_inventory_epoch)


def _trusted_core_configured_bindings(core, sources, configurations, source_binding):
    """Bind database configuration separately from application selectors."""
    database_rows = [
        row
        for row in configurations
        if isinstance(row, dict) and row.get("path") == "factory.database.json"
    ]
    database = core.get("database_context")
    database_bindings = (
        database.get("configuration_sources", []) if isinstance(database, dict) else []
    )
    if (
        not isinstance(database_bindings, list)
        or any(row not in configurations for row in database_bindings)
        or any(row not in database_bindings for row in database_rows)
    ):
        return None
    bindings = {}
    for row, configuration in [
        *((row, False) for row in sources),
        *((row, True) for row in configurations),
    ]:
        validated = source_binding(
            row,
            configuration=configuration,
            database_configuration=configuration and row in database_bindings,
        )
        if validated is None or validated[0] in bindings:
            return None
        path, digest = validated
        bindings[path] = digest
    return bindings, database_rows


def _trusted_database_configuration(binding, captured):
    """Reuse producer validation over already captured, immutable bytes."""
    from .context_efficiency import _database_configuration

    class CapturedRoot:
        def __truediv__(self, _name):
            return self

        def exists(self):
            return True

        def is_symlink(self):
            return False

    raw = captured["factory.database.json"]
    gaps = []
    _, parsed_binding = _database_configuration(
        CapturedRoot(), lambda _root, _name: raw, gaps
    )
    return not gaps and parsed_binding == binding


def _provider_mod():
    from . import credential_role_constructor_provider as mod

    return mod


def _worker_gc_budget(size):
    from .review_audits import _scan_gc_budget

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
            return worker_state.budget.run_scan_child(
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
    if key in worker_state._WORKER_PARSE_CACHE:
        return True
    # Evict any resident model before expanding a new snapshot (1 replica max).
    worker_state._WORKER_MODEL_CACHE.clear()
    worker_state._WORKER_PARSE_CACHE.clear()
    retained = _provider_mod()._restore_scan_sources(raw_retained)
    if retained is None or not _cacheable_replica(raw_retained, retained, wire_bytes):
        return False
    from . import review_audits as audit

    snapshots, actual = _spawn_snapshots(audit, retained, model_paths)
    worker_state._WORKER_PARSE_CACHE[key] = (retained, snapshots, actual)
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
        limit = provider._SPAWN_WIRE_BYTES
        if replicas > _spawn_replica_limit(retained, workers, limit):
            return None
    else:
        replicas, packed = provider._spawn_sources(retained, workers, parent=True)
        if packed is None or replicas < 1:
            return None
        pool = worker_state.budget.persistent_spawn_pool(replicas, replica_bytes=work)
    if getattr(pool, "_max_workers", replicas) > replicas:
        return None
    return pool, packed


def _pressure_chunk_limit(budget):
    deadline = (budget._SCAN_STATS.get() or {}).get("_scan_deadline")
    if budget._SCAN_PROGRESS.get() is None and deadline is None:
        return None
    available, _ = budget._pressure()
    if available is not None and available > 2048:
        return None
    return 512 * 1024 if available is None or available <= 1024 else 1024 * 1024


def pressure_scan_rows(jobs, retained, scan):
    """Bound ephemeral AST indexes without partitioning cross-file authority."""
    budget = worker_state.budget
    if len(jobs) < 2 or not (limit := _pressure_chunk_limit(budget)):
        return None
    sizes = [len(retained.get(job[0]) or b"") for job in jobs]
    if len(jobs) < 16 and sum(sizes) <= limit:
        return None
    audit_action_refs.note_scan_dispatch(mode="serial", workers=1)
    emit = budget.scan_progress
    emit(jobs=len(jobs), slots=1, retained_bytes=sum(map(len, retained.values())))
    return _scan_chunks(jobs, scan, sizes, limit, budget)


def _scan_chunks(
    jobs, scan, sizes, limit, budget, *, phase="Python low-memory analysis"
):
    epoch = import_context._FINGERPRINT_EPOCH.get()
    rows = [None] * len(jobs)
    used = count = 0
    for done, index in enumerate(sorted(range(len(jobs)), key=sizes.__getitem__)):
        if count and (used + sizes[index] > limit or count == 32):
            budget._release_scan_chunk(epoch)
            used = count = 0
        if not count:
            budget.scan_progress(phase=f"{phase} ({done}/{len(jobs)} files)")
        job = jobs[index]
        rows[index] = job[0], budget.scan_file_progress(job[0], scan(*job))
        used += sizes[index]
        count += 1
    budget._release_scan_chunk(epoch)
    return rows


def _prefetch_allowed(stats, count, retained):
    deadline = (stats or {}).get("_scan_deadline")
    return (
        deadline
        and count >= 64
        and worker_state.budget.spawn_pool_failure() is None
        and audit_action_refs.scan_workers(count) <= 1
        and deadline - worker_state.budget.monotonic() >= 25
        and not worker_state.model_in_flight(stats, retained)
    )


def prefetch_worker_model(root, files, retained, stats, *, busy=False, admitted=None):
    """Warm one spawn worker's ASTs in parallel with parent prep within replica limits."""
    if not _prefetch_allowed(stats, len(files), retained):
        return None
    try:
        work = sum(map(len, retained.values()))
        workers = admitted or audit_action_refs.spawn_scan_workers(len(files), work)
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
            worker_state.budget.retire_spawn_pool(
                f"{type(exc).__name__}: {exc}", expected=pool
            )
            return None

        ready = Event()
        stats.update(worker_prefetch="pending", _resident_scan=None)
        if getattr(pool, "_max_workers", 0) == 1 and isinstance(packed, tuple):
            digest = _sources_cache_digest
            stats["_resident_scan"] = id(pool), digest(retained), digest(packed)
            pool._resident_ready = ready
        future.add_done_callback(lambda task: _observe_prefetch(stats, task, ready))
        return future
    except (OSError, ValueError, RuntimeError, TypeError):
        return None


def _observe_prefetch(stats, task, ready):
    try:
        stats["worker_prefetch"] = "ready" if task.result() else "miss"
    except Exception:  # noqa: BLE001 - never credit a failed speculative task
        stats["worker_prefetch"] = "failed"
    ready.set()


_DB_PREFETCH_MIN_BYTES = 8 * 1024 * 1024


def _prepare_python_database(root, payload, dialect):
    """Warm only the authenticated projection. No worker report is accepted here."""
    from .intent_quality import database_structure

    captured = _provider_mod()._restore_scan_sources(payload)
    if captured:
        sources = {p.relative_to(root).as_posix(): v for p, v in captured.items()}
        with _worker_gc_budget(len(sources)):
            database_structure(sources, dialect)


def _prefetch_database_inputs(root, files, retained):
    from . import intent_quality as iq
    from .context_efficiency import _database_sql_paths

    if (
        len(files) != len(retained)
        or len(files) > 1024
        or any(type(retained.get(p)) is not bytes for p in files)
        or sum(map(len, retained.values())) < _DB_PREFETCH_MIN_BYTES
        or not iq._database_prefetch_available()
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
        or deadline - worker_state.budget.monotonic() < 20
        or not worker_state.budget.spawn_pool_running()
    ):
        return None
    try:
        if worker_state.model_in_flight(stats, retained):
            return audit_action_refs.queue_resident_database(root, retained, stats)
        dialect = _prefetch_database_inputs(root, files, retained)
        if not dialect:
            return None
        workers = worker_state.budget.optimal_worker_count(
            "process_pool", items=len(files), env_var="FACTORY_SCAN_WORKERS", cap=8
        )
        if workers < 2:
            return None
        provider = _provider_mod()
        replicas, packed = provider._spawn_sources(retained, workers, parent=True)
        if packed is not None:
            pool = worker_state.budget.persistent_spawn_pool(replicas)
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
            worker_state.budget.retire_spawn_pool(str(exc), expected=pool)
            raise RuntimeAuditError("E_SCAN_DRAIN", str(exc)) from exc


def _original_readers(reader, resolver):
    from . import review_audits as audit

    helpers = reader, resolver, audit._name, audit.provider_imports, ast.parse
    return not any(
        fn is not stock or getattr(fn, "__code__", None) is not code
        for fn, (stock, code) in zip(helpers, audit._PROVIDER_READERS, strict=True)
    )


def _provider_lookup(module):
    epoch = import_context._FINGERPRINT_EPOCH.get()
    owned = epoch if epoch and epoch.active and module in epoch.owned else None
    return owned, import_context._foreign_source_silent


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
    if type(root) is not str or not root or "." in root:
        return False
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


def _seed_fresh_worker_epoch(
    audit, model, snapshots, fingerprints, verified_paths=None
):
    """Reuse worker-computed digests only after validation in this batch."""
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


def _security_scope_helper_table(scope, scope_body):
    cached = getattr(scope, "_security_helper_table", None)
    if cached is not None:
        return cached
    from . import review_audits as audit

    body = scope_body(scope)
    if not any(isinstance(i, (ast.FunctionDef, ast.AsyncFunctionDef)) for i in body):
        table = (False, {}, ())
        scope._security_helper_table = table
        return table
    bindings, steps = {}, []
    for item in body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bindings[item.name] = item
            steps.append((item, True, item.name, item))
            continue
        bound = audit._bound_names(item)
        value = getattr(item, "value", None)
        targets = getattr(item, "targets", [getattr(item, "target", None)])
        alias_target = (
            targets[0].id
            if len(targets) == 1 and isinstance(targets[0], ast.Name)
            else None
        )
        alias_src = value.id if alias_target and isinstance(value, ast.Name) else None
        alias = bindings.get(alias_src) if alias_src is not None else None
        for bound_name in bound:
            bindings[bound_name] = alias if bound_name == alias_target else None
        steps.append((item, False, bound, (alias_src, alias_target)))
    table = (True, bindings, tuple(steps))
    scope._security_helper_table = table
    return table


def _security_prefix_helper_binding(steps, stop_statement, name):
    bindings = {}
    for item, is_func, info, payload in steps:
        if item is stop_statement:
            break
        if is_func:
            bindings[info] = payload
            continue
        alias_src, alias_target = payload
        alias = bindings.get(alias_src) if alias_src is not None else None
        for bound_name in info:
            bindings[bound_name] = alias if bound_name == alias_target else None
    return bindings.get(name)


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
