"""Iteration-demand protocol analysis layered strictly above context_protocol_audit."""

from __future__ import annotations

import ast

from . import _source_binding_helpers as source_binding_helpers, fast_ast_nodes
from .ast_leaf_audit import (
    MAX_AST_NODES as MAX_AST_NODES,
    _ASYNC_RUNNER_MAX_FIXTURES as _ASYNC_RUNNER_MAX_FIXTURES,
    _ast_parent_map as _ast_parent_map,
    _async_runner_docstring as _async_runner_docstring,
    _async_runner_fixture_consumer_shape as _async_runner_fixture_consumer_shape,
    _async_runner_fixture_decorator as _async_runner_fixture_decorator,
    _async_runner_fixture_ids as _async_runner_fixture_ids,
    _async_runner_fixture_import_name as _async_runner_fixture_import_name,
    _async_runner_fixture_imports as _async_runner_fixture_imports,
    _bounded_ast_nodes as _bounded_ast_nodes,
    _capability_uses_match as _capability_uses_match,
    _is_sha256 as _is_sha256,
    _leftmost_name as _leftmost_name,
    _module_alias_uses_are_closed as _module_alias_uses_are_closed,
    _module_api_alias_uses_are_closed as _module_api_alias_uses_are_closed,
    _module_api_use_is_closed as _module_api_use_is_closed,
    _module_api_use_is_fixture_parameter as _module_api_use_is_fixture_parameter,
    _module_import_alias_is_closed as _module_import_alias_is_closed,
    _module_import_aliases_are_closed as _module_import_aliases_are_closed,
    _module_import_binding_origin as _module_import_binding_origin,
    _module_import_binding_reassigned as _module_import_binding_reassigned,
    _module_import_lexical_scope as _module_import_lexical_scope,
    _module_import_origin_module_path as _module_import_origin_module_path,
    _require as _require,
    _scope_has_reflective_capability_access as _scope_has_reflective_capability_access,
)
from . import context_protocol_audit as _cpa
from .context_protocol_audit import (
    _PROTOCOL_EXTERNAL_BINDINGS as _PROTOCOL_EXTERNAL_BINDINGS,
    _protocol_active_binding as _protocol_active_binding,
    _protocol_annotate_finding as _protocol_annotate_finding,
    _protocol_builtin_repr_closed as _protocol_builtin_repr_closed,
    _protocol_builtin_unshadowed as _protocol_builtin_unshadowed,
    _protocol_call_summary as _protocol_call_summary,
    _protocol_chain_bindings as _protocol_chain_bindings,
    _protocol_class_bound_names as _protocol_class_bound_names,
    _protocol_class_chain as _protocol_class_chain,
    _protocol_class_name as _protocol_class_name,
    _protocol_class_reference as _protocol_class_reference,
    _protocol_class_shape as _protocol_class_shape,
    _protocol_closed_nodes as _protocol_closed_nodes,
    _protocol_constructor_bindings_closed as _protocol_constructor_bindings_closed,
    _protocol_constructor_callee as _protocol_constructor_callee,
    _protocol_constructor_receiver_safe as _protocol_constructor_receiver_safe,
    _protocol_dependencies_closed as _protocol_dependencies_closed,
    _protocol_dependency as _protocol_dependency,
    _protocol_executed_nodes as _protocol_executed_nodes,
    _protocol_fresh_list_append as _protocol_fresh_list_append,
    _protocol_identity_decorator as _protocol_identity_decorator,
    _protocol_local_class as _protocol_local_class,
    _protocol_metadata_statement as _protocol_metadata_statement,
    _protocol_parameter_decorator as _protocol_parameter_decorator,
    _protocol_preceding_statement as _protocol_preceding_statement,
    _protocol_profile_truth as _protocol_profile_truth,
    _protocol_reachable_call as _protocol_reachable_call,
    _protocol_reachable_repr as _protocol_reachable_repr,
    _protocol_receiver_transfer as _protocol_receiver_transfer,
    _protocol_reference_use_closed as _protocol_reference_use_closed,
    _protocol_repr_method as _protocol_repr_method,
    _protocol_source_record as _protocol_source_record,
    _protocol_target_relevant as _protocol_target_relevant,
    _protocol_validate_repr_method as _protocol_validate_repr_method,
)
from .type_intent_provider_provenance import _capability_reflection_names


def _protocol_test_summaries(path, test, direct_calls, has_repr, state):
    if not has_repr and not direct_calls:
        return []
    test_nodes = fast_ast_nodes(test)
    state["active_test_nodes"] = (
        test,
        test_nodes,
        any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in test_nodes),
    )
    direct_set = set(direct_calls)
    out = []
    for call in test_nodes if has_repr else direct_calls:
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
    if not (tests := record["tests"]):
        return None
    has_repr = any(
        isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "repr"
        for n in record["nodes"]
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


def _protocol_demand_summary(path, test, call, state):
    summary = dict(
        protocol="python.iteration",
        test=test.name,
        line=call.lineno,
        output_checked=False,
        runtime_observed=False,
        status="UNKNOWN",
        demand_chain=[],
        dependencies=[],
        unknown_reasons=[],
    )
    summary["unresolved_effects"] = [
        "PATH_CONSTRUCTOR_AND_GENERATOR_EFFECTS_NOT_VERIFIED"
    ]
    summary.update(item_produced=None, exhausted=None, conditional_on_path=True)
    state["demand_targets"] = []
    state["receiver_safe_calls"] = set()
    state["source_arguments"] = {}
    state["constructor_effect_dependencies"] = summary["dependencies"]
    try:
        preceding = _protocol_reachable_call(path, test, call, state, parameters=True)
        _require(
            all(
                (
                    _protocol_preceding_statement(s)
                    or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call))
                    for s in preceding
                )
            ),
            "PRECEDING_CONTROL_OR_EFFECT_UNKNOWN",
        )
        summary["dependencies"].append(
            _protocol_dependency(path, test, "test", state)
        )
        _protocol_demand_visit(call, path, test, summary, state)
        phases = {step["phase"] for step in summary["demand_chain"]}
        if not phases.intersection({"created", "body_entered"}):
            return None
        summary["status"] = (
            "WEAK_PROTOCOL" if "body_entered" in phases else "CREATED_ONLY"
        )
        summary["exception_channels"] = ["may_propagate", "opaque_effects_unresolved"]
    except ValueError as exc:
        summary["unknown_reasons"].append(str(exc))
        if not any((s["phase"] != "returns" for s in summary["demand_chain"])):
            return None
    summary["dependencies"].extend(
        (
            _protocol_dependency(p, cls, "demand_allocation", state)
            for p, cls in state["demand_targets"]
        )
    )
    return summary


def _protocol_demand_visit(call, path, scope, summary, state):
    forced, visiting, origin = (False, set(), (path, scope))
    while isinstance(call, ast.Call) and len(visiting) < 16:
        consumer = None
        if len(call.args) == 1 and (not call.keywords):
            func = call.func
            if isinstance(func, ast.Name) and func.id in {"tuple", "list"}:
                consumer = func.id
                _protocol_builtin_unshadowed(path, scope, state, consumer)
            elif (
                isinstance(func, ast.Attribute)
                and func.attr == "join"
                and isinstance(func.value, ast.Constant)
                and isinstance(func.value.value, str)
            ):
                consumer = "str.join"
        if consumer:
            state.setdefault("receiver_safe_calls", set()).add(call)
            summary["demand_chain"].append(
                dict(phase="forces", consumer=consumer, line=call.lineno)
            )
            call, forced = (call.args[0], True)
            continue
        source, function = _protocol_demand_target(call.func, path, scope, state)
        if (
            (source, id(function)) in visiting
            or not isinstance(function, ast.FunctionDef)
            or function.decorator_list
        ):
            raise ValueError("DEMAND_CALLABLE_OR_CYCLE_UNKNOWN")
        previous = {
            name: value
            for name, value in state["source_arguments"]
            .get((path, id(scope)), {})
            .items()
            if not any(
                (
                    name in _protocol_class_bound_names(s)
                    for s in scope.body
                    if s.lineno < call.lineno
                )
            )
        }
        state["source_arguments"][source, id(function)] = state[
            "audit"
        ].integrity.bind_source_call(
            call, function, receiver=state["demand_receiver"], previous=previous
        )
        visiting.add((source, id(function)))
        dependency = _protocol_dependency(source, function, "demand_callable", state)
        summary["dependencies"].append(dependency)
        nodes = [n for s in function.body for n in state["audit"]._body_nodes(s)]
        yields = [n for n in nodes if isinstance(n, (ast.Yield, ast.YieldFrom))]
        summary["demand_chain"].append(
            dict(
                dependency,
                phase=("body_entered" if forced else "created")
                if yields
                else "returns",
            )
        )
        _protocol_dependencies_closed(
            *origin, [*state["demand_targets"], (source, function)], state
        )
        if yields:
            _require(
                not any((isinstance(n, (ast.With, ast.AsyncWith)) for n in nodes)),
                "GENERATOR_CONTEXT_MANAGER_UNKNOWN",
            )
            if not any(
                (
                    isinstance(n, ast.Yield)
                    and n.value is not None
                    and (not isinstance(n.value, ast.Constant))
                    for n in yields
                )
            ):
                raise ValueError("CONSTANT_OR_EMPTY_GENERATOR")
            if any(
                (
                    isinstance(n, ast.Try)
                    and any(
                        (
                            not h.body or not isinstance(h.body[-1], ast.Raise)
                            for h in n.handlers
                        )
                    )
                    for n in nodes
                )
            ) or any((state["audit"]._finally_suppresses_exception(n) for n in nodes)):
                raise ValueError("GENERATOR_FAILURE_MAY_BE_SWALLOWED")
            return
        _require(
            not any(
                (
                    isinstance(
                        s, (ast.If, ast.For, ast.While, ast.Try, ast.With, ast.Match)
                    )
                    or isinstance(s, ast.Raise)
                    for s in function.body
                )
            ),
            "SOURCE_RETURN_CONTROL_UNKNOWN",
        )
        returned = [s.value for s in function.body if isinstance(s, ast.Return)]
        _require(len(returned) == 1, "SOURCE_RETURN_DEMAND_UNKNOWN")
        call, path, scope = (returned[0], source, function)
    raise ValueError("DEMAND_DEPTH_OR_EXPRESSION_UNKNOWN")


def _protocol_demand_target(expression, path, scope, state):
    state["demand_receiver"] = None
    receiver = expression.value if isinstance(expression, ast.Attribute) else None
    name = receiver.id if isinstance(receiver, ast.Name) else None
    bindings = [
        s
        for s in scope.body
        if s.lineno < expression.lineno and name in _protocol_class_bound_names(s)
    ]
    if not bindings:
        return _protocol_class_reference(expression, path, scope, state)
    origin, *transfers = bindings
    _require(
        isinstance(origin, ast.Assign)
        and len(origin.targets) == 1
        and isinstance(origin.targets[0], ast.Name)
        and isinstance(origin.value, ast.Call),
        "LOCAL_RECEIVER_ALLOCATION_UNKNOWN",
    )
    chain, _ = _protocol_class_chain(
        _protocol_class_reference(origin.value.func, path, scope, state), state
    )
    allowed = {origin.targets[0]}
    for transfer in transfers:
        _require(
            isinstance(transfer, ast.Assign)
            and len(transfer.targets) == 1
            and isinstance(transfer.value, ast.Call),
            "LOCAL_RECEIVER_IDENTITY_UNKNOWN",
        )
        call = transfer.value
        _require(
            isinstance(transfer.targets[0], ast.Name)
            and transfer.targets[0].id == name
            and call.args
            and isinstance(call.args[0], ast.Name)
            and (call.args[0].id == name),
            "LOCAL_RECEIVER_IDENTITY_UNKNOWN",
        )
        target = _protocol_identity_decorator(
            call.func, path, state, transfer=chain, call=call
        )
        state["demand_targets"].append(target)
        allowed.update((transfer.targets[0], call.args[0]))
    state["transfer_source"] = path
    _protocol_receiver_transfer(
        scope, chain, state, local=(name, allowed, expression, origin.value)
    )
    state["demand_targets"].extend(chain)
    state["demand_receiver"] = origin.value
    return _protocol_repr_method(chain, expression.attr)


def protocol_call_helpers_bundle(entry_fn):
    """Bind the protocol producer, local helper inventory, and inventory code."""
    cpa_helpers = tuple(
        fn
        for name, fn in sorted(vars(_cpa).items())
        if name.startswith("_protocol_") and callable(fn)
    )
    local_helpers = (
        _protocol_test_summaries,
        _protocol_context_for_snapshot,
        _protocol_demand_summary,
        _protocol_demand_visit,
        _protocol_demand_target,
    )
    return (
        entry_fn,
        protocol_call_helpers_bundle,
        _capability_reflection_names,
        _require,
        *cpa_helpers,
        *local_helpers,
        *source_binding_helpers(),
    )
