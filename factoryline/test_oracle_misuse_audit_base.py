"""Lower-layer helpers re-exported by the ``intent_quality``, ``test_oracle_misuse`` analyzers."""

from __future__ import annotations

import ast
from contextvars import ContextVar


def _static_expression(node: ast.AST) -> bool:
    dynamic = (
        ast.Name,
        ast.Call,
        ast.Await,
        ast.Yield,
        ast.YieldFrom,
        ast.Attribute,
        ast.Subscript,
        ast.NamedExpr,
        ast.Lambda,
    )
    return not any(isinstance(child, dynamic) for child in ast.walk(node))


def always_truthy_assertion_reason(node: ast.AST, constant_truth) -> str | None:
    """Explain an assertion that is statically always truthy without checking expected behavior, or return None."""
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)) and any(
        not isinstance(item, ast.Starred) for item in node.elts
    ):
        return (
            "nonempty container assertion is always truthy after successful evaluation"
        )
    if isinstance(node, ast.Dict) and any(key is not None for key in node.keys):
        return "nonempty mapping assertion is always truthy after successful evaluation"
    if _static_expression(node) and constant_truth(node, {}) is True:
        return "literal assertion is statically truthy and checks no expected behavior"
    return None


def weak_assertion_reason(node, aliases, universal_type_check, mock_argument_oracle):
    """Explain statically weak assertions, self-comparisons, universal type checks, or delegated weak calls; return None when no weakness is proven."""
    reason = always_truthy_assertion_reason(node, _constant_truth_value)
    if reason:
        return reason
    if isinstance(node, ast.Call):
        if universal_type_check(node):
            return "universal object type check does not verify the expected behavior"
        from .review_integrity_audit_base import weak_assertion_call_reason

        return weak_assertion_call_reason(node, aliases)
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        if isinstance(node.ops[0], (ast.Eq, ast.Is)) and len(node.comparators) == 1:
            left, right = node.left, node.comparators[0]
            if (
                any(isinstance(value, ast.Call) for value in ast.walk(left))
                and any(isinstance(value, ast.Call) for value in ast.walk(right))
                and ast.dump(left) == ast.dump(right)
            ):
                return (
                    "repeated invocation compares a result to itself instead of "
                    "an independent expected value"
                )
        if isinstance(node.ops[0], ast.IsNot) and any(
            isinstance(value, ast.Constant) and value.value is None
            for value in (node.left, *node.comparators)
        ):
            return "non-null assertion does not verify the expected behavior"
        if any(
            isinstance(value, ast.Attribute) and value.attr in {"called", "call_count"}
            for operand in (node.left, *node.comparators)
            for value in ast.walk(operand)
        ):
            return "mock invocation state does not verify its result or arguments"
    if getattr(node, "attr", None) in {"called", "call_count"} or mock_argument_oracle(
        node, aliases, uncalled=True
    ):
        return "mock invocation state does not verify its result or arguments"
    return None


def _constant_truth_value(node: ast.expr, _known: dict) -> bool | None:
    from .review_audits_base import _constant_truth_value as constant_truth

    return constant_truth(node, {})


def _protocol_demand_summary(path, test, call, state):
    from . import context_efficiency_audit_base as context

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
        preceding = context._protocol_reachable_call(
            path, test, call, state, parameters=True
        )
        context._require(
            all(
                (
                    context._protocol_preceding_statement(s)
                    or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call))
                    for s in preceding
                )
            ),
            "PRECEDING_CONTROL_OR_EFFECT_UNKNOWN",
        )
        summary["dependencies"].append(
            context._protocol_dependency(path, test, "test", state)
        )
        context._protocol_demand_visit(call, path, test, summary, state)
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
            context._protocol_dependency(p, cls, "demand_allocation", state)
            for p, cls in state["demand_targets"]
        )
    )
    return summary


def _protocol_demand_visit(call, path, scope, summary, state):
    from . import context_efficiency_audit_base as context

    forced, visiting, origin = (False, set(), (path, scope))
    while isinstance(call, ast.Call) and len(visiting) < 16:
        consumer = None
        if len(call.args) == 1 and (not call.keywords):
            func = call.func
            if isinstance(func, ast.Name) and func.id in {"tuple", "list"}:
                consumer = func.id
                context._protocol_builtin_unshadowed(path, scope, state, consumer)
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
        source, function = context._protocol_demand_target(
            call.func, path, scope, state
        )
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
                    name in context._protocol_class_bound_names(s)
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
        dependency = context._protocol_dependency(
            source, function, "demand_callable", state
        )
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
        context._protocol_dependencies_closed(
            *origin, [*state["demand_targets"], (source, function)], state
        )
        if yields:
            context._require(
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
        context._require(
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
        context._require(len(returned) == 1, "SOURCE_RETURN_DEMAND_UNKNOWN")
        call, path, scope = (returned[0], source, function)
    raise ValueError("DEMAND_DEPTH_OR_EXPRESSION_UNKNOWN")


def _protocol_demand_target(expression, path, scope, state):
    from . import context_efficiency_audit_base as context

    state["demand_receiver"] = None
    receiver = expression.value if isinstance(expression, ast.Attribute) else None
    name = receiver.id if isinstance(receiver, ast.Name) else None
    bindings = [
        s
        for s in scope.body
        if s.lineno < expression.lineno
        and name in context._protocol_class_bound_names(s)
    ]
    if not bindings:
        return context._protocol_class_reference(expression, path, scope, state)
    origin, *transfers = bindings
    context._require(
        isinstance(origin, ast.Assign)
        and len(origin.targets) == 1
        and isinstance(origin.targets[0], ast.Name)
        and isinstance(origin.value, ast.Call),
        "LOCAL_RECEIVER_ALLOCATION_UNKNOWN",
    )
    chain, _ = context._protocol_class_chain(
        context._protocol_class_reference(origin.value.func, path, scope, state), state
    )
    allowed = {origin.targets[0]}
    for transfer in transfers:
        context._require(
            isinstance(transfer, ast.Assign)
            and len(transfer.targets) == 1
            and isinstance(transfer.value, ast.Call),
            "LOCAL_RECEIVER_IDENTITY_UNKNOWN",
        )
        call = transfer.value
        context._require(
            isinstance(transfer.targets[0], ast.Name)
            and transfer.targets[0].id == name
            and call.args
            and isinstance(call.args[0], ast.Name)
            and (call.args[0].id == name),
            "LOCAL_RECEIVER_IDENTITY_UNKNOWN",
        )
        target = context._protocol_identity_decorator(
            call.func, path, state, transfer=chain, call=call
        )
        state["demand_targets"].append(target)
        allowed.update((transfer.targets[0], call.args[0]))
    state["transfer_source"] = path
    context._protocol_receiver_transfer(
        scope, chain, state, local=(name, allowed, expression, origin.value)
    )
    state["demand_targets"].extend(chain)
    state["demand_receiver"] = origin.value
    return context._protocol_repr_method(chain, expression.attr)


def _protocol_fresh_list_append(call, scope, chain=()):
    """A literal list's append stores one object without invoking its hooks."""
    from . import context_efficiency_audit_base as context

    match call:
        case ast.Call(
            func=ast.Attribute(
                value=ast.Attribute(value=ast.Name(id=receiver), attr=field),
                attr="append",
            ),
            args=[_],
            keywords=[],
        ):
            if not scope.args.args or (
                not chain and receiver != scope.args.args[0].arg
            ):
                return False
            if chain:
                scope = context._protocol_repr_method(chain, "__init__")[1]
                receiver = scope.args.args[0].arg
            fields = [
                n
                for n in ast.walk(scope)
                if isinstance(n, ast.Attribute)
                and isinstance(n.value, ast.Name)
                and (n.value.id == receiver)
                and (n.attr == field)
                and isinstance(n.ctx, (ast.Store, ast.Del))
            ]
            if len(fields) == 1:
                target = fields[0]
                parent = context._ast_parent_map(ast.walk(scope)).get(id(target))
                return (
                    isinstance(parent, ast.Assign)
                    and parent in scope.body
                    and (parent.targets == [target])
                    and isinstance(parent.value, ast.List)
                    and (not parent.value.elts)
                    and (field not in context._protocol_chain_bindings(chain))
                    and (bool(chain) or parent.lineno < call.lineno)
                )
    return False


def _protocol_receiver_transfer(function, chain, state, local=None):
    from . import context_efficiency_audit_base as context

    receiver = local[0] if local else state["transfer_receiver"]
    dependencies = state["constructor_effect_dependencies"]
    nodes = [
        n for statement in function.body for n in state["audit"]._body_nodes(statement)
    ]
    safe = set(local[1]) if local else {function.body[-1].value}
    for call in (n for n in nodes if isinstance(n, ast.Call)):
        if local and (call.func is local[2] or call is local[3]):
            safe.add(local[2].value)
            state.setdefault("receiver_safe_calls", set()).add(call)
            continue
        if (
            context._protocol_fresh_list_append(call, function, chain)
            and context._leftmost_name(call.func).id == receiver
        ):
            safe.add(call.func.value.value)
        elif (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and (call.func.value.id == receiver)
        ):
            path, method = context._protocol_repr_method(chain, call.func.attr)
            context._require(
                not method.decorator_list and (not call.args) and (not call.keywords),
                "RECEIVER_METHOD_EFFECT_UNKNOWN",
            )
            context._protocol_constructor_receiver_safe(method)
            context._require(
                all(
                    (
                        isinstance(s, ast.Assign)
                        and context._protocol_preceding_statement(s)
                        for s in method.body
                    )
                ),
                "RECEIVER_METHOD_EFFECT_UNKNOWN",
            )
            fields = {n.attr for n in ast.walk(method) if isinstance(n, ast.Attribute)}
            bound = context._protocol_chain_bindings(chain)
            context._require(
                not fields.intersection(bound)
                and (not any((f.startswith("__") for f in fields))),
                "RECEIVER_METHOD_DISPATCH_MUTATION",
            )
            dependencies.append(
                context._protocol_dependency(path, method, "receiver_effect", state)
            )
            safe.add(call.func.value)
        else:
            continue
        state.setdefault("receiver_safe_calls", set()).add(call)
    context._protocol_constructor_bindings_closed(
        chain[0][0],
        chain[0][1],
        {(p, id(c)) for p, c in chain},
        {p for p, _ in chain},
        state,
        functions=[(state["transfer_source"], function)],
    )
    context._require(
        all((n in safe for n in nodes if isinstance(n, ast.Name) and n.id == receiver)),
        "IDENTITY_RETURN_RECEIVER_ESCAPE_OR_MUTATION",
    )


def _protocol_chain_bindings(chain):
    from . import context_efficiency_audit_base as context

    return set().union(
        *(context._protocol_class_bound_names(n) for _, cls in chain for n in cls.body)
    )


_SECURITY_REQUEST_ALIAS_MEMO = ContextVar("security_request_alias_memo", default=None)


_SECURITY_REQUEST_ALIAS_MAX_ENTRIES = 512


_SECURITY_REQUEST_ALIAS_MAX_PAIRS = 8192


_SECURITY_REQUEST_ALIAS_MAX_BYTES = 524288


def bound_sink_argument(call, position, keywords=()):
    """Select one declared argument slot; reject ambiguous stars or duplicates."""
    selected = [item.value for item in call.keywords if item.arg in keywords]
    if any(isinstance(item, ast.Starred) for item in call.args[: position + 1]):
        return None
    if len(call.args) > position:
        return None if selected else call.args[position]
    return selected[0] if len(selected) == 1 else None


def _mock_scope_binding(nodes, name, endpoint, aliases):
    """Recognize an unchanged local mock-constructor binding."""
    from . import review_audits_base as audit

    endpoint_line = endpoint.lineno
    return any(
        isinstance(statement, (ast.Assign, ast.AnnAssign))
        and statement.lineno < endpoint_line
        and audit._in_current_test_body(statement)
        and audit._mock_constructor_binding(statement, name, aliases)
        and not audit._name_rebound(nodes, name, 0, statement.lineno)
        and not audit._name_rebound(nodes, name, statement.lineno, endpoint_line)
        for statement in nodes
    )
