"""Lower-layer helpers re-exported by the ``intent_quality``, ``test_oracle_misuse`` analyzers."""

from __future__ import annotations

import ast
from contextvars import ContextVar
import configparser
from hashlib import sha256
import os
from pathlib import Path
import re
import logging
import threading
from .database_context_audit import (
    _db_read_statement,
    _db_sqlite_trigger,
    _db_sqlite_type_tokens,
)
from .database_context_audit import _db_python_import_module
from .late_binding_audit_base import _late_module
from . import review_integrity_audit_base as ri, test_callback_closure as callbacks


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


_SQL_CONNECTORS = {
    "mysql.connector.connect": "mysql.connector",
    "psycopg.connect": "psycopg",
    "sqlite3.connect": "sqlite3",
}


def sql_connection_driver(node, aliases, connections, scope_aliases, resolve_call):
    """Return a narrowly proven SQL connection driver for a call or name."""
    if isinstance(node, ast.Call):
        return _SQL_CONNECTORS.get(resolve_call(node, aliases))
    if not isinstance(node, ast.Name):
        return None
    for binding in connections:
        if (
            isinstance(binding, tuple)
            and len(binding) == 3
            and binding[0] == "sql-connection"
            and binding[2] == node.id
        ):
            return binding[1]
    if scope_aliases.get(node.id) == "django.db.connection":
        return "django"
    return None


def sql_cursor_driver(node, aliases, connections, scope_aliases, resolve_call):
    """Return the proven driver for a cursor expression or tracked cursor name."""
    if isinstance(node, ast.Name):
        for binding in connections:
            if (
                isinstance(binding, tuple)
                and len(binding) == 3
                and binding[0] == "sql-cursor"
                and binding[2] == node.id
            ):
                return binding[1]
        return None
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return None
    if node.func.attr != "cursor":
        return None
    return sql_connection_driver(
        node.func.value, aliases, connections, scope_aliases, resolve_call
    )


def scoped_sql_driver(
    node,
    aliases,
    connections,
    cursors,
    helpers,
    scope_aliases_for,
    resolve_call,
    helper_call,
    call_leaf,
):
    """Resolve driver provenance for a SQL connection or cursor expression."""
    scope = getattr(node, "_security_lexical_scope", None)
    statement = getattr(node, "_security_flow_statement", None)
    scoped_aliases = scope_aliases_for(scope, aliases, statement)
    driver = sql_cursor_driver(node, aliases, cursors, scoped_aliases, resolve_call)
    driver = driver or helper_call(node, "cursor", aliases, helpers)
    if (
        not driver
        and isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and call_leaf(node) == "cursor"
    ):
        receiver = node.func.value
        return sql_connection_driver(
            receiver, aliases, connections, scoped_aliases, resolve_call
        ) or helper_call(receiver, "connection", aliases, helpers)
    return driver


def clear_sql_provenance(connection_names, cursor_names, bound_names):
    """Remove driver tags when ordinary flow rebinds a connection or cursor."""
    for names, tag in (
        (connection_names, "sql-connection"),
        (cursor_names, "sql-cursor"),
    ):
        names.difference_update(bound_names)
        names.difference_update(
            binding
            for binding in tuple(names)
            if isinstance(binding, tuple)
            and len(binding) == 3
            and binding[0] == tag
            and binding[2] in bound_names
        )


def bind_sql_provenance(
    connection_names, cursor_names, name, connection_driver, cursor_driver
):
    """Bind only the SQL object kinds proven by the current assignment."""
    if connection_driver:
        connection_names.update({name, ("sql-connection", connection_driver, name)})
    if cursor_driver:
        cursor_names.update({name, ("sql-cursor", cursor_driver, name)})


def track_sql_assignment(
    statement,
    aliases,
    helpers,
    connections,
    cursors,
    connection_driver,
    cursor_driver,
    helper_call,
):
    """Track a straight-line SQL connection/cursor assignment with rebinds."""
    if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
        return
    value = getattr(statement, "value", None)
    driver = connection_driver(value) or helper_call(
        value, "connection", aliases, helpers
    )
    cursor = cursor_driver(value)
    for name in _sql_assignment_names(statement):
        clear_sql_provenance(connections, cursors, {name})
        bind_sql_provenance(connections, cursors, name, driver, cursor)


def _canary_main_guard_test(test):
    """Require the exact module-name equals-main guard without extra tests."""
    return (
        isinstance(test, ast.Compare)
        and len(test.ops) == len(test.comparators) == 1
        and isinstance(test.ops[0], ast.Eq)
        and _canary_main_name_constant(test.left, test.comparators[0])
    )


def _canary_main_name_constant(left, right):
    """Match __name__ and __main__ on either side of one equality."""
    return (
        isinstance(left, ast.Name)
        and left.id == "__name__"
        and isinstance(right, ast.Constant)
        and right.value == "__main__"
    ) or (
        isinstance(right, ast.Name)
        and right.id == "__name__"
        and isinstance(left, ast.Constant)
        and left.value == "__main__"
    )


def _canary_written_names(node):
    """Return lexical names introduced or written by one AST node."""
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return (node.id,)
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return tuple(
            item.asname or item.name.split(".", 1)[0]
            for item in node.names
            if item.name != "*"
        )
    if isinstance(node, ast.arg):
        return (node.arg,)
    if isinstance(
        node,
        (
            ast.FunctionDef,
            ast.AsyncFunctionDef,
            ast.ClassDef,
            ast.ExceptHandler,
            ast.MatchAs,
            ast.MatchStar,
        ),
    ):
        name = getattr(node, "name", None)
        return (name,) if name else ()
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return tuple(node.names)
    return ()


def _sql_assignment_names(statement):
    targets = (
        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    )
    return [target.id for target in targets if isinstance(target, ast.Name)]


def _parsed_host_parser(call, aliases, call_name, proven_callee):
    guard = getattr(call, "_security_flow_statement", None)
    if not isinstance(guard, ast.If) or not _url_guard_has_direct_sink(guard, call):
        return None
    test = _url_host_allowlist_test(guard.test)
    if test is None:
        return None
    hostname = test.left
    if not isinstance(hostname, ast.Attribute) or hostname.attr != "hostname":
        return None
    parser = hostname.value
    if not isinstance(parser, ast.Call) or not parser.args:
        return None
    parser_name = call_name(parser, aliases)
    if parser_name not in {"urllib.parse.urlparse", "urllib.parse.urlsplit"}:
        return None
    return guard, parser, parser_name


def _url_guard_has_no_intervening_effect(call):
    return not any(
        node is not call
        and isinstance(
            node, (ast.Call, ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom)
        )
        for node in ast.walk(call)
    )


def parsed_host_allowlist(call, aliases, call_name, proven_callee):
    """Confirm the parsed URL guard matches the sink without intervening effects."""
    parsed = _parsed_host_parser(call, aliases, call_name, proven_callee)
    if parsed is None:
        return False
    _guard, parser, parser_name = parsed
    return (
        _url_guard_has_no_intervening_effect(call)
        and proven_callee(parser, aliases, parser_name)
        and _url_expr_same(parser.args[0], bound_sink_argument(call, 0, ("url",)))
    )


def _url_host_allowlist_test(test):
    return (
        test
        if isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.In)
        and _url_literal_host_allowlist(test.comparators[0])
        else None
    )


def _url_guard_has_direct_sink(guard, call):
    if len(guard.body) != 1:
        return False
    statement = guard.body[0]
    value = getattr(statement, "value", None)
    return (
        isinstance(statement, (ast.Expr, ast.Assign, ast.AnnAssign, ast.Return))
        and value is call
    )


def _url_literal_host_allowlist(node):
    return (
        isinstance(node, (ast.Set, ast.Tuple, ast.List))
        and bool(node.elts)
        and all(
            isinstance(item, ast.Constant)
            and isinstance(item.value, str)
            and item.value
            for item in node.elts
        )
    )


def _url_expr_same(left, right):
    return ast.dump(left, include_attributes=False) == ast.dump(
        right, include_attributes=False
    )


def unsafe_request_url(call, name, tainted, aliases, is_tainted, allowed):
    """Identify a tainted URL passed to a supported requests verb when no accepted guard proves it safe."""
    if name not in {
        "requests." + verb
        for verb in ("get", "post", "put", "patch", "delete", "head", "options")
    }:
        return False
    argument = bound_sink_argument(call, 0, ("url",))
    return is_tainted(argument, tainted, set(), aliases) and not allowed(call, aliases)


def _fixed_absolute_path_root(root):
    return (
        isinstance(root, ast.Constant)
        and isinstance(root.value, str)
        and re.match(r"^(?:/|[A-Za-z]:[\\/]|\\\\)", root.value) is not None
    )


def _secure_filename_leaf(leaf, requests, aliases, proven):
    if isinstance(leaf, ast.Name):
        return ("secure-upload-leaf", leaf.id) in requests
    return isinstance(leaf, ast.Call) and proven(
        leaf, aliases, "werkzeug.utils.secure_filename"
    )


def fixed_root_filename_path(node, requests, aliases, proven):
    """A basename barrier proves lexical traversal only, not filesystem safety."""
    if not isinstance(node, ast.Call):
        return False
    if (
        len(node.args) < 2
        or node.keywords
        or not _fixed_absolute_path_root(node.args[0])
    ):
        return False
    return proven(node, aliases, "os.path.join") and all(
        _secure_filename_leaf(leaf, requests, aliases, proven) for leaf in node.args[1:]
    )


def sql_sink_driver(
    call, aliases, connection_names, cursor_names, scope_aliases, resolve_call
):
    """Resolve a supported execute receiver to its proven SQL driver."""
    if (
        not isinstance(call, ast.Call)
        or not isinstance(call.func, ast.Attribute)
        or call.func.attr != "execute"
    ):
        return None
    receiver = call.func.value
    driver = sql_cursor_driver(
        receiver, aliases, cursor_names, scope_aliases, resolve_call
    )
    if driver:
        return driver
    driver = sql_connection_driver(
        receiver, aliases, connection_names, scope_aliases, resolve_call
    )
    if driver in {"sqlite3", "psycopg", "sqlalchemy"}:
        return driver
    if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Attribute):
        if receiver.func.attr == "cursor":
            return sql_connection_driver(
                receiver.func.value,
                aliases,
                connection_names,
                scope_aliases,
                resolve_call,
            )
    return None


def sql_statement_argument(call, driver, aliases, resolve_call):
    """Unwrap only SQLAlchemy text() around the SQL statement argument."""
    names = {
        "psycopg": ("query",),
        "django": ("sql",),
        "sqlalchemy": ("statement",),
        "mysql.connector": ("operation",),
        "sql": ("operation", "query", "statement", "sql"),
    }
    statement = bound_sink_argument(call, 0, names.get(driver, ()))
    if (
        driver == "sqlalchemy"
        and isinstance(statement, ast.Call)
        and resolve_call(statement, aliases) == "sqlalchemy.text"
        and statement.args
    ):
        return statement.args[0]
    return statement


def _sqlalchemy_engine_bound(name, scope, before, aliases, resolve_call):
    """Prove a straight-line create_engine assignment visible at this with."""
    from .import_context_audit_base import _bound_names

    current = scope
    anchor = before
    while isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if name in getattr(current, "_security_parameter_names", set()):
                return False
            local = set(getattr(current, "_security_local_names", set()))
            if name in local:
                if anchor not in current.body:
                    return False
                return _sqlalchemy_assignment_before(
                    name, current.body, anchor, aliases, resolve_call
                )
            if anchor not in current.body or any(
                name in _bound_names(statement)
                for statement in current.body[: current.body.index(anchor)]
            ):
                return False
            anchor = current
        else:
            if anchor not in current.body:
                return False
            return _sqlalchemy_assignment_before(
                name, current.body, anchor, aliases, resolve_call
            )
        current = getattr(current, "_security_parent_scope", None)
    return False


def _sqlalchemy_assignment_before(name, body, stop, aliases, resolve_call):
    from .import_context_audit_base import _bound_names

    proven = False
    for statement in body:
        if statement is stop:
            break
        value = getattr(statement, "value", None)
        targets = (
            statement.targets
            if isinstance(statement, ast.Assign)
            else [statement.target]
            if isinstance(statement, ast.AnnAssign)
            else []
        )
        direct_binding = (
            len(targets) == 1
            and isinstance(targets[0], ast.Name)
            and targets[0].id == name
        )
        if direct_binding:
            proven = (
                isinstance(value, ast.Call)
                and resolve_call(value, aliases) == "sqlalchemy.create_engine"
            )
            continue
        if name in _bound_names(statement):
            proven = False
    return proven


def sql_sink_label(call, driver):
    """Return descriptive, driver-specific SQL sink facts."""
    return f"{driver}.execute"


def sql_injection_finding(make_finding, relative, call, driver):
    """Build a driver-specific SQL injection finding."""
    return make_finding(
        "SECURITY_SQL_INJECTION",
        relative,
        call,
        f"Interpolated SQL reaches a proven {driver} sink without parameter binding.",
        "HIGH",
        call=sql_sink_label(call, driver),
    )


def _ty_negative_expectation_sources(
    root, files, config, local_file, source_error, limit
):
    """Select explicit negative-error checks; alternate checker configs earn no credit."""
    if not isinstance(config, dict) or config.get("extends"):
        return []
    report = config.get("reportUnnecessaryTypeIgnoreComment")
    if report is not True and report != "error":
        return []
    if config.get("enableTypeIgnoreComments", True) is not True:
        return []
    for name in ("pyrightconfig.json", "basedpyrightconfig.json"):
        try:
            local_file(root, name)
        except source_error as exc:
            if getattr(exc, "code", None) != "E_SOURCE_MISSING":
                return []
            continue
        return []
    included = _ty_paths(root, config.get("include"), limit)
    excluded = _ty_paths(root, config.get("exclude", []), limit)
    ignored = _ty_paths(root, config.get("ignore", []), limit)
    if included is None or excluded is None or ignored is None:
        return []
    return sorted(
        path.relative_to(root).as_posix()
        for path in _ty_selected_paths(root, files, included, excluded + ignored, {})
    )


def _ty_invocation_profile(root, read_bytes, local_file, source_error, limit):
    try:
        path = local_file(root, "tox.ini")
        if path.stat().st_size > limit:
            return None
        data = read_bytes(root, "tox.ini")
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.read_string(data.decode("utf-8"))
        if any(
            parser.has_option(section, option)
            for section in parser.sections()
            for option in (
                "changedir",
                "setenv",
                "commands_pre",
                "commands_post",
            )
        ):
            return None
        if not _ty_safe_passenv(parser):
            return None
        commands = [
            command.strip()
            for section in parser.sections()
            for command in parser.get(section, "commands", fallback="").splitlines()
            if re.search(r"\bty\s+check\b", command)
        ]
        if not commands or any(command != "ty check" for command in commands):
            return None
        return {
            "path": "tox.ini",
            "sha256": sha256(data).hexdigest(),
            "bytes": len(data),
            "command": "ty check",
        }
    except source_error:
        return None
    except (OSError, UnicodeError, configparser.Error):
        return None


def _ty_safe_passenv(parser):
    """Accept only explicitly named non-checker environment passthroughs."""
    return all(
        name in {"PYTEST_ADDOPTS", "FORCE_COLOR", "CI"}
        for section in parser.sections()
        for line in parser.get(section, "passenv", fallback="").splitlines()
        for name in line.split()
        if not line.lstrip().startswith("#")
    )


def _ty_selected_paths(root, files, includes, excludes, ignored):
    return {
        path
        for path in files
        if any(path == target or path.is_relative_to(target) for target in includes)
        and not any(
            path == target or path.is_relative_to(target) for target in excludes
        )
        and not _ty_default_excluded(path.relative_to(root))
        and not ignored.get(path, False)
    }


def _static_type_edges(root, sources, config_bindings, ty_sources=None):
    """Describe declared static-type scopes without implying checker execution."""
    ty_sources = ty_sources or set()
    return [
        {
            "caller": path.relative_to(root).as_posix(),
            "target": binding["path"],
            "kind": "static_type_configuration",
            "symbol": "type_checker.sources",
            "strength": "declared",
            "execution_state": "NOT_VERIFIED",
            **({"checker": "ty"} if path in ty_sources else {}),
            "sha256": binding["sha256"],
        }
        for path in sorted(sources)
        for binding in config_bindings
    ]


def _ty_paths(root, values, limit):
    if not isinstance(values, list) or len(values) > limit:
        return None
    result = []
    for value in values:
        if (
            not isinstance(value, str)
            or not value
            or any(char in value for char in "*?[]!")
        ):
            return None
        path = Path(value)
        if path.is_absolute() or ".." in path.parts:
            return None
        target = (root / path).resolve()
        if not target.is_relative_to(root.resolve()):
            return None
        result.append(target)
    return result


def _ty_default_excluded(path):
    return any(
        part
        in {".git", ".venv", "venv", "__pycache__", "site-packages", "dist-packages"}
        for part in path.parts
    )


def _ty_assertion_provider_mutated(module, aliases):
    """Reject writes to canonical assertion-provider attributes anywhere in scope."""
    return (
        any(
            isinstance(item, ast.Attribute)
            and isinstance(item.ctx, (ast.Store, ast.Del))
            and item.attr == "assert_type"
            and isinstance(item.value, ast.Name)
            and aliases.get(item.value.id) in {"typing", "typing_extensions"}
            for item in ast.walk(module)
        )
        if module is not None
        else True
    )


_DB_LOG_FILTER_LOCK = threading.RLock()


def _read_oracle_input_row(
    root,
    path,
    source_reader,
    safe_local_file,
    measure_hash,
    hash_bytes,
    runtime_error,
    max_bytes,
):
    relative = path.relative_to(root).as_posix()
    try:
        if path.is_symlink():
            return path, relative, "symlink", None, None, None
        resolved = safe_local_file(root, relative)
        initial = os.lstat(resolved)
        if initial.st_size > max_bytes:
            return (
                path,
                relative,
                "oversized_init",
                int(initial.st_size),
                int(initial.st_mtime_ns),
                None,
            )
        data = source_reader(root, relative)
        if len(data) > max_bytes:
            return path, relative, "oversized_read", len(data), None, None
        digest = measure_hash("source_hash", hash_bytes, data)
        return path, relative, "read", len(data), digest, data
    except (OSError, SyntaxError, UnicodeError, runtime_error):
        return path, relative, "unreadable", None, None, None


def _oracle_source_snapshots(
    root,
    files,
    source_bytes,
    source_reader,
    measure_parse,
    runtime_error,
    max_bytes,
):
    """Parse bounded retained oracle inputs while preserving their exact byte identity."""
    snapshots = {}
    for path in files:
        try:
            data = source_bytes.get(path)
            if data is None:
                relative = path.relative_to(root).as_posix()
                data = source_reader(root, relative)
                if len(data) > max_bytes:
                    continue
            tree = measure_parse(ast.parse, data, root, path)
            tree._oracle_source_lines = data.decode("utf-8").splitlines()
            tree._oracle_source_sha256 = sha256(data).hexdigest()
            for node in tree.body:
                node._oracle_layout = None
            from . import fast_ast_nodes

            for node in fast_ast_nodes(tree):
                node.__dict__["_scan_bound_names"] = None
            snapshots[path] = tree
        except (OSError, SyntaxError, UnicodeError, runtime_error):
            continue
    return snapshots


def _db_inventory(sources, digest_fn):
    manifest, inputs, gaps = [], [], []
    sql_count = sql_bytes = 0
    for path, raw in sorted(sources.items()):
        normalized = str(path).replace("\\", "/")
        kind = (
            "sql"
            if normalized.lower().endswith(".sql")
            else "python"
            if normalized.lower().endswith(".py")
            else None
        )
        if kind is None:
            continue
        if not isinstance(raw, bytes):
            gaps.append("invalid_source_bytes")
            continue
        digest = digest_fn(raw).hexdigest()
        manifest.append({"path": normalized, "sha256": digest, "size": len(raw)})
        inputs.append((normalized, raw, digest, kind))
        if kind == "sql":
            sql_count += 1
            sql_bytes += len(raw)
            if len(raw) > 1_000_000:
                gaps.append("source_size_limit")
    if sql_count > 256:
        gaps.append("sql_input_limit")
    if sql_bytes > 16_000_000:
        gaps.append("total_source_limit")
    return manifest, inputs, gaps, sql_count


def _db_python_local_reexports(unique):
    for _ in range(min(32, len(unique) + 1)):
        changed = False
        for module, (_, tree, shadowed, exports) in unique.items():
            changed |= _db_python_update_module_reexports(
                module, tree, shadowed, exports, unique
            )
        if not changed:
            break


def _db_python_update_module_reexports(module, tree, shadowed, exports, unique):
    changed = False
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom):
            continue
        provider = unique.get(_db_python_import_module(module, node))
        if provider is None:
            continue
        for alias in node.names:
            local = alias.asname or alias.name
            value = provider[3].get(alias.name)
            if (
                value is not None
                and local not in shadowed
                and exports.get(local) != value
            ):
                exports[local] = value
                changed = True
    return changed


def _db_read_sql(
    path, text, digest, sqlglot, exp, dialect, tables, operations, queries, gaps
):
    try:
        statements = _db_parse_sql(sqlglot, text, dialect)
    except (sqlglot.errors.ParseError, sqlglot.errors.TokenError):
        gaps.append("sql_parse_error:" + path)
        return
    if len(statements) > 2000:
        gaps.append("statement_limit:" + path)
        return
    for index, statement in enumerate(statements, 1):
        if isinstance(statement, dict) and "sqlite_trigger" in statement:
            _db_sqlite_trigger(
                statement["sqlite_trigger"],
                sqlglot,
                exp,
                path,
                digest,
                index,
                tables,
                operations,
                gaps,
            )
        elif statement is not None:
            _db_read_statement(
                statement,
                exp,
                path,
                digest,
                index,
                dialect,
                tables,
                operations,
                queries,
                gaps,
            )


class _DatabaseParserLogFilter(logging.Filter):
    def __init__(self, thread_id):
        super().__init__()
        self.thread_id = thread_id

    def filter(self, record):
        """Suppress parser messages only on the thread extracting private SQL."""
        return not (
            threading.get_ident() == self.thread_id
            and record.name.startswith("sqlglot")
        )


def _db_parse_sql(sqlglot, text, dialect):
    thread_filter = _DatabaseParserLogFilter(threading.get_ident())
    loggers = [logging.getLogger()]
    loggers.extend(
        value
        for value in list(logging.Logger.manager.loggerDict.values())
        if isinstance(value, logging.Logger) and value.name.startswith("sqlglot")
    )
    handlers = {handler for logger in loggers for handler in logger.handlers}
    if logging.lastResort is not None:
        handlers.add(logging.lastResort)
    with _DB_LOG_FILTER_LOCK:
        for handler in handlers:
            handler.addFilter(thread_filter)
        try:
            if dialect == "sqlite":
                return _db_parse_sqlite(sqlglot, text)
            statements = sqlglot.parse(
                text, read=dialect, error_level=sqlglot.ErrorLevel.RAISE
            )
            return statements
        finally:
            for handler in handlers:
                handler.removeFilter(thread_filter)


def _db_parse_sqlite(sqlglot, text):
    import sqlite3

    tokens = sqlglot.Dialect.get_or_raise("sqlite").tokenize(text)
    statements, start, semicolons = [], 0, 0
    for token in tokens:
        if token.token_type.name != "SEMICOLON":
            continue
        semicolons += 1
        part = text[start : token.end + 1]
        if semicolons > 32:
            raise sqlglot.errors.ParseError("SQLite statement boundary limit")
        try:
            complete = sqlite3.complete_statement(part)
        except ValueError as exc:
            raise sqlglot.errors.ParseError("invalid SQLite statement") from exc
        if not complete:
            continue
        _db_sqlite_parse_segment(sqlglot, part, statements)
        if len(statements) > 2000:
            raise sqlglot.errors.ParseError("SQLite statement limit")
        start, semicolons = token.end + 1, 0
    if text[start:].strip():
        _db_sqlite_parse_segment(sqlglot, text[start:], statements)
    return statements


def _db_sqlite_parse_segment(sqlglot, text, statements):
    tokens = sqlglot.Dialect.get_or_raise("sqlite").tokenize(text)
    words = [token.text.upper() for token in tokens[:4]]
    if words and words[0] == "CREATE" and "TRIGGER" in words[1:4]:
        statements.append({"sqlite_trigger": text})
        return
    parsed = sqlglot.parse(text, read="sqlite", error_level=sqlglot.ErrorLevel.RAISE)
    _db_sqlite_type_tokens(parsed, sqlglot, text)
    statements.extend(row for row in parsed if row is not None)


def unsafe_open(call, requests, aliases, is_tainted, proven_callee):
    """Identify a tainted path passed to the unshadowed open builtin unless a fixed-root filename proof applies."""
    from .review_audits_base import _call_name

    path = bound_sink_argument(call, 0, ("file",))
    return (
        _call_name(call) == "open"
        and "open" not in getattr(call, "_security_shadowed_names", set())
        and is_tainted(path, requests, set(), aliases)
        and not fixed_root_filename_path(path, requests, aliases, proven_callee)
    )


_BUILTIN_RANGE_CALL = object()


def _inert_literal_call(node, literal_calls, known):
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
        return None
    if node.func.id not in (literal_calls or {}):
        return None
    result = literal_calls[node.func.id]
    if result is _BUILTIN_RANGE_CALL:
        return _inert_range_call(node, known, literal_calls)
    if (
        isinstance(result, tuple)
        and len(result) == 2
        and isinstance(result[0], ast.Lambda)
    ):
        return _inert_lambda_call(node, result, known, literal_calls)
    if not node.args and not node.keywords:
        return True, result
    return None


def _inert_range_call(node, known, literal_calls):
    if not 1 <= len(node.args) <= 3 or node.keywords:
        return None
    if any(isinstance(arg, ast.Starred) for arg in node.args):
        return None
    values = []
    for arg in node.args:
        closed, value = _inert_literal(arg, known, literal_calls)
        if not closed or type(value) is not int or abs(value).bit_length() > 31:
            return None
        values.append(value)
    try:
        value = range(*values)
        if len(value) > 128:
            return None
    except (OverflowError, TypeError, ValueError):
        return None
    return True, value


def _inert_lambda_call(node, summary, known, literal_calls):
    function, value = summary
    parameters = (*function.args.posonlyargs, *function.args.args)
    if len(parameters) != 1 or function.args.vararg or function.args.kwonlyargs:
        return None
    if function.args.kwarg or function.args.defaults or function.args.kw_defaults:
        return None
    if len(node.args) != 1 or node.keywords or isinstance(node.args[0], ast.Starred):
        return None
    closed, _ = _inert_literal(node.args[0], known, literal_calls)
    return (True, list(value)) if closed else None


def _static_inert_literal(node):
    if sum(1 for _ in ast.walk(node)) > 128 or not _static_expression(node):
        return False, None
    try:
        return True, ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return False, None


def _inert_literal(node, known=None, literal_calls=None):
    if node is None:
        return True, None
    if isinstance(node, ast.Name):
        return (True, known[node.id]) if node.id in (known or {}) else (False, None)
    if isinstance(node, ast.BinOp):
        return _inert_integer_arithmetic(node, known, literal_calls)
    if isinstance(node, (ast.BoolOp, ast.IfExp)):
        return _inert_boolean_expression(node, known, literal_calls)
    if (
        isinstance(node, ast.Compare)
        and len(node.ops) == 1
        and isinstance(node.ops[0], ast.Eq)
    ):
        return _inert_equality_expression(node, known, literal_calls)
    if isinstance(node, ast.List) and any(
        isinstance(element, ast.Starred) for element in node.elts
    ):
        return _inert_starred_list(node, known, literal_calls)
    call_value = _inert_literal_call(node, literal_calls, known)
    if call_value is not None:
        return call_value
    return _static_inert_literal(node)


def _inert_boolean_expression(node, known, literal_calls):
    if isinstance(node, ast.IfExp):
        closed, value = _inert_literal(node.test, known, literal_calls)
        if not closed:
            return False, None
        return _inert_literal(node.body if value else node.orelse, known, literal_calls)
    for part in node.values:
        closed, value = _inert_literal(part, known, literal_calls)
        if not closed or bool(value) == isinstance(node.op, ast.Or):
            return closed, value
    return True, value


def _inert_equality_expression(node, known, literal_calls):
    left = _inert_literal(node.left, known, literal_calls)
    right = _inert_literal(node.comparators[0], known, literal_calls)
    if left[0] and right[0]:
        return True, left[1] == right[1]
    return False, None


def _inert_starred_list(node, known, literal_calls):
    values = []
    for element in node.elts:
        value_node = element.value if isinstance(element, ast.Starred) else element
        closed, value = _inert_literal(value_node, known, literal_calls)
        if not closed:
            return False, None
        if isinstance(element, ast.Starred):
            if type(value) not in (tuple, list) or len(values) + len(value) > 128:
                return False, None
            values.extend(value)
        else:
            values.append(value)
    return True, values


def _inert_integer_arithmetic(node, known, literal_calls):
    if not isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod)):
        return False, None
    left_ok, left = _inert_literal(node.left, known, literal_calls)
    right_ok, right = _inert_literal(node.right, known, literal_calls)
    if not (left_ok and right_ok and type(left) is int and type(right) is int):
        return False, None
    if max(left.bit_length(), right.bit_length()) > 128:
        return False, None
    if isinstance(node.op, (ast.FloorDiv, ast.Mod)) and right == 0:
        return False, None
    value = _inert_integer_operation(node.op, left, right)
    return (True, value) if value.bit_length() <= 128 else (False, None)


def _inert_integer_operation(operation, left, right):
    if isinstance(operation, ast.Add):
        return left + right
    if isinstance(operation, ast.Sub):
        return left - right
    if isinstance(operation, ast.Mult):
        return left * right
    if isinstance(operation, ast.FloorDiv):
        return left // right
    return left % right


def _inert_definition(node):
    if isinstance(node, ast.ClassDef):
        return not any(
            (
                node.bases,
                node.keywords,
                node.decorator_list,
                getattr(node, "type_params", ()),
            )
        ) and all(isinstance(stmt, ast.Pass) or _docstring(stmt) for stmt in node.body)
    args = node.args
    annotations = [
        arg.annotation for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)
    ]
    annotations.extend(arg.annotation for arg in (args.vararg, args.kwarg) if arg)
    return (
        not getattr(node, "decorator_list", ())
        and not getattr(node, "type_params", ())
        and all(
            _inert_literal(value)[0]
            for value in (
                *args.defaults,
                *args.kw_defaults,
                *annotations,
                getattr(node, "returns", None),
            )
        )
    )


def _captured_star_module_unambiguous(root, sources, name, selected):
    for path in sources:
        if path == selected:
            continue
        if path.name == name + ".py" or name in path.relative_to(root).parts[:-1]:
            return False
    return True


def _closed_star_import_source(module, statement):
    source = getattr(module, "_security_source_context", None)
    profile = getattr(module, "_security_oracle_context", {})
    if not source or not profile.get("provider_source_inventory_complete"):
        return None
    if statement.level or not (statement.module or "").isidentifier():
        return None
    root, sources = source
    # Admit a captured top-level module only; package initializers need their
    # own effect proof and are not silently treated as this simple case.
    path = root / (statement.module + ".py")
    if path not in sources or not _captured_star_module_unambiguous(
        root, sources, statement.module, path
    ):
        return None
    return sources[path]


def _module_namespace_access_closed(module):
    from .type_intent_provider_provenance import _module_has_dynamic_capability_access

    nodes = []
    for node in ast.walk(module):
        nodes.append(node)
        if len(nodes) > 2048:
            return False
    return not any(
        isinstance(node, ast.Attribute)
        and node.attr
        in {
            "__builtins__",
            "__closure__",
            "__dict__",
            "__globals__",
            "ag_frame",
            "cr_frame",
            "f_globals",
            "f_locals",
            "func_globals",
            "gi_frame",
        }
        for node in nodes
    ) and not _module_has_dynamic_capability_access(nodes)


def _completion_provider_captured(module, provider):
    """Keep AST-only provider assumptions separate from native capture proof."""
    if not hasattr(module, "_security_source_context"):
        return True
    source = getattr(module, "_security_source_context", None)
    profile = getattr(module, "_security_oracle_context", {})
    if not source or not profile.get("provider_source_inventory_complete"):
        return False
    root, sources = source
    return not any(
        path.name == provider + ".py" or provider in path.relative_to(root).parts[:-1]
        for path in sources
    )


def _docstring(statement):
    return (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
        and isinstance(statement.value.value, str)
    )


def _local_bindings(test):
    bound = set()
    for node in ast.walk(test):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bound.add(node.id)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.alias) and node.name != "*":
            bound.add(node.asname or node.name.split(".", 1)[0])
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            bound.update(node.names)
    return bound


def _source_profile_tree(profile, context):
    captured = context.get("_security_source_context")
    if not isinstance(captured, tuple) or len(captured) != 2:
        return None
    root, sources = captured
    source = Path(profile.get("source", "")).resolve()
    entry = context.get("_callback_source_trees", {}).get(source.as_posix())
    if not isinstance(entry, tuple) or len(entry) != 2:
        return None
    tree, snapshot_fingerprint = entry
    if not isinstance(tree, ast.Module):
        return None
    key = source if source in sources else root / source
    raw = sources.get(key)
    return (
        tree
        if _source_profile_identity_closed(tree, raw, snapshot_fingerprint, profile)
        else None
    )


def _source_none_guard(test, parameters):
    return (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and test.left.id in parameters
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Is)
        and len(test.comparators) == 1
        and isinstance(test.comparators[0], ast.Constant)
        and test.comparators[0].value is None
    )


def _source_virtual_call_is_hollow(
    invoke, overrides, call_method, call_statement, call, instance, node, audit
):
    if not isinstance(call_statement.value, ast.Await):
        return True
    if "__call__" in overrides:
        return _source_virtual_empty_body(call_method)
    if _source_virtual_dead_dispatch(invoke):
        return True
    if _source_virtual_dispatched_without_await(invoke, overrides, audit):
        return True
    if _source_virtual_guard_returns(
        invoke, call_statement, call, call_method, instance, node, audit
    ):
        return True
    return _source_virtual_weak_assertion(invoke, overrides, audit)


def _source_callback_if(
    statement, function, methods, aliases, bindings, result, depth, active, integrity
):
    closed, selected = _inert_literal(statement.test, {})
    if not closed:
        return False
    branch = statement.body if selected else statement.orelse
    return _source_callback_suite(
        branch, function, methods, aliases, bindings, result, depth, active, integrity
    )


def _source_virtual_test_case(node, subclass, init, audit):
    constructors = _source_virtual_constructors(node, subclass.name)
    calls = _source_virtual_test_calls(node)
    if len(constructors) != 1 or len(calls) != 1:
        return None
    constructor_row, (call_statement, call) = constructors[0], calls[0]
    constructor, instance = constructor_row[0], constructor_row[1]
    if not _source_virtual_test_shape(
        node, subclass, constructor, call_statement, call, instance
    ):
        return None
    if _source_name_rebound(node, instance, constructor.lineno, call.lineno, audit):
        return None
    if not _source_virtual_constructor_bound(constructor_row, init, instance, audit):
        return None
    return constructor_row, instance, call_statement, call


def _source_method_completion(
    call,
    awaited,
    target,
    caller,
    methods,
    aliases,
    bindings,
    result,
    depth,
    active,
    integrity,
):
    if not _source_method_reference_closed(call, target):
        return False
    try:
        actuals = integrity.bind_source_call(
            call, target, receiver=ast.Name(id="self"), apply_defaults=False
        )
    except (TypeError, ValueError):
        return False
    actual_bindings = _source_forwarded_bindings(actuals, caller, bindings)
    if isinstance(target, ast.AsyncFunctionDef) and not awaited:
        return True
    child = source_callback_flow_summary(target, methods, aliases, depth + 1, active)
    if child is None:
        return False
    for parameter, sites in child["calls"].items():
        forwarded = actual_bindings.get(parameter)
        if forwarded is not None:
            result["calls"].setdefault(forwarded, []).extend(sites)
    return True


def _source_scope_mapping_assignment(statement, name, mapping):
    target = statement.targets[0]
    if isinstance(target, ast.Name) and target.id == name:
        result = _source_literal_string_mapping(statement.value)
        return result is not None and mapping is None, result
    if _source_scope_item_target(target, name) and mapping is not None:
        closed, result = _inert_literal(statement.value, {})
        if not closed:
            return False, None
        mapping[target.slice.value] = result
    return True, mapping


def _source_self_method(value):
    return (
        value.attr
        if isinstance(value, ast.Attribute)
        and isinstance(value.value, ast.Name)
        and value.value.id == "self"
        else None
    )


def _source_virtual_base_closed(tree, profile, methods, init, invoke, audit):
    if not _source_virtual_base_structure(tree, profile, methods):
        return False
    if not isinstance(init, ast.FunctionDef) or not isinstance(
        invoke, ast.AsyncFunctionDef
    ):
        return False
    return _source_init_completion_closed(
        init, methods
    ) and _source_virtual_init_bindings_closed(methods, init, invoke, audit)


def _source_test_call_values_closed(call, node):
    functions = {
        item.name: item
        for item in node.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        and item.end_lineno < call.lineno
    }
    values = [*call.args, *(item.value for item in call.keywords)]
    return all(
        _inert_literal(value, {})[0]
        or isinstance(value, ast.Name)
        and value.id in functions
        and _inert_definition(functions[value.id])
        for value in values
    )


def _source_virtual_init_bindings_closed(methods, init, invoke, audit):
    if not audit.integrity._virtual_init_supported(init, invoke):
        return False
    arguments = [*init.args.posonlyargs, *init.args.args][1:]
    defaults = {
        item.arg
        for item, value in zip(
            arguments[-len(init.args.defaults) :], init.args.defaults
        )
        if isinstance(value, ast.Constant) and value.value is None
    }
    bindings, invalid = audit.integrity._virtual_init_bindings(init, defaults)
    return (
        "dispatch" in defaults
        and not invalid
        and bindings.get("self.dispatch_func") == "dispatch"
        and not audit.integrity._virtual_binding_mutations(methods, bindings)
        and _source_virtual_signatures_closed(methods)
    )


def _source_module_creation_closed(tree, consumer):
    names = set()
    for statement in tree.body:
        if _docstring(statement) or isinstance(statement, ast.Pass):
            continue
        if isinstance(statement, ast.ImportFrom) and not _completion_provider_captured(
            consumer, "functools"
        ):
            return False
        bound = _source_module_statement_names(statement)
        if bound is None or names.intersection(bound):
            return False
        names.update(bound)
    return True


def source_hollow_completion(node, context):
    """Prove a closed source callback cannot execute the test's local assertion."""
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    module = getattr(node, "_oracle_module", None)
    if not isinstance(module, ast.Module):
        return False
    audit = _late_module("review_audits")

    aliases = audit._scope_security_aliases(
        audit._module_security_aliases(module), node
    )
    return any(
        _source_callback_profile_hollow(node, local, profile, aliases, audit, context)
        for local, profile in context.get("callback_invokers", {}).items()
    )


def _source_callback_signature_closed(callback):
    args = callback.args
    return not any(
        (
            callback.decorator_list,
            getattr(callback, "type_params", ()),
            args.vararg,
            args.kwarg,
            args.kwonlyargs,
            args.defaults,
            args.kw_defaults,
            callback.returns is not None,
            any(arg.annotation is not None for arg in _source_arguments(callback)),
        )
    )


def _source_import_rebinding(item, local):
    if isinstance(item, ast.Name) and item.id == local:
        return isinstance(item.ctx, (ast.Store, ast.Del))
    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return item.name == local
    if isinstance(item, (ast.Import, ast.ImportFrom)):
        return any(
            (alias.asname or alias.name.split(".")[0]) == local for alias in item.names
        )
    return isinstance(item, (ast.Global, ast.Nonlocal)) and local in item.names


def _source_partial_binding(
    statement, function, methods, aliases, bindings, result, integrity
):
    if not _source_partial_shape(statement, aliases, bindings):
        return False
    name = statement.targets[0].id
    target_expr = statement.value.args[0]
    method_name = _source_self_method(target_expr)
    target = methods.get(method_name)
    if not method_name or not isinstance(
        target, (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        return False
    actuals = statement.value.args[1:]
    if not all(_source_safe_value(value, function, bindings) for value in actuals):
        return False
    try:
        probe = ast.Call(func=ast.Name(id=method_name), args=list(actuals), keywords=[])
        integrity.bind_source_call(
            probe, target, receiver=ast.Name(id="self"), apply_defaults=False
        )
    except (TypeError, ValueError):
        return False
    bound = {
        arg.id: bindings.get(arg.id) for arg in actuals if isinstance(arg, ast.Name)
    }
    bindings[name] = (target, tuple(actuals), bound)
    return True


def _source_callback_suite(
    statements, function, methods, aliases, bindings, result, depth, active, integrity
):
    for statement in statements:
        if isinstance(statement, ast.Pass) or _docstring(statement):
            continue
        if isinstance(statement, ast.If):
            if not _source_callback_if(
                statement,
                function,
                methods,
                aliases,
                bindings,
                result,
                depth,
                active,
                integrity,
            ):
                return False
            continue
        if isinstance(statement, ast.Assign):
            if not _source_partial_binding(
                statement, function, methods, aliases, bindings, result, integrity
            ):
                return False
            continue
        if not _source_callback_expression(
            statement,
            function,
            methods,
            aliases,
            bindings,
            result,
            depth,
            active,
            integrity,
        ):
            return False
    return True


def _source_profile_import_bound(node, local, profile):
    if profile.get("call_method") != "__call__":
        return False
    module = getattr(node, "_oracle_module", None)
    statement = _source_single_import(module, local, profile.get("symbol"))
    if statement is None:
        return False
    raw = _closed_star_import_source(module, statement)
    context = getattr(module, "_security_source_context", None)
    if not isinstance(raw, bytes) or not context:
        return False
    expected = context[0] / (statement.module + ".py")
    return expected.resolve() == Path(profile.get("source", "")).resolve() and sha256(
        raw
    ).hexdigest() == profile.get("source_sha256")


def _source_import_binding_closed(node, local):
    if not _source_test_import_closed(node, local):
        return False
    arguments = [*_source_arguments(node), *node.args.kwonlyargs]
    arguments.extend(arg for arg in (node.args.vararg, node.args.kwarg) if arg)
    if any(arg.arg == local for arg in arguments):
        return False
    for item in ast.walk(node):
        if _source_import_rebinding(item, local):
            return False
    return True


def _source_forwarded_bindings(actuals, caller, bindings):
    names = {arg.arg for arg in _source_arguments(caller)}
    return {
        parameter: bindings.get(value.id)
        if isinstance(value, ast.Name) and value.id in names
        else None
        for parameter, value in actuals.items()
    }


def _source_call_actuals_closed(call, function, bindings):
    return not call.keywords and all(
        _source_safe_value(value, function, bindings) for value in call.args
    )


def _source_virtual_dispatch_stmt(statement):
    return (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Await)
        and isinstance(statement.value.value, ast.Call)
        and _source_self_method(statement.value.value.func) == "dispatch_func"
    )


def _source_callback_instance(node, local, aliases, audit):
    constructors = [
        statement
        for statement in node.body
        if isinstance(statement, (ast.Assign, ast.AnnAssign))
        and _source_assignment_target(statement) is not None
        and isinstance(getattr(statement, "value", None), ast.Call)
        and isinstance(statement.value.func, ast.Name)
        and statement.value.func.id == local
    ]
    if (
        len(constructors) != 1
        or constructors[0].value.args
        or constructors[0].value.keywords
    ):
        return None
    name = _source_assignment_target(constructors[0])
    return (name, constructors[0]) if isinstance(name, str) else None


def _source_callback_test_shape(node, constructor, call, body_nodes):
    operations = [
        statement
        for statement in node.body
        if statement is not constructor
        and not isinstance(statement, ast.AsyncFunctionDef)
        and not _docstring(statement)
    ]
    if len(operations) != 1 or not isinstance(operations[0], ast.Expr):
        return False
    if constructor.end_lineno >= call.lineno:
        return False
    if node.body[-1] is not operations[0]:
        return False
    value = operations[0].value
    return (
        value is call or isinstance(value, ast.Await) and value.value is call
    ) and not any(isinstance(item, ast.Assert) for item in body_nodes)


def _source_callback_targets_closed(
    actuals, method, flow, node, aliases, audit, context
):
    callback_names = {
        item.arg: actuals.get(item.arg)
        for item in [*method.args.posonlyargs, *method.args.args][1:]
        if isinstance(actuals.get(item.arg), ast.Name)
    }
    definitions = {
        item.name: item for item in node.body if isinstance(item, ast.AsyncFunctionDef)
    }
    sites = flow.get("calls", {})
    if any(site.get("awaited") for values in sites.values() for site in values):
        return False
    hollow = False
    for parameter, actual in callback_names.items():
        calls = sites.get(parameter, ())
        callback = definitions.get(actual.id) if isinstance(actual, ast.Name) else None
        if not calls and callback is None:
            continue
        if callback is None or not _source_callback_target_closed(
            callback, calls, aliases, audit, context
        ):
            return False
        hollow = True
    return hollow


def _source_scope_item_target(target, name):
    return (
        isinstance(target, ast.Subscript)
        and isinstance(target.value, ast.Name)
        and target.value.id == name
        and isinstance(target.slice, ast.Constant)
        and isinstance(target.slice.value, str)
    )


def _source_callback_class_closed(node, methods, audit):
    names = {name for name in methods if not name.startswith("__")}
    names.update({"__call__", "__init__"})
    return (
        not node.bases
        and not node.keywords
        and not node.decorator_list
        and not getattr(node, "type_params", ())
        and _source_class_methods(node, names) is not None
        and audit._source_methods_are_stable(methods)
    )


def _source_method_signature_closed(function):
    args = function.args
    return (
        not function.decorator_list
        and not getattr(function, "type_params", ())
        and not args.vararg
        and not args.kwarg
        and not args.kwonlyargs
        and _source_formals_unique(function)
        and not function.returns
        and all(arg.annotation is None for arg in _source_arguments(function))
        and _source_method_defaults_closed(args)
    )


def _source_virtual_order_closed(
    node, subclass, constructor, call_statement, call, instance
):
    return (
        _source_test_definitions_closed(node)
        and isinstance(call.func, ast.Name)
        and call.func.id == instance
        and not call.keywords
        and subclass.end_lineno < constructor.lineno
        and constructor.end_lineno < call_statement.lineno
        and node.body[-1] is call_statement
    )


def _source_virtual_constructors(node, class_name):
    rows = []
    for statement in node.body:
        value = getattr(statement, "value", None)
        target = (
            _source_assignment_target(statement)
            if isinstance(statement, (ast.Assign, ast.AnnAssign))
            else None
        )
        if (
            target
            and isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name)
            and value.func.id == class_name
        ):
            rows.append((statement, target, value))
    return rows


def _source_partial_shape(statement, aliases, bindings):
    return not (
        len(statement.targets) != 1
        or not isinstance(statement.targets[0], ast.Name)
        or not isinstance(statement.value, ast.Call)
        or not isinstance(statement.value.func, ast.Name)
        or statement.value.func.id in bindings
        or aliases.get(statement.value.func.id) != "functools.partial"
        or len(statement.value.args) < 1
        or statement.value.keywords
    )


def _source_class_methods(node, allowed):
    functions = [
        item
        for item in node.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    names = [item.name for item in functions]
    if len(names) != len(set(names)) or set(names) - allowed:
        return None
    if not all(_inert_definition(item) for item in functions):
        return None
    if not all(
        isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Pass))
        or _docstring(item)
        for item in node.body
    ):
        return None
    return {item.name: item for item in functions}


def _source_assignment_target(statement):
    targets = (
        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    )
    return (
        targets[0].id
        if len(targets) == 1 and isinstance(targets[0], ast.Name)
        else None
    )


def _source_test_import_closed(node, local):
    module = getattr(node, "_oracle_module", None)
    if not isinstance(module, ast.Module) or not _module_namespace_access_closed(
        module
    ):
        return False
    definitions = []
    providers = []
    for statement in module.body:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            definitions.append(statement)
        elif isinstance(statement, ast.ImportFrom):
            providers.extend(_source_plain_import_names(statement))
        elif not _docstring(statement) and not isinstance(statement, ast.Pass):
            return False
    return definitions == [node] and providers == [local]


def _source_literal_string_mapping(value):
    closed, result = _inert_literal(value, {})
    if not closed or not isinstance(result, dict):
        return None
    return result if all(isinstance(key, str) for key in result) else None


def _source_virtual_call_binds(call, target, caller, audit):
    try:
        audit.integrity.bind_source_call(
            call, target, receiver=ast.Name(id="instance"), apply_defaults=False
        )
    except (TypeError, ValueError):
        return False
    caller_names = {item.arg for item in _source_arguments(caller)}
    return not call.keywords and all(
        _inert_literal(value, {})[0]
        or isinstance(value, ast.Name)
        and value.id in caller_names
        for value in call.args
    )


def _source_profile_identity_closed(tree, raw, snapshot_fingerprint, profile):
    from .import_context_audit_base import structural_ast_fingerprint

    digest = structural_ast_fingerprint(tree)
    return (
        isinstance(raw, bytes)
        and sha256(raw).hexdigest() == profile.get("source_sha256")
        and digest == profile.get("source_ast_sha256")
        and digest == snapshot_fingerprint
    )


def _source_virtual_test_flow(
    node, subclass, overrides, profile, tree, methods, aliases, audit
):
    init, invoke = methods.get("__init__"), methods.get("__call__")
    if not _source_virtual_base_closed(tree, profile, methods, init, invoke, audit):
        return False
    if "__init__" in overrides:
        return False
    call_method = overrides.get("__call__", invoke)
    case = _source_virtual_test_case(node, subclass, init, audit)
    if case is None:
        return False
    constructor_row, instance, call_statement, call = case
    if not _source_virtual_call_binding(call, call_method, instance, audit):
        return False
    return _source_virtual_call_is_hollow(
        invoke, overrides, call_method, call_statement, call, instance, node, audit
    )


def _source_virtual_dead_dispatch(invoke):
    statements = [item for item in invoke.body if not _docstring(item)]
    if len(statements) != 1 or not isinstance(statements[0], ast.If):
        return False
    closed, selected = _inert_literal(statements[0].test, {})
    return closed and not selected and not statements[0].orelse


def _source_virtual_class_closed(node, audit):
    methods = _source_class_methods(node, {"dispatch", "__call__"})
    return (
        not node.decorator_list
        and not node.keywords
        and not getattr(node, "type_params", ())
        and methods is not None
        and all(isinstance(item, ast.AsyncFunctionDef) for item in methods.values())
        and _source_virtual_signatures_closed(methods)
        and audit._source_methods_are_stable(methods)
    )


def _source_class_creation_shape(statement):
    return isinstance(statement, ast.ClassDef) and not any(
        (
            statement.bases,
            statement.keywords,
            statement.decorator_list,
            getattr(statement, "type_params", ()),
        )
    )


def _source_method_reference_closed(call, target):
    if not isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    if isinstance(call.func, ast.Attribute):
        return _source_self_method(call.func) == target.name
    return isinstance(call.func, ast.Name) and call.func.id == target.name


def _source_callback_call(
    call,
    awaited,
    function,
    methods,
    aliases,
    bindings,
    result,
    depth,
    active,
    integrity,
):
    if not _source_call_actuals_closed(call, function, bindings):
        return False
    partial = bindings.get(call.func.id) if isinstance(call.func, ast.Name) else None
    if isinstance(partial, tuple):
        target, prefix, captured = partial
        if call.args or not isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        probe = ast.Call(
            func=ast.Name(id=target.name),
            args=list(prefix) + list(call.args),
            keywords=[],
        )
        return _source_method_completion(
            probe,
            awaited,
            target,
            function,
            methods,
            aliases,
            captured,
            result,
            depth,
            active,
            integrity,
        )
    if isinstance(call.func, ast.Name) and call.func.id in {
        arg.arg for arg in _source_arguments(function)
    }:
        root = bindings.get(call.func.id)
        if root is None:
            return False
        result["calls"].setdefault(root, []).append(
            {"positional": len(call.args), "keywords": (), "awaited": awaited}
        )
        return True
    method_name = _source_self_method(call.func)
    target = methods.get(method_name) if method_name else None
    return _source_method_completion(
        call,
        awaited,
        target,
        function,
        methods,
        aliases,
        bindings,
        result,
        depth,
        active,
        integrity,
    )


def _source_virtual_call_binding(call, call_method, instance, audit):
    if not isinstance(call_method, ast.AsyncFunctionDef):
        return False
    try:
        audit.integrity.bind_source_call(
            call, call_method, receiver=ast.Name(id=instance), apply_defaults=False
        )
    except (TypeError, ValueError):
        return False
    return True


def _source_virtual_dispatched_without_await(invoke, overrides, audit):
    call = _source_virtual_dispatch_call(invoke)
    target = overrides.get("dispatch")
    return (
        isinstance(call, ast.Call)
        and not isinstance(invoke.body[0].value, ast.Await)
        and _source_self_method(call.func) == "dispatch_func"
        and isinstance(target, ast.AsyncFunctionDef)
        and _source_virtual_signatures_closed({"dispatch": target})
        and _source_virtual_call_binds(call, target, invoke, audit)
    )


def _source_arguments(function):
    return [*function.args.posonlyargs, *function.args.args]


def _source_safe_value(value, function, bindings):
    if isinstance(value, ast.Name):
        return value.id in bindings or value.id in {
            arg.arg for arg in _source_arguments(function)
        }
    return _inert_literal(value, {})[0]


def _source_virtual_hollow_test(
    node, local, profile, tree, base_methods, aliases, audit
):
    classes = [
        item
        for item in node.body
        if isinstance(item, ast.ClassDef)
        and len(item.bases) == 1
        and isinstance(item.bases[0], ast.Name)
        and item.bases[0].id == local
    ]
    if len(classes) != 1 or not _source_virtual_class_closed(classes[0], audit):
        return False
    subclass = classes[0]
    overrides = {
        item.name: item
        for item in subclass.body
        if isinstance(item, ast.AsyncFunctionDef)
    }
    if len(overrides) != sum(
        isinstance(item, ast.AsyncFunctionDef) for item in subclass.body
    ):
        return False
    return _source_virtual_test_flow(
        node, subclass, overrides, profile, tree, base_methods, aliases, audit
    )


def _source_callback_test(node, local, flow, method, aliases, audit, context):
    if (
        not isinstance(flow, dict)
        or not flow.get("closed")
        or not isinstance(method, ast.AsyncFunctionDef)
        or not _source_formals_unique(method)
    ):
        return False
    instance = _source_callback_instance(node, local, aliases, audit)
    if instance is None:
        return False
    name, constructor = instance
    call = _source_callback_invocation(node, name, constructor, aliases, audit)
    if call is None:
        return False
    try:
        actuals = audit.integrity.bind_source_call(
            call, method, receiver=ast.Name(id=name), apply_defaults=False
        )
    except (TypeError, ValueError):
        return False
    return _source_callback_targets_closed(
        actuals, method, flow, node, aliases, audit, context
    )


def _source_callback_invocation(node, name, constructor, aliases, audit):
    if any(
        item.name == name
        for item in node.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        return None
    body_nodes = audit._test_oracle_body_nodes(node, aliases)
    calls = [
        call
        for call in body_nodes
        if isinstance(call, ast.Call) and audit._name(call.func) == name
    ]
    if (
        len(calls) != 1
        or not _source_callback_test_shape(node, constructor, calls[0], body_nodes)
        or not _source_test_definitions_closed(node)
        or not _source_test_call_values_closed(calls[0], node)
        or audit._name_rebound(body_nodes, name, constructor.lineno, calls[0].lineno)
    ):
        return None
    return calls[0]


def _source_virtual_guard_mismatch(node, call_statement, value, guard):
    mapping = _source_virtual_scope_mapping(node, call_statement, value)
    if mapping is None:
        return False
    return mapping.get(guard["key"]) != guard["value"]


def _source_callback_method_flow(method, methods, aliases):
    if isinstance(method, ast.AsyncFunctionDef) and "__init__" not in methods:
        return source_callback_flow_summary(method, methods, aliases)
    return None


def _source_init_completion_closed(init, methods):
    parameters = _source_arguments(init)
    if not parameters or parameters[0].arg != "self":
        return False
    names = {item.arg for item in parameters[1:]}
    fields = set()
    for statement in init.body:
        if isinstance(statement, ast.Pass) or _docstring(statement):
            continue
        if not _source_init_assignment_closed(statement, names, fields, methods):
            return False
    return True


def _source_virtual_test_shape(
    node, subclass, constructor, call_statement, call, instance
):
    if not _source_virtual_order_closed(
        node, subclass, constructor, call_statement, call, instance
    ):
        return False
    scope_names = {item.id for item in call.args if isinstance(item, ast.Name)}
    bound_scopes = set()
    for statement in node.body:
        if statement is call_statement:
            return _source_virtual_call_values_closed(call, bound_scopes)
        if statement in (subclass, constructor) or _docstring(statement):
            continue
        if isinstance(statement, ast.AsyncFunctionDef):
            continue
        if not _source_virtual_scope_assignment(statement, scope_names, bound_scopes):
            return False
    return False


def source_callback_flow_summary(function, methods, aliases, depth=0, active=()):
    """Summarize a closed source callback flow without executing source methods."""
    integrity = _late_module("review_integrity")

    if (
        depth >= 4
        or id(function) in active
        or not _source_method_signature_closed(function)
    ):
        return None
    lexical_names = _local_bindings(function)
    aliases = {
        name: value for name, value in aliases.items() if name not in lexical_names
    }
    parameters = {arg.arg: arg.arg for arg in _source_arguments(function)}
    result = {"closed": False, "calls": {}}
    if _source_callback_suite(
        function.body,
        function,
        methods,
        aliases,
        parameters,
        result,
        depth,
        (*active, id(function)),
        integrity,
    ):
        result["closed"] = True
        return result
    return None


def _source_init_value_closed(value, parameters, methods):
    if isinstance(value, ast.Name):
        return value.id in parameters
    if not isinstance(value, ast.IfExp):
        return _inert_literal(value, {})[0]
    test = value.test
    if not _source_none_guard(test, parameters):
        return False
    return (
        isinstance(value.orelse, ast.Name)
        and value.orelse.id == test.left.id
        and _source_self_method(value.body) in methods
    )


def _source_callback_expression(
    statement, function, methods, aliases, bindings, result, depth, active, integrity
):
    if not isinstance(statement, ast.Expr):
        return False
    expression = statement.value
    awaited = isinstance(expression, ast.Await)
    call = expression.value if awaited else expression
    return isinstance(call, ast.Call) and _source_callback_call(
        call,
        awaited,
        function,
        methods,
        aliases,
        bindings,
        result,
        depth,
        active,
        integrity,
    )


def _source_test_definitions_closed(node):
    definitions = [
        item
        for item in node.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    names = [item.name for item in definitions]
    return (
        _inert_definition(node)
        and len(names) == len(set(names))
        and all(_inert_definition(item) for item in definitions)
    )


def _source_virtual_signatures_closed(methods):
    for name, method in methods.items():
        if (
            not _inert_definition(method)
            or not _source_formals_unique(method)
            or method.args.vararg
            or method.args.kwarg
            or method.args.kwonlyargs
        ):
            return False
    return True


def _source_plain_import_names(statement):
    if statement.level or statement.module is None:
        return [None]
    return [
        None if alias.name == "*" else alias.asname or alias.name
        for alias in statement.names
    ]


def _source_virtual_scope_binding(value, name, bound_scopes):
    closed, mapping = _inert_literal(value, {})
    if not closed or not isinstance(mapping, dict) or name in bound_scopes:
        return False
    if any(not isinstance(key, str) for key in mapping):
        return False
    bound_scopes.add(name)
    return True


def _source_virtual_dispatch_call(invoke):
    statements = [item for item in invoke.body if not _docstring(item)]
    if len(statements) != 1 or not isinstance(statements[0], ast.Expr):
        return None
    value = statements[0].value
    call = value.value if isinstance(value, ast.Await) else value
    return call if isinstance(call, ast.Call) else None


def _source_name_rebound(node, name, start, end, audit):
    return audit._name_rebound(
        audit._test_oracle_body_nodes(node, {}), name, start, end
    )


def _source_virtual_scope_assignment(statement, scope_names, bound_scopes):
    if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
        return False
    target = statement.targets[0]
    if isinstance(target, ast.Name) and target.id in scope_names:
        return _source_virtual_scope_binding(statement.value, target.id, bound_scopes)
    return _source_virtual_scope_item_write(
        statement, target, scope_names, bound_scopes
    )


def _source_formals_unique(function):
    args = function.args
    names = [item.arg for item in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    names.extend(item.arg for item in (args.vararg, args.kwarg) if item is not None)
    return len(names) == len(set(names))


def _source_default_closed(value):
    return _inert_literal(value, {})[0]


def _source_virtual_weak_assertion(invoke, overrides, audit):
    call = _source_virtual_dispatch_call(invoke)
    target = overrides.get("dispatch")
    return (
        isinstance(call, ast.Call)
        and isinstance(invoke.body[0].value, ast.Await)
        and _source_self_method(call.func) == "dispatch_func"
        and isinstance(target, ast.AsyncFunctionDef)
        and len(target.body) == 1
        and isinstance(target.body[0], ast.Assert)
        and isinstance(target.body[0].test, ast.Constant)
        and target.body[0].test.value is True
        and _source_virtual_call_binds(call, target, invoke, audit)
    )


def _source_virtual_constructor_bound(constructor, init, instance, audit):
    statement, _, call = constructor
    try:
        bound = audit.integrity.bind_source_call(
            call, init, receiver=ast.Name(id=instance), apply_defaults=True
        )
    except (TypeError, ValueError):
        return False
    return (
        all(
            name == "self" or _inert_literal(value, {})[0]
            for name, value in bound.items()
        )
        and isinstance(bound.get("dispatch"), ast.Constant)
        and bound["dispatch"].value is None
    )


def _source_method_defaults_closed(args):
    return all(_source_default_closed(value) for value in args.defaults) and all(
        value is None or _source_default_closed(value) for value in args.kw_defaults
    )


def _source_virtual_empty_body(method):
    return all(isinstance(item, ast.Pass) or _docstring(item) for item in method.body)


def _source_single_import(module, local, symbol):
    if not isinstance(module, ast.Module):
        return None
    for statement in module.body:
        if not isinstance(statement, ast.ImportFrom) or len(statement.names) != 1:
            continue
        (alias,) = statement.names
        if alias.name == symbol and (alias.asname or alias.name) == local:
            return statement
    return None


def _source_virtual_call_values_closed(call, bound_scopes):
    return all(
        _inert_literal(value, {})[0]
        or isinstance(value, ast.Name)
        and value.id in bound_scopes
        for value in call.args
    )


def _source_callback_target_closed(callback, sites, aliases, audit, context):
    if not _source_callback_signature_closed(callback):
        return False
    if not audit._strong_local_assertion(
        callback, aliases, set(context.get("helpers", ()))
    ):
        return False
    from . import review_integrity_audit_base as integrity

    try:
        for site in sites:
            probe = ast.Call(
                func=ast.Name(id=callback.name),
                args=[ast.Constant(value=None)] * site["positional"],
                keywords=[
                    ast.keyword(arg=name, value=ast.Constant(value=None))
                    for name in site["keywords"]
                ],
            )
            integrity.bind_source_call(probe, callback, apply_defaults=False)
    except (KeyError, TypeError, ValueError):
        return False
    return True


def _source_virtual_scope_item_write(statement, target, scope_names, bound_scopes):
    return (
        isinstance(target, ast.Subscript)
        and isinstance(target.value, ast.Name)
        and target.value.id in scope_names
        and target.value.id in bound_scopes
        and isinstance(target.slice, ast.Constant)
        and isinstance(target.slice.value, str)
        and _inert_literal(statement.value, {})[0]
    )


def _source_virtual_test_calls(node):
    return [
        (
            statement,
            statement.value.value
            if isinstance(statement.value, ast.Await)
            else statement.value,
        )
        for statement in node.body
        if isinstance(statement, ast.Expr)
        and isinstance(statement.value, (ast.Call, ast.Await))
        and isinstance(
            statement.value.value
            if isinstance(statement.value, ast.Await)
            else statement.value,
            ast.Call,
        )
        and isinstance(
            (
                statement.value.value
                if isinstance(statement.value, ast.Await)
                else statement.value
            ).func,
            ast.Name,
        )
    ]


def _source_virtual_return_branch(branch):
    if not isinstance(branch, ast.If) or branch.orelse or len(branch.body) != 1:
        return False
    return isinstance(branch.body[0], ast.Return) and branch.body[0].value is None


def _source_virtual_base_structure(tree, profile, methods):
    declarations = [
        item
        for item in tree.body
        if isinstance(item, ast.ClassDef) and item.name == profile.get("symbol")
    ]
    if len(declarations) != 1:
        return False
    declaration = declarations[0]
    source_methods = _source_class_methods(
        declaration, {"__init__", "__call__", "dispatch"}
    )
    if (
        declaration.bases
        or declaration.decorator_list
        or declaration.keywords
        or getattr(declaration, "type_params", ())
        or source_methods is None
        or set(methods) - {"__init__", "__call__", "dispatch"}
    ):
        return False
    return True


def _source_virtual_guard_returns(
    invoke, call_statement, call, call_method, instance, node, audit
):
    guards = audit.integrity._virtual_scope_guards(invoke)
    if not guards or len(invoke.body) != 2:
        return False
    branch, dispatch = invoke.body
    if not _source_virtual_return_branch(branch) or not _source_virtual_dispatch_stmt(
        dispatch
    ):
        return False
    try:
        bound = audit.integrity.bind_source_call(
            call, call_method, receiver=ast.Name(id=instance), apply_defaults=False
        )
    except (TypeError, ValueError):
        return False
    return any(
        _source_virtual_guard_mismatch(
            node, call_statement, bound.get(guard["parameter"]), guard
        )
        for guard in guards
    )


def _source_module_statement_names(statement):
    if isinstance(statement, ast.ImportFrom):
        if statement.level or statement.module != "functools":
            return None
        if any(alias.name != "partial" for alias in statement.names):
            return None
        return {alias.asname or alias.name for alias in statement.names}
    if not _source_class_creation_shape(statement):
        return None
    methods = {
        item.name
        for item in statement.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    if _source_class_methods(statement, methods) is None:
        return None
    return {statement.name}


def _source_callback_profile_hollow(node, local, profile, aliases, audit, context):
    if not _source_profile_import_bound(node, local, profile):
        return False
    tree = _source_profile_tree(profile, context)
    if (
        tree is None
        or not _source_module_creation_closed(
            tree, getattr(node, "_oracle_module", None)
        )
        or not _source_import_binding_closed(node, local)
    ):
        return False
    classes = [
        item
        for item in tree.body
        if isinstance(item, ast.ClassDef) and item.name == profile.get("symbol")
    ]
    if len(classes) != 1:
        return False
    methods = audit._inherited_source_methods(classes[0], tree)
    if not _source_callback_class_closed(classes[0], methods, audit):
        return False
    method = methods.get("__call__")
    source_aliases = audit._module_security_aliases(tree)
    flow = _source_callback_method_flow(method, methods, source_aliases)
    return _source_callback_test(
        node, local, flow, method, aliases, audit, context
    ) or (
        _source_virtual_hollow_test(node, local, profile, tree, methods, aliases, audit)
    )


def _source_virtual_scope_mapping(node, call_statement, value):
    if isinstance(value, ast.Dict):
        return _source_literal_string_mapping(value)
    if not isinstance(value, ast.Name):
        return None
    mapping = None
    for statement in node.body:
        if statement is call_statement:
            break
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
            continue
        valid, mapping = _source_scope_mapping_assignment(statement, value.id, mapping)
        if not valid:
            return None
    return mapping


def _source_init_assignment_closed(statement, parameters, fields, methods):
    if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
        return False
    target = statement.targets[0]
    if not _source_self_method(target):
        return False
    name = target.attr
    if name.startswith("_") or name in fields or name in methods:
        return False
    if not _source_init_value_closed(statement.value, parameters, methods):
        return False
    fields.add(name)
    return True


def imported_testcase_subclasses(tree, imports, snapshots, testcase_info) -> set[str]:
    """Return local classes deriving from a ``unittest.TestCase`` class that another scanned module defines.

    ``testcase_info(module)`` returns ``(classes, base_names, testcase_classes)``.
    """
    classes, base_names, testcase_classes = testcase_info(tree)
    cases: dict = {}

    def imported_testcase(base_name: str) -> bool:
        reference = imports.get(base_name) or imports.get(base_name.rsplit(".", 1)[-1])
        target = snapshots.get(reference[0]) if reference and reference[1] else None
        if target is None:
            return False
        if reference[0] not in cases:
            cases[reference[0]] = testcase_info(target)[2]
        return reference[1] in cases[reference[0]]

    derived: set[str] = set()
    changed = True
    while changed:
        changed = False
        for name in classes:
            if name in testcase_classes or name in derived:
                continue
            if any(
                base in derived or imported_testcase(base)
                for base in base_names.get(name, ())
            ):
                derived.add(name)
                changed = True
    return derived


def uninvoked_click_callback(test, aliases, helper_names):
    """Apply the callback check only to source-closed Click command callbacks with meaningful assertions and no provider escape."""
    audits = _late_module("review_audits")

    def eligible(callback):
        return callbacks._default_click_command(
            callback, aliases, audits
        ) and audits._meaningful_local_assertion(
            callback,
            audits._scope_security_aliases(aliases, callback),
            helper_names,
        )

    eligible_ids = {
        id(child)
        for child in test.body
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
        and eligible(child)
    }
    if not eligible_ids:
        return None
    module = getattr(test, "_oracle_module", None)
    if module is None or ri._click_provider_escapes(module, aliases):
        return None
    return callbacks.uninvoked_callback_reason(
        test,
        lambda callback: id(callback) in eligible_ids,
        lambda callback: id(callback) in eligible_ids,
    )
