"""Lower-layer helpers re-exported by :mod:`factoryline.review_audits`."""

from __future__ import annotations

import ast
from .import_context_audit_base import (
    _FUNCTION_NODES,
    _bound_names as _bound_names,
    provider_imports,
)
from .security_effect_audit import _iter_ast_nodes as _iter_ast_nodes
import operator
from pathlib import Path
from typing import Any
from .atomic_review_audit import ReviewAuditError as ReviewAuditError
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import json
import re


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
        if isinstance(current, skip):
            continue
        ndict = current.__dict__
        for field in reversed(current._fields):
            val = ndict.get(field)
            if type(val) is list_cls:
                for child in reversed(val):
                    if isinstance(child, ast_cls):
                        append(child)
            elif isinstance(val, ast_cls):
                append(val)


def _call_name(node: ast.Call) -> str:
    return _name(node.func)


def _security_aliases(nodes: list[ast.AST]) -> dict[str, str]:
    """Resolve common import aliases before applying security rules."""
    aliases: dict[str, str] = {}
    for node in provider_imports(nodes):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
                else:
                    name = item.name.split(".")[0]
                    aliases[name] = name
        elif isinstance(node, ast.ImportFrom):
            for item in node.names:
                if item.name == "*":
                    continue
                module = node.module or item.name
                aliases[item.asname or item.name] = (
                    f"{module}.{item.name}" if node.module else item.name
                )
    return aliases


def _module_security_aliases(tree: ast.Module) -> dict[str, str]:
    """Resolve only imports in module scope for test-oracle attribution."""
    return _security_aliases(
        [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    )


def _scope_body(node: ast.AST) -> list[ast.stmt] | None:
    if isinstance(node, ast.Module):
        return node.body
    if isinstance(node, _FUNCTION_NODES):
        return node.body
    return None


def _scope_parameters(node: ast.AST) -> set[str]:
    if not isinstance(node, _FUNCTION_NODES):
        return set()
    arguments = node.args
    names = {
        argument.arg
        for argument in (
            *arguments.posonlyargs,
            *arguments.args,
            *arguments.kwonlyargs,
        )
    }
    for argument in (arguments.vararg, arguments.kwarg):
        if argument:
            names.add(argument.arg)
    return names


def _normalized_call_name(node: ast.Call, aliases: dict[str, str]) -> str:
    name = _call_name(node)
    if not name:
        return name
    head, *tail = name.split(".")
    return ".".join([aliases.get(head, head), *tail])


def _scope_security_aliases(aliases: dict[str, str], node: ast.AST) -> dict[str, str]:
    """Resolve import aliases in source order within one lexical scope."""
    resolved = dict(aliases)
    body = _scope_body(node)
    if body is None:
        return resolved
    for name in _scope_parameters(node):
        resolved.pop(name, None)

    for statement in body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            if any(item.name == "*" for item in statement.names):
                resolved.clear()
                continue
            imported = _security_aliases([statement])
            for name in _bound_names(statement):
                resolved.pop(name, None)
                if name in imported:
                    resolved[name] = imported[name]
            continue
        # Bindings in branches, exception handlers, and pattern matches are
        # conservatively invalidated; only unconditional direct imports restore
        # a recognized alias later in the scope.
        bound = _bound_names(statement)
        if "*" in bound:
            resolved.clear()
            continue
        for name in bound:
            resolved.pop(name, None)
    return resolved


def _test_oracle_body_nodes(node: ast.AST, aliases: dict[str, str]) -> list[ast.AST]:
    """Return test-body nodes without calls shadowed by comprehension targets."""
    layout = getattr(node, "_oracle_layout", None)
    if layout is None:
        nodes = [child for statement in node.body for child in _body_nodes(statement)]
        parents = _oracle_ancestor_map(node.body, node)
        if hasattr(node, "_oracle_layout"):
            node._oracle_layout = (nodes, parents)
    else:
        nodes, parents = layout
    for child in nodes:
        ancestors = parents.get(id(child), ())
        child._oracle_ancestors = ancestors
        child._oracle_parent = ancestors[-1][0] if ancestors else None
        child._oracle_scope = node
    shadowed_calls: set[int] = set()
    for child in nodes:
        if not isinstance(
            child, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
        ):
            continue
        targets = {
            target.id
            for generator in child.generators
            for target in _iter_ast_nodes(generator.target)
            if isinstance(target, ast.Name)
            and isinstance(target.ctx, (ast.Store, ast.Del))
        }.intersection(aliases)
        if not targets:
            continue
        shadowed_calls.update(
            id(call)
            for call in _iter_ast_nodes(child)
            if isinstance(call, ast.Call)
            and _call_name(call).split(".", 1)[0] in targets
        )
    return [
        child
        for child in nodes
        if not isinstance(child, ast.Call) or id(child) not in shadowed_calls
    ]


def _oracle_ancestor_map(
    body: list[ast.stmt], scope: ast.AST | None = None
) -> dict[int, tuple]:
    parents = {}
    for statement in body:
        ancestors = ((scope, statement),) if scope is not None else ()
        parents[id(statement)] = ancestors
        pending = [(statement, ancestors)]
        while pending:
            parent, ancestors = pending.pop()
            for child in ast.iter_child_nodes(parent):
                parents[id(child)] = (*ancestors, (parent, child))
                pending.append((child, parents[id(child)]))
    return parents


def _resolved_ast_name(node: ast.AST | None, aliases: dict[str, str]) -> str:
    name = _name(node) if node is not None else ""
    head, *tail = name.split(".")
    return ".".join([aliases.get(head, head), *tail])


def _catches_assertion_error(
    handler: ast.ExceptHandler, aliases: dict[str, str]
) -> bool:
    if handler.type is None or _exception_type_catches_assertion(
        handler.type, handler, aliases
    ):
        return not (_handler_reraises(handler))
    return False


def _exception_type_catches_assertion(
    exception_type: ast.AST, handler: ast.ExceptHandler, aliases: dict[str, str]
) -> bool:
    if isinstance(exception_type, ast.Tuple):
        return any(
            _exception_type_catches_assertion(item, handler, aliases)
            for item in exception_type.elts
        )
    name = _resolved_ast_name(exception_type, aliases)
    return name in {
        "AssertionError",
        "builtins.AssertionError",
        "Exception",
        "builtins.Exception",
        "BaseException",
        "builtins.BaseException",
    }


def _handler_reraises(handler: ast.ExceptHandler) -> bool:
    if any(
        isinstance(child, ast.Return)
        for stmt in handler.body
        for child in _body_nodes(stmt)
    ):
        return False
    if not handler.body or not isinstance(handler.body[-1], ast.Raise):
        return False
    raised = handler.body[-1].exc
    return raised is None or (
        isinstance(raised, ast.Name) and raised.id == handler.name
    )


def _catches_oracle_failure(
    handler: ast.ExceptHandler, node: ast.AST, aliases: dict
) -> bool:
    if (
        not isinstance(node, ast.Call)
        or _normalized_call_name(node, aliases) != "pytest.fail"
    ):
        return _catches_assertion_error(handler, aliases)
    if _handler_reraises(handler):
        return False
    return handler.type is None or _catches_pytest_failure(handler.type, aliases)


def _catches_pytest_failure(exception: ast.AST, aliases: dict) -> bool:
    if isinstance(exception, ast.Tuple):
        return any(_catches_pytest_failure(item, aliases) for item in exception.elts)
    return _resolved_ast_name(exception, aliases) in {
        "BaseException",
        "builtins.BaseException",
        "pytest.fail.Exception",
        "_pytest.outcomes.Failed",
    }


def _effective_assertion(node: ast.AST, aliases: dict[str, str]) -> bool:
    """Assertions in a try suite count only when AssertionError is not swallowed."""
    ancestors = getattr(node, "_oracle_ancestors", ())
    for parent, child in ancestors:
        if _preceded_by_termination(parent, child):
            return False
        if _unreachable_constant_branch(parent, child):
            return False
        try_nodes = (ast.Try, getattr(ast, "TryStar", ast.Try))
        if isinstance(parent, try_nodes) and child in parent.body:
            if any(
                _catches_oracle_failure(handler, node, aliases)
                for handler in parent.handlers
            ):
                return False
            if any(_finally_suppresses_exception(stmt) for stmt in parent.finalbody):
                return False
        if isinstance(parent, ast.With) and child in parent.body:
            if any(
                _suppresses_assertion(item.context_expr, aliases, node)
                for item in parent.items
            ):
                return False
    return True


def _unreachable_constant_branch(parent: ast.AST, child: ast.AST) -> bool:
    if isinstance(parent, (ast.If, ast.IfExp)) and isinstance(
        parent.test, ast.Constant
    ):
        branch = {False: parent.body, True: parent.orelse}.get(parent.test.value, ())
        return child is branch if isinstance(parent, ast.IfExp) else child in branch
    if isinstance(parent, (ast.For, ast.While)) and child in parent.body:
        expression = parent.iter if isinstance(parent, ast.For) else parent.test
        value = _constant_value(expression)
        if isinstance(parent, ast.While):
            return value is not _UNKNOWN_CONSTANT and not bool(value)
        return isinstance(value, (str, bytes, tuple, list, dict, set)) and not value
    return _constant_short_circuit(parent, child)


def _constant_short_circuit(parent: ast.AST, child: ast.AST) -> bool:
    if isinstance(parent, ast.BoolOp) and child in parent.values:
        index = parent.values.index(child)
        for preceding in parent.values[:index]:
            if not isinstance(preceding, ast.Constant):
                continue
            if bool(preceding.value) == isinstance(parent.op, ast.Or):
                return True
    return False


def _preceded_by_termination(parent: ast.AST, child: ast.AST) -> bool:
    """Reject an assertion that follows an unconditional terminal statement."""
    for attribute in ("body", "orelse", "finalbody"):
        body = getattr(parent, attribute, None)
        if not isinstance(body, list) or child not in body:
            continue
        index = body.index(child)
        return any(
            isinstance(item, (ast.Return, ast.Raise, ast.Break, ast.Continue))
            for item in body[:index]
        )
    for handler in getattr(parent, "handlers", ()):
        if child not in handler.body:
            continue
        index = handler.body.index(child)
        return any(
            isinstance(item, (ast.Return, ast.Raise, ast.Break, ast.Continue))
            for item in handler.body[:index]
        )
    return False


def _finally_suppresses_exception(node: ast.AST) -> bool:
    return any(
        isinstance(child, (ast.Return, ast.Break, ast.Continue))
        for child in _body_nodes(node)
    )


def _suppresses_assertion(
    node: ast.AST, aliases: dict[str, str], oracle: ast.AST | None = None
) -> bool:
    if (
        isinstance(oracle, ast.Call)
        and _normalized_call_name(oracle, aliases) == "pytest.fail"
    ):
        return (
            isinstance(node, ast.Call)
            and _resolved_ast_name(node.func, aliases) == "contextlib.suppress"
            and any(
                _catches_pytest_failure(argument, aliases) for argument in node.args
            )
        )
    return (
        isinstance(node, ast.Call)
        and _resolved_ast_name(node.func, aliases) == "contextlib.suppress"
        and any(
            _resolved_ast_name(argument, aliases)
            in {
                "AssertionError",
                "builtins.AssertionError",
                "Exception",
                "builtins.Exception",
                "BaseException",
                "builtins.BaseException",
            }
            for argument in node.args
        )
    )


def _assertion_nodes(node: ast.AST, aliases: dict[str, str]) -> list[ast.AST]:
    """Collect explicit assertions, raises, and effective warnings-as-errors checks."""
    from .context_efficiency_audit_base import _expected_exception_else_failure

    nodes = _test_oracle_body_nodes(node, aliases)
    return [
        child
        for child in nodes
        if isinstance(child, ast.Assert)
        and _effective_assertion(child, aliases)
        or isinstance(child, ast.Raise)
        and _effective_assertion(child, aliases)
        and isinstance(child.exc, (ast.Call, ast.Name))
        and (
            _name(child.exc.func if isinstance(child.exc, ast.Call) else child.exc)
            in {"AssertionError", "builtins.AssertionError"}
            or _expected_exception_else_failure(child, aliases)
        )
        or _warnings_as_errors(child, aliases)
    ]


def _warnings_as_errors(node: ast.AST, aliases: dict[str, str]) -> bool:
    if not isinstance(node, ast.With) or not _effective_warning_context(node, aliases):
        return False
    if not any(
        isinstance(item.context_expr, ast.Call)
        and _normalized_call_name(item.context_expr, aliases)
        == "warnings.catch_warnings"
        for item in node.items
    ):
        return False
    mode = None
    swallowed_warning = False
    for statement in node.body:
        if (
            mode == "error"
            and not swallowed_warning
            and isinstance(statement, ast.ClassDef)
            and (statement.bases or statement.keywords or statement.decorator_list)
            and _effective_assertion(statement, aliases)
        ):
            # Class construction executes bases, the class suite and metaclass.
            return True
        if _try_swallows_warning(statement, aliases):
            swallowed_warning = True
            continue
        calls = (
            [statement.value]
            if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
            else []
        )
        for call in calls:
            is_filter, filter_mode = _warning_filter_mode(call, aliases)
            if is_filter:
                mode = filter_mode
                continue
            if _normalized_call_name(call, aliases) == "warnings.resetwarnings":
                mode = None
                swallowed_warning = False
                continue
            if mode == "error" and (
                not swallowed_warning
                or _normalized_call_name(call, aliases) == "warnings.warn"
            ):
                return True
    return False


def _effective_warning_context(node: ast.AST, aliases: dict[str, str]) -> bool:
    if not _effective_assertion(node, aliases):
        return False
    try_nodes = (ast.Try, getattr(ast, "TryStar", ast.Try))
    for parent, child in getattr(node, "_oracle_ancestors", ()):
        if isinstance(parent, try_nodes) and child in parent.body:
            if any(
                _handler_catches_warning(handler, aliases)
                and not _handler_reraises(handler)
                for handler in parent.handlers
            ):
                return False
    return True


def _handler_catches_warning(
    handler: ast.ExceptHandler, aliases: dict[str, str]
) -> bool:
    if handler.type is None:
        return True
    types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return any(
        _resolved_ast_name(item, aliases)
        in {
            "Warning",
            "UserWarning",
            "builtins.Warning",
            "builtins.UserWarning",
            "Exception",
            "builtins.Exception",
            "BaseException",
            "builtins.BaseException",
        }
        for item in types
    )


def _try_swallows_warning(node: ast.AST, aliases: dict[str, str]) -> bool:
    """Detect a warning call caught and discarded inside a nested try block."""
    try_nodes = (ast.Try, getattr(ast, "TryStar", ast.Try))
    if not isinstance(node, try_nodes):
        return False
    if not any(
        isinstance(child, ast.Call)
        and _normalized_call_name(child, aliases) == "warnings.warn"
        for child in _body_nodes(node)
    ):
        return False
    return any(
        _handler_catches_warning(handler, aliases) and not _handler_reraises(handler)
        for handler in node.handlers
    )


def _warning_filter_mode(
    call: ast.Call, aliases: dict[str, str]
) -> tuple[bool, str | None]:
    if _normalized_call_name(call, aliases) != "warnings.simplefilter":
        return False, None
    if call.args and isinstance(call.args[0], ast.Constant):
        return True, call.args[0].value
    return True, None


_UNKNOWN_CONSTANT = object()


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


def _direct_test_vacuous_assertions(node: ast.AST, aliases=None) -> set[int]:
    from .review_integrity_audit_base import _direct_vacuous_assertions

    return _direct_vacuous_assertions(
        node, aliases or {}, _vacuous_assertion, _remember_direct_constant_assignment
    )


def _remember_direct_constant_assignment(statement, known):
    from .review_integrity_audit_base import remember_direct_constant_assignment

    remember_direct_constant_assignment(statement, known)


def _vacuous_assertion(node: ast.expr, known: dict[str, Any] | None = None) -> bool:
    if isinstance(node, ast.Tuple) and any(
        not isinstance(item, ast.Starred) for item in node.elts
    ):
        return True
    truth = _constant_truth_value(node, known or {})
    if truth is not None:
        return truth
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return any(_vacuous_assertion(child, known) for child in node.values)
    if not isinstance(node, ast.Compare) or len(node.ops) != 1:
        return False
    if (
        isinstance(node.ops[0], ast.GtE)
        and isinstance(node.left, ast.Call)
        and _name(node.left.func) == "len"
        and len(node.left.args) == 1
        and not node.left.keywords
        and isinstance(node.comparators[0], ast.Constant)
        and node.comparators[0].value == 0
    ):
        return True
    if not isinstance(node.ops[0], (ast.Eq, ast.Is, ast.LtE, ast.GtE)):
        return False
    operands = [node.left, *node.comparators]
    # Calls, descriptors and indexed reads can return different values each time.
    if any(
        isinstance(n, (ast.Call, ast.Await, ast.Attribute, ast.Subscript))
        for x in operands
        for n in ast.walk(x)
    ):
        return False
    return ast.dump(operands[0]) == ast.dump(operands[1])


_UNITTEST_ASSERTIONS = {
    "assertAlmostEqual",
    "assertCountEqual",
    "assertDictEqual",
    "assertEqual",
    "assertFalse",
    "assertGreater",
    "assertGreaterEqual",
    "assertIn",
    "assertIs",
    "assertIsInstance",
    "assertIsNotNone",
    "assertIsNone",
    "assertLess",
    "assertLessEqual",
    "assertListEqual",
    "assertLogs",
    "assertNoLogs",
    "assertNotAlmostEqual",
    "assertNotEqual",
    "assertNotIn",
    "assertNotIsInstance",
    "assertNotIsNone",
    "assertNotRegex",
    "assertRaises",
    "assertRaisesRegex",
    "assertRegex",
    "assertSetEqual",
    "assertSequenceEqual",
    "assertTrue",
    "assertTupleEqual",
    "assertWarns",
    "assertWarnsRegex",
}


def _assertion_call(
    node: ast.AST,
    aliases: dict[str, str],
    helper_names: set[str] | None = None,
    *,
    unittest_context: bool = False,
) -> bool:
    if not isinstance(node, ast.Call):
        return False
    name = _normalized_call_name(node, aliases)
    leaf = name.rsplit(".", 1)[-1]
    return (
        name in {"pytest.raises", "pytest.warns"}
        or (name == "pytest.fail" and _call_name(node).split(".", 1)[0] in aliases)
        or _mock_argument_oracle(node, aliases)
        or _click_callback_oracle(node, aliases, helper_names) is not None
        or (
            unittest_context
            and leaf in _UNITTEST_ASSERTIONS
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in {"self", "cls"}
        )
        or (
            name in (helper_names or set())
            and (
                name not in {"typing.assert_type", "typing_extensions.assert_type"}
                or _call_name(node).split(".", 1)[0] in aliases
            )
        )
    )


def _mock_argument_oracle(node: ast.AST, aliases: dict, *, uncalled=False) -> bool:
    methods = {
        "assert_called_with",
        "assert_called_once_with",
        "assert_called",
        "assert_called_once",
        "assert_any_call",
        "assert_has_calls",
        "assert_not_called",
        "assert_awaited_with",
        "assert_awaited_once_with",
        "assert_any_await",
        "assert_has_awaits",
        "assert_not_awaited",
        "assert_awaited",
        "assert_awaited_once",
    }
    if uncalled:
        return (
            isinstance(node, ast.Attribute)
            and node.attr in methods
            and (_mock_receiver_has_provenance(node, aliases))
        )
    if not isinstance(node.func, ast.Attribute) or node.func.attr not in methods:
        return False
    if not _mock_receiver_has_provenance(node, aliases):
        return False
    if node.func.attr in {
        "assert_not_called",
        "assert_not_awaited",
        "assert_called",
        "assert_called_once",
        "assert_awaited",
        "assert_awaited_once",
    } and not _injected_mock_use(node, aliases):
        return False
    return not _mock_self_check(node)


_UNITTEST_MOCK_CONSTRUCTORS = {
    "unittest.mock.AsyncMock",
    "unittest.mock.MagicMock",
    "unittest.mock.Mock",
    "unittest.mock.NonCallableMagicMock",
    "unittest.mock.NonCallableMock",
    "unittest.mock.PropertyMock",
    "unittest.mock.create_autospec",
    "unittest.mock.mock_open",
}


def _mock_receiver_has_provenance(assertion, aliases):
    """Trust mock assertions only for locally constructed unittest.mock values."""
    scope = getattr(assertion, "_oracle_scope", None)
    receiver = _mock_root_name(
        getattr(assertion, "func", assertion).value, scope, aliases
    )
    if receiver is None or scope is None:
        return False
    scoped_aliases = _scope_security_aliases(aliases, scope)
    nodes = _test_oracle_body_nodes(scope, scoped_aliases)
    from .test_oracle_misuse_audit_base import _mock_scope_binding

    proven = _mock_scope_binding(nodes, receiver, assertion, scoped_aliases)
    module = getattr(scope, "_oracle_module", None)
    fixture_proven = bool(
        module is not None
        and _mock_fixture_binding(
            scope,
            receiver,
            module,
            _scope_security_aliases(_module_security_aliases(module), module),
        )
    )
    patch_proven = _mock_patch_parameter(scope, receiver, scoped_aliases)
    context_proven = _mock_context_patch_parameter(
        scope, receiver, assertion, scoped_aliases
    )
    from .review_integrity_audit_base import mock_patch_dict_slot

    mapping_proven = mock_patch_dict_slot(
        getattr(assertion, "func", assertion).value,
        receiver,
        assertion,
        scoped_aliases,
        nodes,
        _UNITTEST_MOCK_CONSTRUCTORS,
        _normalized_call_name,
        _name_rebound,
        _effective_assertion,
        _mock_root_name,
    )
    if (
        not proven
        and not fixture_proven
        and not patch_proven
        and not context_proven
        and not mapping_proven
        and not (
            receiver in _scope_parameters(scope)
            or any(
                isinstance(node, ast.stmt)
                and node.lineno < assertion.lineno
                and receiver in _bound_names(node)
                for node in nodes
            )
            or _scope_binds_name(scope, receiver)
        )
    ):
        if module is not None:
            module_aliases = _scope_security_aliases(
                _module_security_aliases(module), module
            )
            proven = _mock_scope_binding(
                module.body, receiver, assertion, module_aliases
            )
    proven = (
        proven or fixture_proven or patch_proven or context_proven or mapping_proven
    )
    return proven and not _mock_root_was_mutated(scope, receiver, assertion, aliases)


def _scope_binds_name(scope, name):
    return any(name in _bound_names(statement) for statement in scope.body)


def _mock_fixture_binding(scope, name, module, aliases):
    if name not in _scope_parameters(scope) or _scope_binds_name(scope, name):
        return False
    from .pytest_collection_audit_base import fixture_is_mock

    return fixture_is_mock(module, name)


def _mock_patch_parameter(scope, name, aliases):
    if (
        not isinstance(scope, _FUNCTION_NODES)
        or not scope.decorator_list
        or _scope_binds_name(scope, name)
        or any(not _default_mock_patch(item, aliases) for item in scope.decorator_list)
    ):
        return False
    parameters = [arg.arg for arg in [*scope.args.posonlyargs, *scope.args.args]]
    injected = len(scope.decorator_list)
    return name in parameters[:injected]


def _default_mock_patch(decorator, aliases):
    if not isinstance(decorator, ast.Call) or any(
        keyword.arg in {"new", "new_callable"} or keyword.arg is None
        for keyword in decorator.keywords
    ):
        return False
    name = _normalized_call_name(decorator, aliases)
    if name == "unittest.mock.patch.object":
        return len(decorator.args) == 2
    if name == "unittest.mock.patch":
        return len(decorator.args) == 1
    return False


def _mock_context_patch_parameter(scope, name, assertion, aliases):
    nodes = _test_oracle_body_nodes(scope, aliases)
    return isinstance(scope, _FUNCTION_NODES) and any(
        isinstance(node, ast.With)
        and _in_current_test_body(node)
        and any(parent is node for parent, _ in assertion._oracle_ancestors)
        and not any(
            isinstance(
                item,
                (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr, ast.Delete),
            )
            and (item.lineno, item.col_offset)
            < (assertion.lineno, assertion.col_offset)
            and name in _bound_names(item)
            for item in nodes
        )
        and any(
            isinstance(item.optional_vars, ast.Name)
            and item.optional_vars.id == name
            and isinstance(item.context_expr, ast.Call)
            and _default_mock_patch(item.context_expr, aliases)
            for item in node.items
        )
        for node in nodes
    )


def _mock_root_name(node, scope, aliases):
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and len(node.args) == 2
        and _mock_getattr_selector(node.args[1], scope)
        and not node.keywords
        and not aliases.get("getattr")
        and scope is not None
        and "getattr" not in _scope_parameters(scope)
        and not _scope_binds_name(scope, "getattr")
        and not _scope_binds_name(
            getattr(scope, "_oracle_module", ast.Module(body=[], type_ignores=[])),
            "getattr",
        )
    ):
        return _mock_root_name(node.args[0], scope, aliases)
    return node.id if isinstance(node, ast.Name) else None


def _mock_getattr_selector(selector, scope):
    if isinstance(selector, ast.Name):
        return selector.id not in {"__class__", "__dict__", "__getattribute__"}
    return (
        isinstance(selector, ast.Constant)
        and isinstance(selector.value, str)
        and not (selector.value.startswith("__") and selector.value.endswith("__"))
    )


def _mock_root_was_mutated(scope, root, before, aliases):
    from .review_integrity_audit_base import _source_name_aliases

    nodes = _test_oracle_body_nodes(scope, {})
    origin = next(
        (
            node
            for node in nodes
            if isinstance(node, ast.Name)
            and node.id == root
            and isinstance(node.ctx, ast.Store)
            and _in_current_test_body(node)
            and (node.lineno, node.col_offset) < (before.lineno, before.col_offset)
        ),
        None,
    )
    for node in nodes:
        if (getattr(node, "lineno", 0), getattr(node, "col_offset", 0)) >= (
            before.lineno,
            before.col_offset,
        ):
            continue
        if (
            isinstance(node, (ast.Name, ast.Attribute, ast.Subscript))
            and isinstance(node.ctx, (ast.Store, ast.Del))
            and (not isinstance(node, ast.Name) or node.id == root)
            and node is not origin
            and _mock_root_name(node, scope, aliases)
            in _source_name_aliases(scope, {root}, node)
        ):
            return True
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "configure_mock"
            and _mock_root_name(node.func.value, scope, aliases)
            in _source_name_aliases(scope, {root}, node)
        ):
            return True
        if (
            isinstance(node, ast.Call)
            and _call_name(node)
            in {
                "setattr",
                "delattr",
            }
            and node.args
            and _mock_root_name(node.args[0], scope, aliases)
            in _source_name_aliases(scope, {root}, node)
        ):
            return True
    return False


def _mock_constructor_binding(statement, name, aliases):
    targets = (
        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    )
    return (
        any(isinstance(target, ast.Name) and target.id == name for target in targets)
        and _effective_assertion(statement, aliases)
        and isinstance(statement.value, ast.Call)
        and _normalized_call_name(statement.value, aliases)
        in _UNITTEST_MOCK_CONSTRUCTORS
    )


def _injected_mock_use(assertion: ast.Call, aliases: dict[str, str]) -> bool:
    """Track an injected mock through an imported dependency receiver call."""
    scope = getattr(assertion, "_oracle_scope", None)
    if scope is None:
        return False
    receiver = _name(assertion.func.value)
    scoped_aliases = _scope_security_aliases(aliases, scope)
    nodes = _test_oracle_body_nodes(scope, scoped_aliases)
    return _direct_mock_dependency_use(
        assertion, receiver, scoped_aliases, nodes
    ) or any(
        _injected_mock_assertion_proven(
            constructor, assertion, receiver, aliases, scoped_aliases, nodes
        )
        for constructor in nodes
    )


def _direct_mock_dependency_use(assertion, receiver, aliases, nodes):
    """Credit interaction checks after passing a mock to an executed dependency."""
    from .runtime_integrity_audit_base import assigned_sync_function_call

    for call in nodes:
        if not isinstance(call, ast.Call) or call.lineno >= assertion.lineno:
            continue
        if not _in_current_test_body(call) or not _effective_assertion(call, aliases):
            continue
        name = _normalized_call_name(call, aliases)
        scope = getattr(assertion, "_oracle_scope", None)
        if _call_name(call) in getattr(
            scope, "_oracle_async_functions", set()
        ) and not isinstance(getattr(call, "_oracle_parent", None), ast.Await):
            continue
        if name == receiver or name.startswith(("unittest.mock.", "mock.")):
            continue
        parent = getattr(call, "_oracle_parent", None)
        if isinstance(parent, (ast.Assign, ast.AnnAssign)) and (
            scope is None
            or not assigned_sync_function_call(
                call, scope, getattr(scope, "_oracle_module", ast.Module())
            )
        ):
            continue
        arguments = [*call.args, *(item.value for item in call.keywords)]
        if any(
            isinstance(item, ast.Name) and item.id == receiver for item in arguments
        ):
            if not _name_rebound(nodes, receiver, call.lineno, assertion.lineno):
                return True
    return False


def _injected_mock_assertion_proven(
    constructor, assertion, receiver, aliases, scoped_aliases, nodes
):
    if not _effective_assertion(constructor, aliases):
        return False
    if not _injected_dependency_constructor(
        constructor, receiver, assertion, scoped_aliases
    ):
        return False
    targets = _assignment_names(constructor)
    injected_at = constructor.lineno
    if not targets or _name_rebound(nodes, receiver, injected_at, assertion.lineno):
        return False
    return any(
        _injected_receiver_call(call, targets, injected_at, assertion, aliases, nodes)
        for call in nodes
    )


def _injected_receiver_call(call, targets, injected_at, assertion, aliases, nodes):
    if not _receiver_method_call(call, targets, assertion, aliases):
        return False
    if not _effective_assertion(call, aliases):
        return False
    return not any(
        _name_rebound(nodes, target, injected_at, call.lineno) for target in targets
    )


def _injected_dependency_constructor(call, receiver, assertion, aliases):
    if not isinstance(call, ast.Call) or call.lineno >= assertion.lineno:
        return False
    if not _in_current_test_body(call):
        return False
    constructor = _normalized_call_name(call, aliases)
    if constructor.startswith(("unittest.mock.", "mock.")):
        return False
    imported = constructor != _call_name(call)
    receives_mock = any(
        isinstance(value, ast.Name) and value.id == receiver
        for value in [*call.args, *(keyword.value for keyword in call.keywords)]
    )
    return (
        imported
        and receives_mock
        and isinstance(getattr(call, "_oracle_parent", None), ast.Assign)
    )


def _assignment_names(call):
    parent = getattr(call, "_oracle_parent", None)
    if not isinstance(parent, ast.Assign) or len(parent.targets) != 1:
        return set()
    return {
        target.id
        for target in getattr(parent, "targets", ())
        if isinstance(target, ast.Name)
    }


def _receiver_method_call(call, targets, assertion, _aliases):
    return (
        isinstance(call, ast.Call)
        and call.lineno < assertion.lineno
        and _in_current_test_body(call)
        and isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id in targets
        and call.func.attr not in {"assert", "assert_called", "assert_awaited"}
    )


def _in_current_test_body(node):
    scope = getattr(node, "_oracle_scope", None)
    return not any(
        parent is not scope
        and isinstance(
            parent,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        )
        for parent, _child in getattr(node, "_oracle_ancestors", ())
    )


def _name_rebound(nodes, name, after, before):
    return any(
        after < node.lineno < before and name in _bound_names(node)
        for node in nodes
        if isinstance(
            node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr, ast.Delete)
        )
    )


def _mock_self_check(node: ast.Call) -> bool:
    scope = getattr(node, "_oracle_scope", None)
    if scope is None:
        return False
    receiver = _name(node.func.value)
    return any(
        _call_name(child) == receiver
        for statement in scope.body
        for child in _body_nodes(statement)
        if isinstance(child, ast.Call)
        and (child.lineno, child.col_offset) < (node.lineno, node.col_offset)
    )


def _click_callback_oracle(
    call: ast.Call, aliases: dict[str, str], helpers: set[str] | None = None
) -> str | None:
    """Follow a local Click callback only through a proven non-catching runner."""
    scope = getattr(call, "_oracle_scope", None)
    if (
        scope is None
        or not isinstance(call.func, ast.Attribute)
        or call.func.attr != "invoke"
        or not isinstance(call.func.value, ast.Name)
        or not call.args
        or not isinstance(call.args[0], ast.Name)
        or not any(
            kw.arg == "catch_exceptions"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is False
            for kw in call.keywords
        )
        or any(kw.arg is None for kw in call.keywords)
    ):
        return None
    receiver, command = call.func.value.id, call.args[0].id
    if _click_receiver_mutated(scope, receiver):
        return None
    bindings = [stmt for stmt in scope.body if receiver in _bound_names(stmt)]
    fixture = receiver in _scope_parameters(scope) and receiver in getattr(
        scope, "_oracle_click_runners", ()
    )
    constructed = (
        len(bindings) == 1
        and isinstance(bindings[0], (ast.Assign, ast.AnnAssign))
        and isinstance(bindings[0].value, ast.Call)
        and _call_name(bindings[0].value).split(".", 1)[0] in aliases
        and _normalized_call_name(bindings[0].value, aliases)
        == "click.testing.CliRunner"
        and bindings[0].lineno < call.lineno
    )
    if not ((fixture and not bindings) or constructed):
        return None
    declarations = [stmt for stmt in scope.body if command in _bound_names(stmt)]
    if len(declarations) != 1 or not isinstance(declarations[0], ast.FunctionDef):
        return None
    callback = declarations[0]
    if callback.lineno >= call.lineno or not _propagating_click_decorators(
        callback, aliases
    ):
        return None
    scoped = _scope_security_aliases(aliases, callback)
    if not _meaningful_local_assertion(callback, scoped, helpers):
        return None
    return "strong" if _strong_local_assertion(callback, scoped, helpers) else "weak"


def _click_receiver_mutated(scope: ast.AST, receiver: str) -> bool:
    for statement in scope.body:
        for child in _body_nodes(statement):
            if (
                isinstance(child, (ast.Assign, ast.AnnAssign))
                and isinstance(child.value, ast.Name)
                and child.value.id == receiver
            ):
                return True
            if isinstance(child, ast.Attribute) and isinstance(
                child.ctx, (ast.Store, ast.Del)
            ):
                if _name(child).split(".", 1)[0] == receiver:
                    return True
            if isinstance(child, ast.Call) and any(
                isinstance(argument, ast.Name) and argument.id == receiver
                for argument in (
                    *child.args,
                    *(keyword.value for keyword in child.keywords),
                )
            ):
                return True
    return False


def _propagating_click_decorators(callback: ast.FunctionDef, aliases: dict) -> bool:
    names = [
        _resolved_ast_name(
            decorator.func if isinstance(decorator, ast.Call) else decorator, aliases
        )
        for decorator in callback.decorator_list
    ]
    return (
        bool(names)
        and names[0] == "click.command"
        and all(
            _name(
                decorator.func if isinstance(decorator, ast.Call) else decorator
            ).split(".", 1)[0]
            in aliases
            for decorator in callback.decorator_list
        )
        and all(
            name
            in {
                "click.command",
                "click.option",
                "click.argument",
                "click.pass_context",
                "click.pass_obj",
            }
            for name in names
        )
        and not any(
            isinstance(decorator, ast.Call)
            and any(kw.arg in {None, "cls"} for kw in decorator.keywords)
            for decorator in callback.decorator_list
        )
    )


def _has_local_assertion(
    node: ast.AST,
    aliases: dict[str, str],
    helper_names: set[str] | None = None,
    *,
    unittest_context: bool = False,
    strong: bool = False,
    nodes: list[ast.AST] | None = None,
) -> bool:
    """Stop at one witness. The diagnostic pass still collects every weak oracle."""
    nodes = _test_oracle_body_nodes(node, aliases) if nodes is None else nodes
    vacuous = _direct_test_vacuous_assertions(
        node, _scope_security_aliases(aliases, node)
    )
    for child in nodes:
        if not isinstance(child, (ast.Assert, ast.Call)) or not _effective_assertion(
            child, aliases
        ):
            continue
        if isinstance(child, ast.Assert):
            if id(child) in vacuous or _vacuous_assertion(child.test):
                continue
            expression = child.test
        elif _assertion_call(
            child, aliases, helper_names, unittest_context=unittest_context
        ):
            if unittest_context and _vacuous_unittest_call(child):
                continue
            expression = child
        else:
            continue
        if not strong or _weak_assertion_reason(expression, aliases) is None:
            return True
    return False


def _vacuous_unittest_call(node: ast.Call) -> bool:
    if not isinstance(node.func, ast.Attribute) or _name(node.func.value) not in {
        "self",
        "cls",
    }:
        return False
    method = node.func.attr
    if method in {"assertTrue", "assertFalse"} and node.args:
        expression = node.args[0]
        if method == "assertFalse":
            expression = ast.UnaryOp(op=ast.Not(), operand=expression)
        return _vacuous_assertion(expression)
    if (
        method
        in {
            "assertEqual",
            "assertTupleEqual",
            "assertListEqual",
            "assertDictEqual",
            "assertSetEqual",
            "assertSequenceEqual",
        }
        and len(node.args) >= 2
    ):
        return _vacuous_assertion(
            ast.Compare(left=node.args[0], ops=[ast.Eq()], comparators=[node.args[1]])
        )
    return False


def _meaningful_local_assertion(
    node: ast.AST,
    aliases: dict[str, str],
    helper_names: set[str] | None = None,
    *,
    unittest_context: bool = False,
) -> bool:
    return _has_local_assertion(
        node, aliases, helper_names, unittest_context=unittest_context
    ) or _has_manual_failure(node, aliases)


def _strong_local_assertion(
    node: ast.AST,
    aliases: dict[str, str],
    helper_names: set[str] | None = None,
    *,
    unittest_context: bool = False,
) -> bool:
    """Return true only when a helper carries a non-weak oracle."""
    return _has_local_assertion(
        node, aliases, helper_names, unittest_context=unittest_context, strong=True
    ) or _has_manual_failure(node, aliases)


def _oracle_import_source(
    root: Path,
    path: Path,
    node: ast.AST,
    module: str,
    eligible: set[Path] | dict[Path, Path],
    imported: str | None = None,
    *,
    captured: bool = False,
) -> Path | None:
    from .import_context_audit_base import resolve_import_source

    return resolve_import_source(
        root,
        path,
        node,
        module,
        eligible,
        imported,
        captured=captured,
    )


def _oracle_imports(
    root: Path,
    path: Path,
    tree: ast.Module,
    eligible: set[Path] | dict[Path, Path],
    *,
    captured=False,
) -> dict:
    from .import_context_audit_base import import_source_symbol

    imports = {}
    for node in tree.body:
        if not isinstance(node, (ast.ImportFrom, ast.Import)):
            continue
        for item in node.names:
            if item.name == "*":
                continue
            module = (
                (node.module or "") if isinstance(node, ast.ImportFrom) else item.name
            )
            source = _oracle_import_source(
                root,
                path,
                node,
                module,
                eligible,
                item.name if isinstance(node, ast.ImportFrom) else None,
                captured=captured,
            )
            if source is None:
                continue
            alias = item.asname or item.name
            imports[alias] = (
                source,
                import_source_symbol(
                    root,
                    path,
                    node,
                    module,
                    item.name if isinstance(node, ast.ImportFrom) else None,
                    source,
                    captured=captured,
                    captured_inventory=eligible if captured else None,
                ),
            )
    return imports


def _weak_assertion_reason(
    node: ast.AST, aliases: dict[str, str] | None = None
) -> str | None:
    from .test_oracle_misuse_audit_base import weak_assertion_reason

    return weak_assertion_reason(
        node, aliases or {}, _universal_type_check, _mock_argument_oracle
    )


def _universal_type_check(node: ast.Call) -> bool:
    from .review_integrity_audit_base import (
        _builtin_repr_is_call,
        _builtin_repr_names_shadowed,
    )

    return (
        _builtin_repr_is_call(node, "isinstance", 2)
        and isinstance(node.args[1], ast.Name)
        and node.args[1].id == "object"
        and not _builtin_repr_names_shadowed(node, {"isinstance", "object"})
    )


def _has_manual_failure(node: ast.AST, aliases: dict[str, str]) -> bool:
    return any(
        isinstance(child, (ast.Raise, ast.With))
        for child in _assertion_nodes(node, aliases)
    )


_SECURITY_ONLY_SCAN = ContextVar("security_only_scan", default=False)


@contextmanager
def _security_only_scan_context(enabled=False):
    token = _SECURITY_ONLY_SCAN.set(type(enabled) is bool and enabled is True)
    try:
        yield
    finally:
        _SECURITY_ONLY_SCAN.reset(token)


MAX_RULES = 128


MAX_PATHS = 64


NAME = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")


def _finding(code: str, rule: dict, target: dict, message: str, **facts) -> dict:
    return {
        "code": code,
        "rule_id": rule["id"],
        "declared_origin": rule["origin"],
        "target": target,
        "message": message,
        "facts": facts,
        "severity": "review",
    }


@dataclass(frozen=True)
class _Path:
    guarded: bool = False
    branches: tuple[str, ...] = ()


class _GuardPaths:
    def __init__(self, rule: dict, target: dict):
        self.rule, self.target = rule, target
        self.guard, self.effect = rule["guard_call"], rule["effect_call"]
        self.findings: list[dict] = []
        self.gaps: set[str] = set()
        self.effects = 0
        self.steps = 0

    def expressions(self, node: ast.AST, paths: list[_Path]) -> None:
        """Collect conservative effect witnesses without promoting expression guards."""
        # Presence below expressions is conservative: no expression call establishes
        # a guard. Short-circuit, comprehensions, lambdas and rebinding need review.
        nodes = list(_body_nodes(node))
        for item in nodes:
            if isinstance(
                item,
                (ast.BoolOp, ast.IfExp, ast.comprehension, ast.Lambda, ast.NamedExpr),
            ):
                self.gaps.add(
                    f"expression semantics at line {item.lineno if hasattr(item, 'lineno') else node.lineno}"
                )
            if isinstance(item, ast.Call) and _name(item.func) == self.effect:
                self.effects += 1
                for path in paths:
                    if not path.guarded:
                        self.findings.append(
                            _finding(
                                "GUARD_PATH_BYPASS",
                                self.rule,
                                self.target,
                                f"{self.effect} at line {item.lineno} can precede the declared guard statement.",
                                effect_line=item.lineno,
                                guard_call=self.guard,
                                effect_call=self.effect,
                                structural_witness=list(path.branches),
                            )
                        )
            if isinstance(item, ast.Call) and _name(item.func) in {
                "exec",
                "eval",
                "setattr",
                "delattr",
                "globals",
                "locals",
                "__import__",
            }:
                self.gaps.add(f"dynamic code or binding at line {item.lineno}")

    def block(
        self, body: list[ast.stmt], paths: list[_Path], depth: int = 0
    ) -> list[_Path]:
        """Walk sequential statements with explicit exploration budgets."""
        if depth > 32:
            self.gaps.add("branch depth limit")
            return []
        for stmt in body:
            self.steps += len(paths)
            if self.steps > 4096 or len(paths) > MAX_PATHS:
                self.gaps.add("path exploration limit")
                return []
            if not paths:
                break
            paths = self.statement(stmt, paths, depth)
        return paths

    def statement(self, stmt: ast.stmt, paths: list[_Path], depth: int) -> list[_Path]:
        """Branch supported statements and retain unsupported semantics as gaps."""
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self.gaps.add(
                f"nested definition/decorator semantics at line {stmt.lineno}"
            )
            return paths
        if isinstance(stmt, ast.If):
            self.expressions(stmt.test, paths)
            yes = [
                _Path(p.guarded, p.branches + (f"line {stmt.lineno}: condition true",))
                for p in paths
            ]
            no = [
                _Path(p.guarded, p.branches + (f"line {stmt.lineno}: condition false",))
                for p in paths
            ]
            return self.block(stmt.body, yes, depth + 1) + self.block(
                stmt.orelse, no, depth + 1
            )
        supported = (
            ast.Expr,
            ast.Assign,
            ast.AnnAssign,
            ast.Return,
            ast.Raise,
            ast.Pass,
        )
        if not isinstance(stmt, supported):
            self.gaps.add(f"unsupported {type(stmt).__name__} at line {stmt.lineno}")
            self.expressions(stmt, [_Path(False, p.branches) for p in paths])
            return [_Path(False, p.branches) for p in paths]
        return self.simple_statement(stmt, paths)

    def simple_statement(self, stmt: ast.stmt, paths: list[_Path]) -> list[_Path]:
        """Check effects before advancing an unconditional guard on live paths."""
        self.expressions(stmt, paths)
        if isinstance(stmt, (ast.Return, ast.Raise)):
            return []
        if self.rebinds_identity(stmt):
            self.gaps.add(f"call identity assignment at line {stmt.lineno}")
            return [_Path(False, p.branches) for p in paths]
        expr = stmt.value if isinstance(stmt, ast.Expr) else None
        expr = expr.value if isinstance(expr, ast.Await) else expr
        if isinstance(expr, ast.Call) and _name(expr.func) == self.guard:
            return [_Path(True, p.branches) for p in paths]
        return paths

    def rebinds_identity(self, stmt: ast.stmt) -> bool:
        """Detect local assignment that invalidates the declared call identity."""
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            return False
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        roots = {self.guard.split(".")[0], self.effect.split(".")[0]}
        names = {
            n.id
            for target in targets
            for n in ast.walk(target)
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
        }
        return bool(names & roots) or any(isinstance(t, ast.Attribute) for t in targets)

    def analyze(self, node: ast.AST) -> dict:
        """Return findings and coverage gaps for one declared function body."""
        if node.decorator_list:
            self.gaps.add("decorator runtime semantics not analyzed")
        roots = {self.guard.split(".")[0], self.effect.split(".")[0]}
        if any(
            arg.arg in roots for arg in ast.walk(node.args) if isinstance(arg, ast.arg)
        ):
            self.gaps.add("call identity shadowed by parameter")
        self.block(node.body, [_Path()])
        if not self.effects:
            self.gaps.add("declared effect not observed on analyzed paths")
        unique = {json.dumps(f, sort_keys=True): f for f in self.findings}
        return {
            "rule_id": self.rule["id"],
            "tool": "guard-paths",
            "target": self.target,
            "state": "incomplete"
            if self.gaps
            else "findings"
            if unique
            else "no_structural_findings",
            "findings": list(unique.values()),
            "analysis_gaps": sorted(self.gaps),
            "effect_occurrences": self.effects,
        }


_PLACEHOLDER_SECRET = re.compile(
    r"(?i)^(?:$|changeme|replace[-_ ]?me|example|placeholder|your[-_ ]|<[^>]+>|\$\{[^}]+\})$"
)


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


def _source_methods_are_stable(methods):
    if {
        "__getattribute__",
        "__getattr__",
        "__setattr__",
        "__delattr__",
    } & methods.keys():
        return False
    for method in methods.values():
        for node in ast.walk(method):
            if isinstance(node, ast.Attribute) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                if _name(node.value) == "self" and node.attr in methods:
                    return False
            if isinstance(node, ast.Call) and _call_name(node) in {
                "setattr",
                "delattr",
            }:
                if node.args and _name(node.args[0]) == "self":
                    return False
    return True


def _source_invoked_callbacks(test, invokers, strong, aliases):
    nodes = _test_oracle_body_nodes(test, aliases)
    constructors = {
        statement.targets[0].id: (
            invokers[_call_name(statement.value)],
            statement.lineno,
        )
        for statement in test.body
        if isinstance(statement, ast.Assign)
        and len(statement.targets) == 1
        and isinstance(statement.targets[0], ast.Name)
        and isinstance(statement.value, ast.Call)
        and _call_name(statement.value) in invokers
        and _call_name(statement.value).split(".", 1)[0] in aliases
    }
    for call in (item for item in nodes if isinstance(item, ast.Call)):
        binding = constructors.get(_call_name(call))
        if (
            binding is None
            or not isinstance(getattr(call, "_oracle_parent", None), ast.Await)
            or not _effective_assertion(call, aliases)
        ):
            continue
        profile, constructed_at = binding
        if (
            call.lineno <= constructed_at
            or _name_rebound(nodes, _call_name(call), constructed_at, call.lineno)
            or _click_receiver_mutated(test, _call_name(call))
        ):
            continue
        for parameter in profile["invoked"]:
            index = (
                profile["parameters"].index(parameter)
                if parameter in profile["parameters"]
                else len(call.args)
            )
            arguments = [item.value for item in call.keywords if item.arg == parameter]
            if index < len(call.args):
                arguments.append(call.args[index])
            if any(
                isinstance(item, ast.Name) and item.id in strong for item in arguments
            ):
                return True
    return False


def _local_virtual_dispatch_classes(test, invokers, aliases, helpers):
    profiles = {}
    for cls in (item for item in test.body if isinstance(item, ast.ClassDef)):
        if (
            len(cls.bases) != 1
            or cls.decorator_list
            or cls.keywords
            or _click_receiver_mutated(test, cls.name)
        ):
            continue
        if any(
            not isinstance(
                item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Pass, ast.Expr)
            )
            for item in cls.body
        ):
            continue
        if any(
            item is not cls
            and isinstance(item, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and item.name == cls.name
            for item in ast.walk(test)
        ):
            continue
        base = _name(cls.bases[0])
        profile = invokers.get(base, {}).get("virtual_dispatch", {})
        if (
            not profile
            or base.split(".", 1)[0] not in aliases
            or _click_receiver_mutated(test, base)
        ):
            continue
        if any(
            isinstance(item, ast.Expr) and not isinstance(item.value, ast.Constant)
            for item in cls.body
        ):
            continue
        methods = {
            item.name: item for item in cls.body if isinstance(item, _FUNCTION_NODES)
        }
        if (
            "__init__" in methods
            or "__call__" in methods
            or not _source_methods_are_stable(methods)
            or any(method.decorator_list for method in methods.values())
            or set(methods) - set(profile["methods"])
        ):
            continue
        if any(
            _strong_local_assertion(
                methods[name], _scope_security_aliases(aliases, methods[name]), helpers
            )
            for name in profile["methods"]
            if name in methods and not methods[name].decorator_list
        ):
            profiles[cls.name] = {"profile": profile, "line": cls.lineno}
    return profiles


def _tenant_contract_calls(value: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(value, tuple) or len(value) > MAX_RULES:
        raise ReviewAuditError(
            "Tenant read calls must be a bounded tuple of qualified names."
        )
    if any(not isinstance(x, str) or not NAME.fullmatch(x) for x in value):
        raise ReviewAuditError("Tenant read calls must contain qualified Python names.")
    return tuple(sorted(set(value)))


def _tenant_contract_bindings(
    values: tuple[str, ...], calls: tuple[str, ...]
) -> dict[str, tuple[str, ...]]:
    """Validate declared call-argument to enclosing-parameter tenant bindings."""
    if not isinstance(values, tuple) or len(values) > MAX_RULES:
        raise ReviewAuditError("Tenant read bindings must be a bounded tuple.")
    result: dict[str, list[str]] = {}
    seen: set[str] = set()
    for value in values:
        call, binding = _tenant_binding_entry(value, calls, seen)
        if call in result:
            raise ReviewAuditError(
                "Each read call may have only one tenant argument binding."
            )
        result.setdefault(call, []).append(binding)
    return {call: tuple(bindings) for call, bindings in sorted(result.items())}


def _tenant_binding_entry(
    value: str, calls: tuple[str, ...], seen: set[str]
) -> tuple[str, str]:
    """Validate one declared call binding and return its normalized form."""
    if not isinstance(value, str) or value in seen:
        raise ReviewAuditError("Tenant read bindings must be unique strings.")
    seen.add(value)
    call, separator, binding = value.partition("=")
    if not separator or call not in calls or not NAME.fullmatch(call):
        raise ReviewAuditError(
            "Each tenant binding must name a declared qualified read call."
        )
    kind, selector, parameter = _tenant_binding_parts(binding)
    selector = _normalize_tenant_selector(kind, selector)
    return call, f"{kind}:{selector}:{parameter}"


def _tenant_binding_parts(binding: str) -> tuple[str, str, str]:
    parts = binding.split(":")
    if len(parts) != 3 or not NAME.fullmatch(parts[2]):
        raise ReviewAuditError(
            "Tenant bindings use call=position:INDEX:PARAMETER or "
            "call=keyword:NAME:PARAMETER."
        )
    return parts[0], parts[1], parts[2]


def _normalize_tenant_selector(kind: str, selector: str) -> str:
    if kind == "position":
        if not selector.isdecimal() or int(selector) > 255:
            raise ReviewAuditError("Tenant positional binding index must be 0-255.")
        return str(int(selector))
    if kind == "keyword":
        if not selector.isidentifier():
            raise ReviewAuditError("Tenant keyword binding must name an identifier.")
        return selector
    raise ReviewAuditError("Tenant binding kind must be position or keyword.")


def _tenant_comprehension_targets(function: ast.AST) -> set[int]:
    return {
        id(target)
        for statement in function.body
        for expression in _body_nodes(statement)
        if isinstance(
            expression,
            (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp),
        )
        for generator in expression.generators
        for target in _body_nodes(generator.target)
        if isinstance(target, ast.Name) and isinstance(target.ctx, ast.Store)
    }


def _tenant_discard_captures(statement: ast.stmt, names: set[str]) -> None:
    for child in _body_nodes(statement):
        if isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name:
            names.difference_update(
                name for name in tuple(names) if name.split(".")[0] == child.name
            )
        elif isinstance(child, ast.MatchMapping) and child.rest:
            names.discard(child.rest)
        elif isinstance(child, ast.ExceptHandler) and child.name:
            names.difference_update(
                name for name in tuple(names) if name.split(".")[0] == child.name
            )


def _tenant_discard_written_names(
    statement: ast.AST, names: set[str], comprehension_targets: set[int]
) -> None:
    for child in _body_nodes(statement):
        if (
            isinstance(child, ast.Name)
            and id(child) not in comprehension_targets
            and isinstance(child.ctx, (ast.Store, ast.Del))
        ):
            names.difference_update(
                name for name in tuple(names) if name.split(".")[0] == child.id
            )
        elif isinstance(child, (ast.Attribute, ast.Subscript)) and isinstance(
            child.ctx, (ast.Store, ast.Del)
        ):
            reference = (
                _tenant_reference(child.value)
                if isinstance(child, ast.Subscript)
                else _tenant_reference(child)
            )
            if any(
                name == reference or name.startswith(reference + ".") for name in names
            ):
                names.clear()


def _tenant_track_assignment(
    statement: ast.stmt, names: set[str], comprehension_targets: set[int]
) -> bool:
    target: ast.Name | None = None
    value: ast.expr | None = None
    if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
        candidate = statement.targets[0]
        if isinstance(candidate, ast.Name):
            target, value = candidate, statement.value
    elif isinstance(statement, ast.AnnAssign) and isinstance(
        statement.target, ast.Name
    ):
        target, value = statement.target, statement.value
    if target is None:
        return False
    reference = _tenant_reference(value)
    replacement = {
        target.id + name[len(reference) :]
        for name in names
        if reference and (name == reference or name.startswith(reference + "."))
    }
    names.difference_update(
        name
        for name in tuple(names)
        if name == target.id or name.startswith(target.id + ".")
    )
    if replacement:
        names.update(replacement)
    else:
        if value is not None:
            _tenant_discard_written_names(value, names, comprehension_targets)
    return True


def _tenant_reference(value: ast.AST | None) -> str:
    """Return only an explicit name/attribute chain; calls and indexing are unbound."""
    if isinstance(value, ast.Name):
        return value.id
    if isinstance(value, ast.Attribute):
        head = _tenant_reference(value.value)
        return f"{head}.{value.attr}" if head else ""
    return ""


def _tenant_discard_mutations(statement: ast.stmt, names: set[str]) -> None:
    """Invalidate explicit setattr/delattr writes to declared attribute scopes."""
    for node in _body_nodes(statement):
        if not isinstance(node, ast.Call) or _call_name(node) not in {
            "setattr",
            "delattr",
            "builtins.setattr",
            "builtins.delattr",
        }:
            continue
        if len(node.args) < 2 or not isinstance(node.args[1], ast.Constant):
            names.clear()
            continue
        reference = _tenant_reference(node.args[0])
        attribute = node.args[1].value
        if (
            isinstance(attribute, str)
            and reference
            and f"{reference}.{attribute}" in names
        ):
            names.clear()


def _tenant_bound_names(function: ast.AST, parameter: str, use: ast.Call) -> set[str]:
    """Track simple, unconditional tenant aliases and invalidate later writes."""
    names = {parameter}
    comprehension_targets = _tenant_comprehension_targets(function)
    for statement in function.body:
        if (statement.lineno, statement.col_offset) >= (use.lineno, use.col_offset):
            break
        _tenant_discard_captures(statement, names)
        _tenant_discard_mutations(statement, names)
        if _tenant_track_assignment(statement, names, comprehension_targets):
            continue
        _tenant_discard_written_names(statement, names, comprehension_targets)
    return names


def _tenant_argument_bound(
    node: ast.Call,
    function: ast.AST,
    parameters: set[str],
    bindings: tuple[str, ...],
) -> bool:
    if not bindings:
        value = next(
            (item.value for item in node.keywords if item.arg == "tenant_id"), None
        )
        return (
            isinstance(value, ast.Name)
            and "tenant_id" in parameters
            and value.id in _tenant_bound_names(function, "tenant_id", node)
        )
    for binding in bindings:
        kind, selector, parameter = binding.split(":", 2)
        value = (
            next((item.value for item in node.keywords if item.arg == selector), None)
            if kind == "keyword"
            else node.args[int(selector)]
            if int(selector) < len(node.args)
            and not any(
                isinstance(item, ast.Starred) for item in node.args[: int(selector)]
            )
            else None
        )
        if (
            _tenant_reference(value) in _tenant_bound_names(function, parameter, node)
            and parameter.split(".")[0] in parameters
        ):
            return True
    return False


def _orm_read_candidates(
    nodes: list[ast.AST], aliases: dict[str, str]
) -> list[tuple[str, ast.Call]]:
    modules = {
        node.module
        for node in nodes
        if isinstance(node, ast.ImportFrom) and node.module
    }
    modules.update(
        item.name
        for node in nodes
        if isinstance(node, ast.Import)
        for item in node.names
    )
    sql_orm = any(module.startswith(("sqlalchemy", "sqlmodel")) for module in modules)
    django_orm = any(module.startswith("django.db.models") for module in modules)
    other_orm = any(module.startswith(("peewee", "tortoise")) for module in modules)
    candidates = []
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        name = _normalized_call_name(node, aliases)
        leaf = name.rsplit(".", 1)[-1]
        manager_read = ".objects." in f".{name}." and leaf in {
            "all",
            "aggregate",
            "dates",
            "datetimes",
            "earliest",
            "exclude",
            "filter",
            "filter_by",
            "get",
            "get_or_create",
            "first",
            "in_bulk",
            "iterator",
            "latest",
            "one",
            "order_by",
            "raw",
            "reverse",
            "select_related",
            "update_or_create",
            "values",
            "values_list",
            "exists",
            "count",
        }
        orm_query = (
            (
                sql_orm
                and leaf
                in {"query", "execute", "exec", "scalars", "scalar", "select", "get"}
            )
            or (
                other_orm
                and leaf
                in {
                    "select",
                    "filter",
                    "filter_by",
                    "get",
                    "get_or_none",
                    "exclude",
                    "first",
                    "all",
                    "exists",
                    "count",
                    "fetch",
                }
            )
            or (
                django_orm
                and leaf
                in {
                    "get",
                    "filter",
                    "exclude",
                    "all",
                    "first",
                    "last",
                    "exists",
                    "count",
                    "values",
                    "values_list",
                    "iterator",
                    "get_or_create",
                    "update_or_create",
                    "latest",
                    "earliest",
                    "in_bulk",
                    "raw",
                }
            )
        )
        if manager_read or orm_query:
            candidates.append((name, node))
    return candidates


def _tenant_function_findings(
    relative: str,
    function: ast.AST,
    calls: tuple[str, ...],
    aliases: dict,
    bindings: dict[str, tuple[str, ...]],
) -> list[dict]:
    findings = []
    positional = [*function.args.posonlyargs, *function.args.args]
    required_positional = positional[: len(positional) - len(function.args.defaults)]
    parameters = {argument.arg for argument in required_positional}
    parameters.update(
        argument.arg
        for argument, default in zip(
            function.args.kwonlyargs, function.args.kw_defaults
        )
        if default is None
    )
    nodes = (n for statement in function.body for n in _body_nodes(statement))
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        call = _normalized_call_name(node, aliases)
        if call in calls and not _tenant_argument_bound(
            node, function, parameters, bindings.get(call, ())
        ):
            findings.append(
                _security_finding(
                    "SECURITY_MISSING_TENANT_ISOLATION",
                    relative,
                    node,
                    (
                        f"Declared tenant read {call} lacks its configured argument "
                        "bound to the declared function parameter. Configure "
                        f"--tenant-read-binding {call}=position:INDEX:PARAMETER or "
                        f"{call}=keyword:NAME:PARAMETER, then independently challenge "
                        "cross-tenant access; this static check does not authenticate identity."
                    ),
                    "HIGH",
                    call=call,
                    symbol=function.name,
                )
            )
    return findings


_TEST_FILE_PATTERNS = ("test_*.py", "*_test.py")


_TEST_FUNCTION_PATTERNS = ("test",)


_TEST_CLASS_PATTERNS = ("Test",)


_PYTEST_COLLECTION_HOOKS = {
    "pytest_collect_directory",
    "pytest_collect_file",
    "pytest_collection",
    "pytest_collection_finish",
    "pytest_collection_modifyitems",
    "pytest_deselected",
    "pytest_ignore_collect",
    "pytest_itemcollected",
    "pytest_make_collect_report",
    "pytest_pycollect_makeitem",
    "pytest_pycollect_makemodule",
}
