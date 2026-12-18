"""Conservative local proof that a Click callback is never entered."""

from __future__ import annotations

import ast


def _outside_callback(node, callback):
    yield node
    if node is callback:
        for field, value in ast.iter_fields(node):
            if field == "body":
                continue
            values = value if isinstance(value, list) else [value]
            for child in values:
                if isinstance(child, ast.AST):
                    yield from _outside_callback(child, callback)
        return
    for child in ast.iter_child_nodes(node):
        yield from _outside_callback(child, callback)


def _has_callback_escape(nodes, callback):
    reflective = {"locals", "globals", "vars", "eval", "exec", "getattr"}
    return any(
        isinstance(node, ast.Name)
        and node.id in reflective
        and isinstance(node.ctx, ast.Load)
        or isinstance(node, (ast.Global, ast.Nonlocal))
        and callback.name in node.names
        for node in nodes
    )


def _reference_is_unreachable(node, parents):
    while node in parents:
        parent = parents[node]
        if isinstance(parent, ast.If) and isinstance(parent.test, ast.Constant):
            value = parent.test.value
            dead = (
                parent.body
                if value is False
                else parent.orelse
                if value is True
                else ()
            )
            if node in dead:
                return True
        if (
            isinstance(parent, ast.While)
            and isinstance(parent.test, ast.Constant)
            and parent.test.value is False
            and node in parent.body
        ):
            return True
        for field in ("body", "orelse", "finalbody"):
            statements = getattr(parent, field, ())
            if isinstance(statements, list) and node in statements:
                previous = statements[: statements.index(node)]
                if any(isinstance(stmt, (ast.Return, ast.Raise)) for stmt in previous):
                    return True
        node = parent
    return False


def _callback_is_referenced(nodes, callback):
    parents = {
        child: parent for parent in nodes for child in ast.iter_child_nodes(parent)
    }
    return any(
        isinstance(node, ast.Name)
        and node.id == callback.name
        and isinstance(node.ctx, ast.Load)
        and not _reference_is_unreachable(node, parents)
        for node in nodes
    )


def uninvoked_callback_reason(test, is_command, has_oracle):
    """Return the local command callback and a reason when assertion-bearing code is never invoked or only reached through unreachable code."""
    for callback in test.body:
        if not isinstance(callback, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        visible = list(_outside_callback(test, callback))
        if _has_callback_escape(visible, callback):
            continue
        if not is_command(callback) or not has_oracle(callback):
            continue
        if _callback_is_referenced(visible, callback):
            continue
        unreachable = any(
            isinstance(node, ast.Name)
            and node.id == callback.name
            and isinstance(node.ctx, ast.Load)
            for node in visible
        )
        reason = (
            "local command callback with assertions is only referenced in statically unreachable code"
            if unreachable
            else "local command callback with assertions is never invoked or referenced"
        )
        return callback, reason
    return None


def _click_provider_node_escapes(node, roots, commands, calls, parents):
    if isinstance(node, ast.Name):
        if isinstance(node.ctx, (ast.Store, ast.Del)) and node.id in roots | commands:
            return True
        parent = parents.get(node)
        if (
            isinstance(node.ctx, ast.Load)
            and node.id in roots
            and (not isinstance(parent, ast.Attribute) or parent not in calls)
        ):
            return True
        if (
            isinstance(node.ctx, ast.Load)
            and node.id in commands
            and (not isinstance(parent, ast.Call) or parent.func is not node)
        ):
            return True
    if isinstance(node, ast.Attribute):
        root = ast.unparse(node.value).split(".", 1)[0]
        if root in roots and isinstance(node.ctx, (ast.Store, ast.Del)):
            return True
        if (
            root in roots
            and isinstance(node.ctx, ast.Load)
            and (node not in calls or node.attr.startswith("__"))
        ):
            return True
    return isinstance(node, ast.Call) and any(
        isinstance(arg, ast.Constant)
        and isinstance(arg.value, str)
        and arg.value.startswith("click.")
        for arg in [*node.args, *(kw.value for kw in node.keywords)]
    )


def _default_click_command(callback, aliases, audits):
    if not callback.decorator_list:
        return False
    decorator = callback.decorator_list[0]
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    return (
        audits._resolved_ast_name(target, aliases) == "click.command"
        and (
            not isinstance(decorator, ast.Call)
            or not decorator.args
            and not decorator.keywords
        )
        and audits._propagating_click_decorators(callback, aliases)
    )


CACHE_HELPERS = (
    _outside_callback,
    _has_callback_escape,
    _reference_is_unreachable,
    _callback_is_referenced,
    uninvoked_callback_reason,
    _click_provider_node_escapes,
    _default_click_command,
)
