"""Source-binding helpers shared by runtime audit integrity and action refs."""

import ast
from . import node_span as _source_span


def _exact_source_call(source_bytes, node):
    """Return the source call only when its complete AST and span match."""
    try:
        tree = ast.parse(source_bytes)
    except (SyntaxError, ValueError, TypeError, RecursionError):
        return None
    matches = [
        item
        for item in ast.walk(tree)
        if isinstance(item, ast.Call) and _source_span(item) == _source_span(node)
    ]
    if len(matches) != 1 or ast.dump(matches[0]) != ast.dump(node):
        return None
    return tree, matches[0]


def _declaration_bindings(nodes, names):
    from .security_effect_audit import _binding_name

    return {
        node
        for node in nodes
        if _binding_name(node) in names
        or isinstance(node, ast.alias)
        and (node.asname or node.name.split(".")[0]) in names
        or isinstance(node, (ast.Global, ast.Nonlocal))
        and names.intersection(node.names)
    }


def _owned_names(module):
    """Name a module and its lower helper layer as owners of its definitions."""
    name = module if isinstance(module, str) else module.__name__
    return (name, f"{name}_base", f"{name}_audit_base")
