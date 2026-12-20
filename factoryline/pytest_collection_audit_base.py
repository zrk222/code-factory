"""Lower-layer helpers re-exported by :mod:`factoryline.pytest_collection_audit`."""

from __future__ import annotations

from pathlib import Path
import ast


def _captured_pytest_inputs(module):
    explicit = getattr(module, "_security_oracle_context", {}).get(
        "_security_launch_configs"
    )
    if explicit is not None:
        return None, explicit
    context = getattr(module, "_security_source_context", None)
    match context:
        case (Path() as root, dict() as captured) if isinstance(context, tuple):
            return root, captured
        case _:
            return None, None


_DJANGO_CANONICAL_PROVIDER_ROOTS = frozenset({"django", "urllib"})


def fixture_is_mock(module, name):
    """Report whether the source-bound fixture profile marks the named fixture as a mock."""
    mapping = getattr(module, "_oracle_mock_fixture_provenance", {})
    profile = mapping.get(name, {}) if isinstance(mapping, dict) else {}
    return isinstance(profile, dict) and profile.get("mock") is True


def _root_name(node):
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else ""


def _django_mod(index, name):
    root = name.partition(".")[0]
    if root in _DJANGO_CANONICAL_PROVIDER_ROOTS and _django_provider_root_shadowed(
        index["module_paths"], root
    ):
        return None, None
    for suffix in (".py", "/__init__.py"):
        path = index["module_paths"].get(name.replace(".", "/") + suffix)
        if path is not None and index["source"].validate(path):
            return path, index["modules"][path]
    return None, None


def _django_provider_root_shadowed(module_paths, root):
    prefix = root.replace(".", "/")
    return any(
        relative == prefix + ".py" or relative.startswith(prefix + "/")
        for relative in module_paths
    )


def _django_name(index, path):
    relative = index["source"].relative(path)
    if relative is None or not relative.endswith(".py"):
        return None
    parts = relative[:-3].split("/")
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _django_package(index, path):
    source = index["source"]
    relative = source.relative(path)
    if relative is None or not source.validate(path):
        return None
    module = _django_name(index, path)
    if module is None:
        return None
    if relative == "__init__.py" or relative.endswith("/__init__.py"):
        return module
    return module.rpartition(".")[0]


def _django_import_rows(statement, package):
    if isinstance(statement, ast.Import):
        return [
            (
                alias.asname or alias.name.split(".")[0],
                alias.name if alias.asname else alias.name.split(".")[0],
            )
            for alias in statement.names
        ]
    if not isinstance(statement, ast.ImportFrom):
        return []
    if any(alias.name == "*" for alias in statement.names):
        return None
    if statement.level:
        base_parts = package.split(".") if package else []
        if statement.level > len(base_parts):
            return None
        keep = len(base_parts) - statement.level + 1
        base = ".".join(base_parts[:keep])
        module = ".".join(part for part in (base, statement.module or "") if part)
    else:
        module = statement.module or ""
    return [
        (alias.asname or alias.name, f"{module}.{alias.name}" if module else alias.name)
        for alias in statement.names
    ]


def _app_expression_name(index, path, node, function=None):
    """Resolve only the requested binding; unrelated shadowing is irrelevant."""
    from .credential_role_constructor_provider_audit_base import binding_occurrences
    from .credential_role_identity_effects_audit_base import _argument_names

    if isinstance(node, ast.Attribute):
        base = _app_expression_name(index, path, node.value, function)
        return base + "." + node.attr if base else None
    if not isinstance(node, ast.Name):
        return None
    tree = index["modules"].get(path)
    package = _django_package(index, path)
    if tree is None or package is None:
        return None
    body = getattr(function, "body", ())
    body = (body,) if isinstance(body, ast.AST) else body
    bindings = binding_occurrences(body, node.id) or binding_occurrences(
        tree.body, node.id
    )
    if len(bindings) != 1 or not isinstance(bindings[0], (ast.Import, ast.ImportFrom)):
        return None
    if isinstance(
        function, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
    ) and node.id in _argument_names(function):
        return None
    rows = _django_import_rows(bindings[0], package)
    return next((target for name, target in rows or () if name == node.id), None)


def _app_source_symbol_module(index, path, canonical):
    module, _, name = canonical.rpartition(".")
    target, tree = _django_mod(index, module)
    if module.partition(".")[0] not in _DJANGO_CANONICAL_PROVIDER_ROOTS:
        from .import_context_audit_base import captured_import_module

        imported, candidate = captured_import_module(index["source"], path, module)
        if imported:
            target, tree = candidate, index["modules"].get(candidate)
    return target, tree, name


def _app_source_symbol(
    index, path, expression, function=None, seen=(), provider_chain=None
):
    """Resolve captured imports/reexports to one exact module declaration."""
    canonical = _app_expression_name(index, path, expression, function)
    if canonical is None and isinstance(expression, ast.Name):
        from .credential_role_constructor_provider_audit_base import binding_occurrences

        from .credential_role_identity_effects_audit_base import _argument_names

        if function is not None and (
            expression.id in _argument_names(function)
            or binding_occurrences(
                [function.body] if isinstance(function, ast.Lambda) else function.body,
                expression.id,
            )
        ):
            return None
        canonical = _django_name(index, path) + "." + expression.id
    if not canonical or canonical in seen or len(seen) >= 12:
        return None

    target, tree, name = _app_source_symbol_module(index, path, canonical)
    if tree is None:
        return None
    if provider_chain is not None:
        provider_chain.append((canonical, target, name))
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    rows = binding_occurrences(tree.body, name)
    if len(rows) != 1:
        return None
    if isinstance(rows[0], (ast.Import, ast.ImportFrom)):
        return _app_source_symbol(
            index,
            target,
            ast.Name(id=name, ctx=ast.Load()),
            seen=(*seen, canonical),
            provider_chain=provider_chain,
        )
    binding = rows[0]
    if isinstance(binding, ast.Name):
        binding = index["source"].parents[target].get(id(binding))
    return target, binding


def captured_pytest_documents(module):
    """Read configuration from private producer or verifier capture state."""
    root, captured = _captured_pytest_inputs(module)
    if root is None:
        return captured if isinstance(captured, dict) else None
    return {
        Path(path).relative_to(root).as_posix(): raw
        for path, raw in captured.items()
        if isinstance(path, (str, Path)) and Path(path).is_relative_to(root)
    }
