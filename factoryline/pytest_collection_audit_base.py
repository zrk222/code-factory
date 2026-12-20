"""Lower-layer helpers re-exported by :mod:`factoryline.pytest_collection_audit`."""

from __future__ import annotations

from pathlib import Path
import ast
import configparser
import hashlib
import re
import json
import string

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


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


_JWT_TEST_FIXTURE_TYPES = {
    "jwt": "jwt.api_jwt.PyJWT",
    "jws": "jwt.api_jws.PyJWS",
}


def fixtures_for_file(path: Path, sources: dict[Path, dict[str, dict]], parents):
    """Apply outer-to-inner fixture scopes and finally the file's own fixtures."""
    result = {}
    for parent in parents:
        result.update(sources.get(parent, {}))
    result.update(sources.get(path, {}))
    return result


def inert_fixture_assertion_reason(call, aliases):
    """Explain an assertion call as inert only when its fixture's source-proven profile lists that method."""
    if (
        not isinstance(call, ast.Call)
        or not isinstance(call.func, ast.Attribute)
        or not isinstance(call.func.value, ast.Name)
    ):
        return None
    scope = getattr(call, "_oracle_scope", None)
    module = getattr(scope, "_oracle_module", None)
    profiles = getattr(module, "_oracle_mock_fixture_provenance", {})
    from . import review_audits_base as audit

    receiver = audit._mock_root_name(call.func.value, scope, aliases)
    profile = profiles.get(receiver, {}) if isinstance(profiles, dict) else {}
    return (
        "assertion method is source-proven to have an inert implementation"
        if call.func.attr in profile.get("inert_methods", ())
        else None
    )


def inert_fixture_assertions(nodes, aliases):
    """Return the fixture assertion calls whose source-bound implementations are inert."""
    return [
        (node, reason)
        for node in nodes
        if isinstance(node, ast.Call)
        and (reason := inert_fixture_assertion_reason(node, aliases)) is not None
    ]


def _mock_providers_are_closed(module, aliases, audit):
    imports = [n for n in module.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    providers = {
        n
        for n, target in audit._security_aliases(imports).items()
        if target == "unittest" or target.startswith("unittest.mock")
    }
    if not providers or any(
        p in audit._bound_names(s)
        for s in module.body
        if not isinstance(s, (ast.Import, ast.ImportFrom))
        for p in providers
    ):
        return False
    allowed = {
        id(child)
        for call in ast.walk(module)
        if isinstance(call, ast.Call)
        and audit._normalized_call_name(call, aliases)
        in audit._UNITTEST_MOCK_CONSTRUCTORS
        for child in ast.walk(call.func)
    }
    allowed.update(
        id(child)
        for item in ast.walk(module)
        if isinstance(item, ast.arg) and item.annotation
        for child in ast.walk(item.annotation)
    )
    for node in ast.walk(module):
        if (
            isinstance(node, (ast.Name, ast.Attribute))
            and _root_name(node) in providers
        ):
            if (
                isinstance(node.ctx, (ast.Store, ast.Del))
                or isinstance(node.ctx, ast.Load)
                and id(node) not in allowed
            ):
                return False
        if isinstance(node, ast.Call) and any(
            isinstance(a, ast.Constant)
            and isinstance(a.value, str)
            and a.value.startswith("unittest.mock.")
            for a in [*node.args, *(k.value for k in node.keywords)]
        ):
            return False
    return True


def _evidence_node_span(node):
    """Project complete parsed-source coordinates without defaulting missing fields."""
    return [node.lineno, node.col_offset, node.end_lineno, node.end_col_offset]


def _django_unknown(reason):
    return {"eligible": False, "classification": "UNPROVEN", "reason": reason}


def django_test_secret_index(
    root, modules, configs, *, source_bytes=None, inventory=None
):
    """Build a bounded index from the producer's captured Python and config bytes."""
    if not isinstance(source_bytes, dict) or not isinstance(inventory, dict):
        return None
    from .credential_role_constructor_provider_audit_base import SourceSnapshotIndex

    source = SourceSnapshotIndex(root, modules, source_bytes, inventory)
    if not _django_snapshot_inputs_valid(source, configs):
        return None
    try:
        pyproject = tomllib.loads(configs["pyproject.toml"].decode("utf-8"))
        tox = configparser.ConfigParser()
        tox.read_string(configs["tox.ini"].decode("utf-8"))
    except (ImportError, UnicodeError, ValueError, configparser.Error):
        return None
    testenv = _django_test_environment(pyproject, tox)
    if testenv is None:
        return None
    runner = _django_settings_module(testenv)
    if runner is None:
        return None
    configs_sha = {
        name: hashlib.sha256(raw).hexdigest() for name, raw in configs.items()
    }
    rows, module_paths = _django_source_paths(source, modules, inventory)
    if rows is None or any(
        _django_provider_root_shadowed(module_paths, root)
        for root in _DJANGO_CANONICAL_PROVIDER_ROOTS
    ):
        return None
    combined = dict(rows)
    combined.update(configs_sha)
    inventory_sha = hashlib.sha256(
        "\n".join(
            sorted(f"{name}\0{digest}" for name, digest in combined.items())
        ).encode()
    ).hexdigest()
    return {
        "root": source.root,
        "source": source,
        "modules": modules,
        "module_paths": module_paths,
        "configs": configs,
        "config_hashes": configs_sha,
        "inventory_sha256": inventory_sha,
        "runner": runner,
        "runner_valid": True,
        "imports": {},
        "model_cache": {},
        "signal_cache": {},
    }


def _django_snapshot_inputs_valid(source, configs):
    return (
        source.bounded
        and set(configs) == {"pyproject.toml", "tox.ini"}
        and all(isinstance(raw, bytes) for raw in configs.values())
    )


def _django_test_environment(pyproject, tox):
    testenv = tox["testenv"] if tox.has_section("testenv") else None
    if testenv is None or not re.search(
        r"\bpytest(?:\s|$)", testenv.get("commands", "")
    ):
        return None
    if not _django_runner_plugins_safe(pyproject, testenv):
        return None
    extras = set(testenv.get("extras", "").replace(",", " ").split())
    optional = pyproject.get("project", {}).get("optional-dependencies", {})
    test_deps = {
        re.split(r"[<>=!~\[]", str(item).lower(), maxsplit=1)[0].strip()
        for key in extras
        for item in optional.get(key, [])
    }
    return testenv if {"pytest", "pytest-django"} <= test_deps else None


def _django_settings_module(testenv):
    match = re.search(
        r"(?m)^\s*DJANGO_SETTINGS_MODULE\s*=\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*$",
        testenv.get("setenv", ""),
    )
    return match.group(1) if match is not None else None


def _django_source_paths(source, modules, inventory):
    rows = {
        source.relative(path): digest
        for path, digest in inventory.items()
        if source.relative(path) is not None
    }
    module_paths = {
        source.relative(path): path for path in modules if source.relative(path)
    }
    return (rows if len(rows) == len(inventory) else None), module_paths


def _django_runner_plugins_safe(pyproject, testenv):
    options = pyproject.get("tool", {}).get("pytest", {}).get("ini_options", {})
    if any(key in options for key in ("plugins", "pytest_plugins")):
        return False
    addopts = str(options.get("addopts", ""))
    commands = testenv.get("commands", "")
    setenv = testenv.get("setenv", "")
    return not (
        re.search(r"(?:^|\s)-p(?:\s|=|\w)", addopts)
        or re.search(r"(?:^|\s)-p(?:\s|=|\w)", commands)
        or re.search(r"(?m)^\s*PYTEST_PLUGINS\s*=", setenv)
    )


def _django_local_import_path(index, target):
    parts = target.split(".")
    for end in range(len(parts), 0, -1):
        path, tree = _django_mod(index, ".".join(parts[:end]))
        if path is not None and tree is not None:
            return path
    return None


def _django_test_conftests(index, test_path):
    relative = index["source"].relative(test_path)
    if relative is None:
        return []
    parts = relative.split("/")[:-1]
    directories = [""] + ["/".join(parts[:end]) for end in range(1, len(parts) + 1)]
    return [
        path
        for directory in directories
        if (
            path := index["module_paths"].get(
                f"{directory + '/' if directory else ''}conftest.py"
            )
        )
        is not None
    ]


def _django_signal_scan_paths(index, test_path, app_label):
    package = app_label.replace(".", "/")
    package_paths = {
        path
        for relative, path in index["module_paths"].items()
        if relative == package + ".py" or relative.startswith(package + "/")
    }
    seeds = {test_path, *package_paths}
    seeds.update(_django_test_conftests(index, test_path))
    seeds.update(
        path
        for name in (app_label, app_label + ".apps", app_label + ".models")
        if (path := _django_mod(index, name)[0]) is not None
    )
    pending = list(seeds)
    seen = set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        if len(seen) >= 512 or not index["source"].validate(path):
            return None
        seen.add(path)
        imports = _django_imports(index, path)
        if imports is None:
            relative = index["source"].relative(path)
            if relative == package + ".py" or (
                relative and relative.startswith(package + "/")
            ):
                continue
            return None
        for target in imports.values():
            imported = _django_local_import_path(index, target)
            if imported is not None and imported not in seen:
                pending.append(imported)
    return seen


def _django_ambiguous_signal_calls_clear(tree):
    return not any(
        isinstance(node, ast.Call)
        and (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"connect", "connect_via"}
            or isinstance(node.func, ast.Name)
            and node.func.id == "receiver"
            or isinstance(node.func, ast.Name)
            and node.func.id in {"connect", "connect_via"}
            or isinstance(node.func, ast.Attribute)
            and node.func.attr == "receiver"
            or isinstance(node.func, ast.Name)
            and node.func.id in {"pre_save", "post_save", "pre_init", "post_init"}
        )
        for node in ast.walk(tree)
    )


def _django_model_signal_provider(canonical):
    return canonical == "django.db.models.signals" or (
        isinstance(canonical, str) and canonical.startswith("django.db.models.signals.")
    )


def _django_model_signal_registration_clear(index, path):
    tree = index["modules"].get(path)
    if tree is None:
        return False
    imports = _django_imports(index, path)
    if imports is None:
        return _django_ambiguous_signal_calls_clear(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if _django_model_signal_provider(imports.get(node.id)):
                return False
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            if _django_model_signal_provider(_django_expr(index, path, node)):
                return False
        if isinstance(node, ast.Call) and _django_signal_import_call(index, path, node):
            return False
    return True


def _django_signal_import_call(index, path, call):
    canonical = _django_expr(index, path, call.func)
    if canonical not in {
        "importlib.import_module",
        "__import__",
        "builtins.__import__",
    }:
        return False
    return bool(
        call.args
        and isinstance(call.args[0], ast.Constant)
        and _django_model_signal_provider(call.args[0].value)
    )


def _django_import_targets(index, path, tree):
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    if tree is not index["modules"].get(path):
        return None
    package = _django_package(index, path)
    if package is None:
        return None
    result = {}
    for statement in tree.body:
        rows = _django_import_rows(statement, package)
        if rows is None:
            return None
        for bound, target in rows:
            occurrences = binding_occurrences(tree.body, bound)
            if (
                len(occurrences) != 1
                or occurrences[0] is not statement
                or bound in result
            ):
                return None
            result[bound] = target
    return result


def _django_imports(index, path):
    if path in index["imports"]:
        return index["imports"][path]
    tree = index["modules"].get(path)
    if tree is None or not index["source"].validate(path):
        return None
    answer = _django_import_targets(index, path, tree)
    index["imports"][path] = answer
    return answer


def _django_expr(index, path, node, function=None):
    if isinstance(node, ast.Name):
        imports = _django_imports(index, path)
        if imports is None:
            return None
        if node.id in imports:
            if function is not None:
                from .credential_role_constructor_provider_audit_base import (
                    binding_occurrences,
                )

                if binding_occurrences(function.body, node.id):
                    return None
                args = [
                    *function.args.posonlyargs,
                    *function.args.args,
                    *function.args.kwonlyargs,
                ]
                if (
                    any(arg.arg == node.id for arg in args)
                    or (function.args.vararg and function.args.vararg.arg == node.id)
                    or (function.args.kwarg and function.args.kwarg.arg == node.id)
                ):
                    return None
            return imports[node.id]
        return None
    if isinstance(node, ast.Attribute):
        base = _django_expr(index, path, node.value, function)
        return f"{base}.{node.attr}" if base else None
    return None


def _django_source_function(index, path, expression, function=None):
    canonical = _django_expr(index, path, expression, function)
    if not canonical:
        return None
    module, _, name = canonical.rpartition(".")
    if not module:
        module, name = _django_name(index, path), canonical
    target_path, tree = _django_mod(index, module)
    if tree is None:
        return None
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    rows = [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == name
    ]
    bindings = binding_occurrences(tree.body, name)
    if len(rows) != 1 or len(bindings) != 1 or bindings[0] is not rows[0]:
        return None
    return target_path, rows[0]


def _direct_named_assignments(owner, name):
    rows = []
    for statement in owner.body:
        target = None
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target = statement.targets[0]
        elif isinstance(statement, ast.AnnAssign):
            target = statement.target
        if isinstance(target, ast.Name) and target.id == name:
            rows.append((statement, statement.value))
    return rows


def _django_assignment(tree, name):
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    bindings = binding_occurrences(tree.body, name)
    rows = _direct_named_assignments(tree, name)
    return rows if len(rows) == len(bindings) else []


def _django_builtins_unshadowed(index, path, names):
    tree = index["modules"].get(path)
    if tree is None:
        return False
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    return not any(binding_occurrences(tree.body, name) for name in names)


def _django_dict_value(node, key):
    if not isinstance(node, ast.Dict):
        return None
    found = [
        value
        for item, value in zip(node.keys, node.values)
        if isinstance(item, ast.Constant) and item.value == key
    ]
    return found[0] if len(found) == 1 else None


def _django_setting_facts(index):
    settings_path, settings_tree = _django_mod(index, index["runner"])
    if settings_tree is None:
        return None
    db_rows = _django_assignment(settings_tree, "DATABASES")
    app_rows = _django_assignment(settings_tree, "OAUTH2_PROVIDER_APPLICATION_MODEL")
    installed_rows = _django_assignment(settings_tree, "INSTALLED_APPS")
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    if (
        len(db_rows) != 1
        or len(app_rows) < 1
        or not installed_rows
        or binding_occurrences(settings_tree.body, "OAUTH2_PROVIDER")
    ):
        return None
    db = db_rows[0][1]
    default = _django_dict_value(db, "default")
    engine = _django_dict_value(default, "ENGINE")
    name = _django_dict_value(default, "NAME")
    if not (
        isinstance(db, ast.Dict)
        and len(db.keys) == 1
        and isinstance(engine, ast.Constant)
        and engine.value == "django.db.backends.sqlite3"
        and isinstance(name, ast.Constant)
        and name.value == ":memory:"
    ):
        return None
    configured = []
    for _, value in app_rows:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return None
        configured.append(value.value)
    if not configured or len(set(configured)) != 1 or "." not in configured[0]:
        return None
    app_label, model_name = configured[0].split(".", 1)
    apps = installed_rows[0][1]
    installed = {
        item.value
        for item in ast.walk(apps)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    }
    if app_label not in installed:
        return None
    if _django_settings_mutated(settings_tree):
        return None
    return settings_path, settings_tree, app_label, model_name


def _django_settings_mutated(tree):
    protected = {
        "DATABASES",
        "OAUTH2_PROVIDER_APPLICATION_MODEL",
        "INSTALLED_APPS",
        "OAUTH2_PROVIDER",
    }
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.ctx, (ast.Store, ast.Del))
            and node.attr in protected
        ):
            return True
        if isinstance(node, ast.Subscript) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            if _django_settings_reference(node.value, protected):
                return True
        if isinstance(node, ast.Call):
            if any(
                _django_settings_reference(argument, protected)
                for argument in [*node.args, *(item.value for item in node.keywords)]
            ) or _django_settings_reference(node.func, protected):
                return True
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            if _django_settings_reference(getattr(node, "value", None), protected):
                return True
    return False


def _django_settings_reference(node, protected):
    return isinstance(node, ast.AST) and (
        _root_name(node) in protected
        or any(
            isinstance(part, ast.Attribute)
            and part.attr in protected
            or isinstance(part, ast.Name)
            and part.id in protected
            for part in ast.walk(node)
        )
    )


def _django_factory_model_call(index, path, function):
    body = list(function.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body.pop(0)
    if (
        len(body) != 1
        or not isinstance(body[0], ast.Return)
        or not isinstance(body[0].value, ast.Call)
    ):
        return None
    call = body[0].value
    if (
        len(call.args) != 1
        or call.keywords
        or _django_expr(index, path, call.func, function)
        != "django.apps.apps.get_model"
    ):
        return None
    model_arg = call.args[0]
    if (
        not isinstance(model_arg, ast.Attribute)
        or model_arg.attr != "APPLICATION_MODEL"
        or not isinstance(model_arg.value, ast.Name)
    ):
        return None
    return call


def _django_class(index, path, name):
    tree = index["modules"].get(path)
    if tree is None or not index["source"].validate(path):
        return None
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    rows = [
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == name
    ]
    bindings = binding_occurrences(tree.body, name)
    return (
        rows[0]
        if len(rows) == 1 and len(bindings) == 1 and bindings[0] is rows[0]
        else None
    )


def _django_class_chain(index, path, cls, terminal):
    chain, current_path, current, seen = [], path, cls, set()
    while current is not None and len(chain) < 16:
        key = (current_path, current.name)
        if key in seen or len(current.bases) != 1:
            return None
        seen.add(key)
        chain.append((current_path, current.name, current))
        base = current.bases[0]
        canonical = _django_expr(index, current_path, base)
        if canonical == terminal:
            return chain
        resolved = _django_base_class(index, current_path, base, canonical)
        if resolved is None:
            return None
        current_path, current = resolved
    return None


def _django_base_class(index, path, base, canonical):
    if isinstance(base, ast.Name):
        local = _django_class(index, path, base.id)
        if local is not None:
            return path, local
    if not canonical:
        return None
    module, _, name = canonical.rpartition(".")
    target_path, _ = _django_mod(index, module)
    owner = _django_class(index, target_path, name) if target_path else None
    return (target_path, owner) if owner is not None else None


def _django_assignment_from_class(cls, name):
    return [value for _, value in _direct_named_assignments(cls, name)]


def _django_test_function(index, path, assignment):
    parents = index["source"].parents[path]
    current = parents.get(id(assignment))
    while current is not None and not isinstance(
        current, (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        current = parents.get(id(current))
    if (
        current is None
        or parents.get(id(current)) is not index["modules"][path]
        or not current.name.startswith("test_")
    ):
        return None
    if any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        and node is not current
        for stmt in current.body
        for node in ast.walk(stmt)
    ):
        return None
    args = [*current.args.posonlyargs, *current.args.args]
    if not any(arg.arg == "client" for arg in args):
        return None
    if any(
        arg.arg == "client" and arg is not args[0] for arg in current.args.kwonlyargs
    ):
        return None
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    if binding_occurrences(current.body, "client"):
        return None
    imports = _django_imports(index, path)
    if (
        not imports
        or any(
            _django_expr(
                index, path, (item.func if isinstance(item, ast.Call) else item)
            )
            == "pytest.mark.django_db"
            for item in current.decorator_list
        )
        is False
    ):
        return None
    if not _django_test_module_client_fixture_safe(index, path):
        return None
    return current


def _django_test_module_client_fixture_safe(index, path):
    tree = index["modules"].get(path)
    return tree is not None and all(
        _django_fixture_decorators_safe(index, path, statement)
        for statement in tree.body
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
    )


def _django_fixture_decorators_safe(index, path, function):
    for decorator in function.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if _django_expr(index, path, target) != "pytest.fixture":
            continue
        fixture_name = function.name
        if isinstance(decorator, ast.Call):
            names = [
                keyword.value for keyword in decorator.keywords if keyword.arg == "name"
            ]
            if names and (
                len(names) != 1
                or not isinstance(names[0], ast.Constant)
                or not isinstance(names[0].value, str)
            ):
                return False
            if names:
                fixture_name = names[0].value
        if fixture_name == "client":
            return False
    return True


def _django_form_helper_data_parameter(index, path, function, signature):
    imports = _django_imports(index, path)
    posts = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "post"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == signature[0].arg
    ]
    if len(posts) != 1 or not imports:
        return None
    data = next((kw.value for kw in posts[0].keywords if kw.arg == "data"), None)
    if (
        not isinstance(data, ast.Call)
        or _django_expr(index, path, data.func, function) != "urllib.parse.urlencode"
        or not data.args
    ):
        return None
    candidate = data.args[0]
    param = (
        candidate.values[0].id
        if isinstance(candidate, ast.BoolOp)
        and isinstance(candidate.op, ast.Or)
        and candidate.values
        and isinstance(candidate.values[0], ast.Name)
        else candidate.id
        if isinstance(candidate, ast.Name)
        else None
    )
    if param is None or any(
        isinstance(node, ast.Name)
        and node.id == param
        and isinstance(node.ctx, (ast.Store, ast.Del))
        for node in ast.walk(function)
    ):
        return None
    return param if any(item.arg == param for item in signature) else None


def _django_candidate_binding(index, path, line, value):
    source = index["source"]
    tree = index["modules"].get(path)
    if tree is None or not source.validate(path):
        return None, "source bytes and captured AST did not validate"
    candidates = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and node.lineno == line
        and isinstance(node.value, str)
        and node.value == value
    ]
    if len(candidates) != 1:
        return None, "literal does not identify one captured declaration"
    literal = candidates[0]
    assignment = source.parents[path].get(id(literal))
    targets = (
        assignment.targets
        if isinstance(assignment, ast.Assign)
        else [assignment.target]
        if isinstance(assignment, ast.AnnAssign)
        else []
    )
    if (
        len(targets) != 1
        or not isinstance(targets[0], ast.Name)
        or assignment.value is not literal
    ):
        return None, "only direct function-local string bindings are in scope"
    return (literal, assignment, targets[0].id), None


def _django_model_capability_uses_closed(
    index, path, function, name, create, app_label, model_name
):
    model_receiver = (
        create.func.value.value
        if isinstance(create.func, ast.Attribute)
        and isinstance(create.func.value, ast.Attribute)
        else None
    )
    if not isinstance(model_receiver, ast.Name) or model_receiver.id != name:
        return False
    loads = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Name)
        and node.id == name
        and isinstance(node.ctx, ast.Load)
    ]
    if model_receiver not in loads:
        return False
    model_path, _ = _django_mod(index, app_label + ".models")
    cls = _django_class(index, model_path, model_name) if model_path else None
    chain = (
        _django_class_chain(index, model_path, cls, "django.db.models.Model")
        if cls
        else None
    )
    if chain is None:
        return False
    return all(
        node is model_receiver
        or _django_literal_class_projection(index, path, chain, node)
        for node in loads
    )


def _django_literal_class_projection(index, path, chain, node):
    parent = index["source"].parents[path].get(id(node))
    if not isinstance(parent, ast.Attribute) or parent.value is not node:
        return False
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    for _, _, owner in chain:
        bindings = binding_occurrences(owner.body, parent.attr)
        if not bindings:
            continue
        if len(bindings) != 1:
            return False
        values = _django_assignment_from_class(owner, parent.attr)
        return (
            len(values) == 1
            and isinstance(values[0], ast.Constant)
            and type(values[0].value) in {str, int, float, bool, bytes, type(None)}
        )
    return False


def _django_evidence_record(index, path, value, literal, witness):
    raw = index["source"].source_bytes[path]
    relative = index["source"].relative(path)
    return {
        "eligible": True,
        "classification": "TEST_OWNED_LOCAL_FIXTURE",
        "source": relative,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
        "declaration_span": [
            literal.lineno,
            literal.col_offset,
            getattr(literal, "end_lineno", literal.lineno),
            getattr(literal, "end_col_offset", literal.col_offset),
        ],
        "inventory_sha256": index["inventory_sha256"],
        "runner_config_sha256": index["config_hashes"],
        "settings_module": index["runner"],
        "witness_count": 2,
        "modeled_effects": [
            "pytest-django test marked for database access",
            "SQLite in-memory test database",
            "resolved configured Django model created with this local credential binding",
            "same binding placed in a source-resolved local test-client form request",
        ],
        "authority": {
            "kind": "synthetic Django test model",
            **witness["model_facts"],
            "factory": witness["factory_name"],
            "configured_model": witness["configured_model"],
        },
        "origin": "function-local fixed string literal",
        "transport": {
            "local_exercise": witness["request_kind"],
            "other_transports": "UNASSESSED",
            "exclusivity": "UNASSESSED",
        },
        "runtime_assurance": "INCOMPLETE",
        "captured_repo_only": True,
    }


def _jwt_local_data_expression(value):
    if isinstance(value, ast.Constant):
        return value.value is None or type(value.value) in {
            str,
            bytes,
            int,
            float,
            bool,
        }
    if isinstance(value, ast.Dict):
        return all(
            key is not None
            and _jwt_local_data_expression(key)
            and _jwt_local_data_expression(item)
            for key, item in zip(value.keys, value.values)
        )
    if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        return all(_jwt_local_data_expression(item) for item in value.elts)
    return False


def _jwt_payload_initial_index(name, owner, fixture_owned):
    stores = [
        node
        for node in ast.walk(owner)
        if isinstance(node, ast.Name)
        and node.id == name
        and isinstance(node.ctx, (ast.Store, ast.Del))
    ]
    if fixture_owned:
        if stores:
            return None
        definition_index = -1
    elif len(stores) != 1:
        return None
    definitions = [
        (index, statement)
        for index, statement in enumerate(owner.body)
        if isinstance(statement, (ast.Assign, ast.AnnAssign))
        and any(
            isinstance(target, ast.Name) and target.id == name
            for target in (
                statement.targets
                if isinstance(statement, ast.Assign)
                else [statement.target]
            )
        )
    ]
    if not fixture_owned:
        if len(definitions) != 1:
            return None
        definition_index, definition = definitions[0]
        definition_targets = (
            definition.targets
            if isinstance(definition, ast.Assign)
            else [definition.target]
        )
        if stores[0] not in definition_targets or not _jwt_local_data_expression(
            definition.value
        ):
            return None
    return definition_index


def _jwt_bound_argument(call, position, names):
    values = ([call.args[position]] if len(call.args) > position else []) + [
        item.value for item in call.keywords if item.arg in names
    ]
    return values[0] if len(values) == 1 else None


def _jwt_crypto_result_is_closed(call, owner, parents):
    parent = parents.get(call)
    if isinstance(parent, ast.Assign) and parent.value is call:
        return len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name)
    if isinstance(parent, ast.AnnAssign) and parent.value is call:
        return isinstance(parent.target, ast.Name)
    if isinstance(parent, ast.Expr) and parent.value is call:
        return True
    while parent is not None and parent is not owner:
        if isinstance(
            parent,
            (
                ast.Return,
                ast.Yield,
                ast.YieldFrom,
                ast.Call,
                ast.Attribute,
                ast.Subscript,
                ast.Dict,
                ast.List,
                ast.Tuple,
                ast.Set,
            ),
        ):
            return False
        if isinstance(parent, ast.Assert):
            return True
        if not isinstance(parent, (ast.Compare, ast.BoolOp, ast.UnaryOp)):
            return False
        parent = parents.get(parent)
    return False


def _jwt_derived_results_are_closed(owner, receiver, parent_map) -> bool:
    for item in ast.walk(owner):
        targets = (
            item.targets
            if isinstance(item, ast.Assign)
            else [item.target]
            if isinstance(item, ast.AnnAssign)
            else []
        )
        value = getattr(item, "value", None)
        if not (
            len(targets) == 1
            and isinstance(targets[0], ast.Name)
            and isinstance(value, ast.Call)
            and isinstance(value.func, ast.Attribute)
            and isinstance(value.func.value, ast.Name)
            and value.func.value.id == receiver
            and value.func.attr in {"encode", "decode"}
        ):
            continue
        target = targets[0]
        uses = [
            node
            for node in ast.walk(owner)
            if isinstance(node, ast.Name) and node.id == target.id
        ]
        if [node for node in uses if isinstance(node.ctx, (ast.Store, ast.Del))] != [
            target
        ]:
            return False
        if not all(
            _jwt_derived_load_is_closed(name, value.func.attr, receiver, parent_map)
            for name in uses
            if not isinstance(name.ctx, ast.Store)
        ):
            return False

    return True


def _jwt_derived_load_is_closed(name, role, receiver, parent_map):
    if not isinstance(name.ctx, ast.Load):
        return False
    parent = parent_map.get(name)
    if role == "encode":
        return bool(
            isinstance(parent, ast.Call)
            and isinstance(parent.func, ast.Attribute)
            and isinstance(parent.func.value, ast.Name)
            and parent.func.value.id == receiver
            and parent.func.attr == "decode"
            and _jwt_bound_argument(parent, 0, {"jwt", "msg"}) is name
        )
    while parent is not None and not isinstance(parent, ast.Assert):
        if isinstance(parent, (ast.Return, ast.Yield, ast.YieldFrom, ast.Call)):
            return False
        parent = parent_map.get(parent)
    return isinstance(parent, ast.Assert)


def _closed_jwt_test_evidence(
    relative, node, target, owner, module, fixture, operation
):
    source_context = module._security_source_context
    root, sources = source_context
    source_sha = getattr(module, "_oracle_source_sha256", None)
    provider_module = _JWT_TEST_FIXTURE_TYPES[fixture.name].rsplit(".", 1)[0]
    provider_path = Path(*provider_module.split(".")).with_suffix(".py")
    provider_source = root / provider_path
    provider_sha = hashlib.sha256(sources[provider_source]).hexdigest()
    source_rows = sorted(
        (path.relative_to(root).as_posix(), hashlib.sha256(raw).hexdigest())
        for path, raw in sources.items()
        if isinstance(raw, bytes)
    )
    workspace_sha = getattr(module, "_security_workspace_sources_sha256", None)
    if not isinstance(workspace_sha, str):
        workspace_sha = hashlib.sha256(
            json.dumps(source_rows, separators=(",", ":")).encode()
        ).hexdigest()
    evidence = {
        "schema": "factory.jwt-local-crypto-test-primitive.v1",
        "disposition": "PROVEN_LOCAL_CRYPTO_TEST_PRIMITIVE",
        "source_path": relative,
        "source_sha256": source_sha,
        "workspace_sources_sha256": workspace_sha,
        "provider_path": provider_path.as_posix(),
        "provider_sha256": provider_sha,
        "declaration_span": _evidence_node_span(node),
        "test_owner": owner.name,
        "fixture_provider": fixture.name,
        "authority_role": "TEST_OWNED_SYNTHETIC_SIGNING_AUTHORITY",
        "transport_role": "UNASSESSED",
        "runtime_assurance": "INCOMPLETE",
        "test_owner_span": _evidence_node_span(owner),
        "provider_allocation_span": _evidence_node_span(fixture.body[0].value),
        "runtime_executed": False,
    }
    evidence.update(
        operation_role="test_owned_local_crypto_operation",
        operation_kind=operation["kind"],
        crypto_call_spans=[_evidence_node_span(call) for call in operation["calls"]],
        input_source_spans=operation["inputs"],
    )
    return evidence


def _app_local_assignment(function, name):
    rows = _django_assignment(function, name)
    if len(rows) != 1:
        return None
    statement, _ = rows[0]
    return statement if isinstance(statement, ast.Assign) else None


def _app_literal_encoding(index, path, function, call):
    return (
        not call.keywords
        and len(call.args) <= 2
        and all(
            isinstance(arg, ast.Constant)
            and isinstance(arg.value, str)
            or _app_expression_name(index, path, arg, function)
            == "rest_framework.HTTP_HEADER_ENCODING"
            for arg in call.args
        )
    )


def _app_credential_lineage(index, path, function, expression, secret, seen=()):
    """Only explicit value-preserving encodings and cryptographic input edges."""
    if id(expression) in seen or len(seen) >= 24:
        return False
    seen = (*seen, id(expression))
    if isinstance(expression, ast.Name):
        if expression.id == secret:
            return True
        row = _app_local_assignment(function, expression.id)
        return bool(
            row
            and row.lineno < expression.lineno
            and _app_credential_lineage(index, path, function, row.value, secret, seen)
        )
    if isinstance(expression, ast.BinOp):
        return isinstance(expression.op, ast.Add) and any(
            _app_hash_derived(index, path, function, child, secret, seen)
            for child in (expression.left, expression.right)
        )
    if isinstance(expression, (ast.JoinedStr, ast.FormattedValue)):
        return any(
            _app_credential_lineage(index, path, function, child, secret, seen)
            for child in ast.iter_child_nodes(expression)
        )
    if not isinstance(expression, ast.Call):
        return False
    if isinstance(expression.func, ast.Attribute) and expression.func.attr in {
        "encode",
        "decode",
    }:
        return _app_literal_encoding(
            index, path, function, expression
        ) and _app_credential_lineage(
            index, path, function, expression.func.value, secret, seen
        )
    canonical = _app_expression_name(index, path, expression.func, function)
    if canonical in {"base64.b64encode", "base64.b64decode"}:
        return (
            len(expression.args) == 1
            and not expression.keywords
            and _app_credential_lineage(
                index, path, function, expression.args[0], secret, seen
            )
        )
    if canonical == "hashlib.pbkdf2_hmac":
        return (
            len(expression.args) == 4
            and not expression.keywords
            and _app_exact_raw_credential(
                index, path, function, expression.args[1], secret, seen
            )
        )
    return False


def _app_consumer_roots(index, path, function, secret, witness):
    roots = []
    for role, operation in witness.items():
        if role in {"additional_requests", "verified_password_calls"}:
            continue
        if isinstance(operation, (ast.Assign, ast.AnnAssign)):
            expression = operation.value
            if _app_credential_lineage(index, path, function, expression, secret):
                roots.append((role, expression))
            continue
        if not isinstance(operation, ast.Call):
            continue
        if role == "header":
            expressions = [
                keyword.value
                for keyword in operation.keywords
                if keyword.arg == "HTTP_AUTHORIZATION"
            ]
        elif role == "request":
            expressions = _app_request_secret_values(operation)
        else:
            expressions = [
                *operation.args,
                *(item.value for item in operation.keywords),
            ]
        roots.extend(
            (role, expression)
            for expression in expressions
            if _app_credential_lineage(index, path, function, expression, secret)
        )
    for operation in witness.get("additional_requests", ()):
        roots.extend(
            ("request", expression)
            for expression in _app_request_secret_values(operation)
            if _app_credential_lineage(index, path, function, expression, secret)
        )
    for operation in witness.get("verified_password_calls", ()):
        roots.extend(
            ("verification", expression)
            for expression in operation.args[:1]
            if _app_credential_lineage(index, path, function, expression, secret)
        )
    return roots


def _app_request_secret_values(operation):
    return [
        value
        for keyword in operation.keywords
        if keyword.arg in {"data", "json"} and isinstance(keyword.value, ast.Dict)
        for key, value in zip(keyword.value.keys, keyword.value.values)
        if isinstance(key, ast.Constant)
        and key.value in {"password", "old_password", "new_password"}
    ]


def _app_has_dynamic_scope(index, path, function, nodes):
    dynamic_calls = {
        "globals",
        "locals",
        "vars",
        "eval",
        "exec",
        "compile",
        "getattr",
        "setattr",
        "delattr",
        "_getframe",
        "currentframe",
        "stack",
        "walk_stack",
    }
    namespace_names = {
        "__builtins__",
        "__globals__",
        "__dict__",
        "_getframe",
        "currentframe",
        "f_locals",
        "f_globals",
        "f_builtins",
        "gi_frame",
        "cr_frame",
        "ag_frame",
        "tb_frame",
    }
    return (
        any(isinstance(node, (ast.Global, ast.Nonlocal)) for node in nodes)
        or any(
            isinstance(node, ast.Attribute)
            and (node.attr.startswith("_") or node.attr in namespace_names)
            for node in nodes
        )
        or any(
            isinstance(node, ast.Name) and node.id in namespace_names for node in nodes
        )
        or any(
            isinstance(node, ast.Call)
            and _app_dynamic_callable(index, path, function, node.func, dynamic_calls)
            for node in nodes
        )
    )


def _app_dynamic_callable(index, path, function, expression, dynamic_calls, seen=()):
    if id(expression) in seen or len(seen) >= 8:
        return False
    seen = (*seen, id(expression))
    if isinstance(expression, (ast.Call, ast.Subscript)):
        return True
    if isinstance(expression, ast.Attribute):
        canonical = _app_expression_name(index, path, expression, function)
        return expression.attr in dynamic_calls or canonical in {
            *(f"builtins.{name}" for name in dynamic_calls),
            "sys._getframe",
            "inspect.currentframe",
            "inspect.stack",
            "traceback.walk_stack",
        }
    if not isinstance(expression, ast.Name):
        return False
    if expression.id in dynamic_calls:
        return True
    canonical = _app_expression_name(index, path, expression, function)
    if canonical in {
        *(f"builtins.{name}" for name in dynamic_calls),
        "sys._getframe",
        "inspect.currentframe",
        "inspect.stack",
        "traceback.walk_stack",
    }:
        return True
    assignment = _app_local_assignment(function, expression.id)
    return bool(
        assignment
        and _app_dynamic_callable(
            index, path, function, assignment.value, dynamic_calls, seen
        )
    )


def _app_exact_raw_credential(index, path, function, expression, secret, seen=()):
    if id(expression) in seen or len(seen) >= 24:
        return False
    seen = (*seen, id(expression))
    if isinstance(expression, ast.Name):
        if expression.id == secret:
            return True
        row = _app_local_assignment(function, expression.id)
        return bool(
            row
            and _app_exact_raw_credential(
                index, path, function, row.value, secret, seen
            )
        )
    return bool(
        isinstance(expression, ast.Call)
        and isinstance(expression.func, ast.Attribute)
        and expression.func.attr in {"encode", "decode"}
        and _app_literal_encoding(index, path, function, expression)
        and _app_exact_raw_credential(
            index, path, function, expression.func.value, secret, seen
        )
    )


def _app_hash_derived(index, path, function, expression, secret, seen=()):
    if id(expression) in seen or len(seen) >= 24:
        return False
    seen = (*seen, id(expression))
    if isinstance(expression, ast.Name):
        row = _app_local_assignment(function, expression.id)
        return bool(
            row and _app_hash_derived(index, path, function, row.value, secret, seen)
        )
    return bool(
        isinstance(expression, ast.Call)
        and _app_expression_name(index, path, expression.func, function)
        == "hashlib.pbkdf2_hmac"
        and len(expression.args) == 4
        and not expression.keywords
        and _app_exact_raw_credential(
            index, path, function, expression.args[1], secret, seen
        )
    )


def _app_active_call(index, path, function, call):
    parent = call
    parents = index["source"].parents[path]
    while not isinstance(parent, ast.stmt):
        if isinstance(
            parent,
            (
                ast.BoolOp,
                ast.IfExp,
                ast.Lambda,
                ast.ListComp,
                ast.SetComp,
                ast.DictComp,
                ast.GeneratorExp,
            ),
        ):
            return False
        parent = parents.get(id(parent))
        if parent is None:
            return False
    if parent not in function.body:
        return False
    position = function.body.index(parent)
    return not any(
        isinstance(node, ast.Return)
        for statement in function.body[:position]
        for node in ast.walk(statement)
    )


def _app_subscript_chain(node):
    keys = []
    while isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        keys.insert(0, node.slice.value)
        node = node.value
    return node, keys


def _app_member_chain(node):
    members = []
    while isinstance(node, ast.Attribute):
        members.insert(0, node.attr)
        node = node.value
    return [node.id, *members] if isinstance(node, ast.Name) else None


def _app_client_requests(function, receiver):
    return [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"post", "put", "patch"}
        and _app_member_chain(node.func.value) == receiver
    ]


def _app_provider_unchanged(index, path, function, canonical):
    """Related module/attribute writes and reflective replacement invalidate roles."""
    for node in ast.walk(function):
        if isinstance(node, ast.Attribute) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            value = _app_expression_name(index, path, node.value, function)
            if value and (
                canonical == value
                or canonical.startswith(value + ".")
                or value.startswith(canonical + ".")
            ):
                return False
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"setattr", "delattr"}
        ):
            if node.args and _app_expression_name(index, path, node.args[0], function):
                return False
    return True


def _app_exact_formatted_member(node, member):
    if isinstance(node, ast.JoinedStr):
        return any(
            isinstance(value, ast.FormattedValue)
            and value.format_spec is None
            and value.conversion == -1
            and _app_member_chain(value.value) == member
            for value in node.values
        )
    if not (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and isinstance(node.func.value, ast.Constant)
        and isinstance(node.func.value.value, str)
        and len(node.args) == 1
        and not node.keywords
    ):
        return False

    try:
        fields = [
            (name, spec, conversion)
            for _, name, spec, conversion in string.Formatter().parse(
                node.func.value.value
            )
            if name is not None
        ]
    except ValueError:
        return False
    return (
        fields in [[("", "", None)], [("0", "", None)]]
        and _app_member_chain(node.args[0]) == member
    )


def _app_basic_pair(function, expression, seen=()):
    if id(expression) in seen or len(seen) >= 24:
        return None
    seen = (*seen, id(expression))
    if isinstance(expression, ast.Name):
        row = _app_local_assignment(function, expression.id)
        return _app_basic_pair(function, row.value, seen) if row else None
    if isinstance(expression, ast.Call):
        if isinstance(expression.func, ast.Attribute) and expression.func.attr in {
            "encode",
            "decode",
        }:
            return _app_basic_pair(function, expression.func.value, seen)
        return (
            _app_basic_pair(function, expression.args[0], seen)
            if expression.args
            else None
        )
    if not isinstance(expression, ast.JoinedStr):
        return None
    values = expression.values
    if (
        len(values) == 3
        and isinstance(values[0], ast.FormattedValue)
        and isinstance(values[1], ast.Constant)
        and values[1].value == ":"
        and isinstance(values[2], ast.FormattedValue)
    ):
        if all(
            isinstance(values[n].value, ast.Name)
            and values[n].format_spec is None
            and values[n].conversion == -1
            for n in (0, 2)
        ):
            return values[0].value.id, values[2].value.id
    pairs = [
        _app_basic_pair(function, value.value, seen)
        for value in values
        if isinstance(value, ast.FormattedValue)
    ]
    pairs = [pair for pair in pairs if pair is not None]
    return pairs[0] if len(pairs) == 1 else None


def _app_drf_same_credentials(function, creation, header, secret):
    username = next(
        (kw.value for kw in creation.keywords if kw.arg == "username"), None
    )
    if (
        not isinstance(username, ast.Name)
        or _app_local_assignment(function, username.id) is None
    ):
        return False
    expression = next(
        (kw.value for kw in header.keywords if kw.arg == "HTTP_AUTHORIZATION"), None
    )
    return _app_basic_pair(function, expression) == (username.id, secret)


def _app_drf_enrollment(index, path, function, owner, secret):
    if not isinstance(owner, ast.ClassDef) or owner.decorator_list or owner.keywords:
        return None
    if (
        len(owner.bases) != 1
        or _app_expression_name(index, path, owner.bases[0])
        != "rest_framework.test.APITestCase"
    ):
        return None
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    if any(
        binding_occurrences(owner.body, name)
        for name in (
            "client",
            "client_class",
            "__init__",
            "__new__",
            "__getattribute__",
            "__getattr__",
            "run",
        )
    ):
        return None
    creates = [
        call
        for call in ast.walk(function)
        if isinstance(call, ast.Call)
        and _app_expression_name(index, path, call.func, function)
        == "django.contrib.auth.models.User.objects.create_user"
        and any(
            kw.arg == "password"
            and isinstance(kw.value, ast.Name)
            and kw.value.id == secret
            for kw in call.keywords
        )
    ]
    creates = [
        call for call in creates if _app_active_call(index, path, function, call)
    ]
    if len(creates) != 1 or not _app_provider_unchanged(
        index, path, function, "django.contrib.auth.models.User"
    ):
        return None
    # The Basic header must descend from this same password binding.
    headers = [
        call
        for call in ast.walk(function)
        if isinstance(call, ast.Call)
        and _app_member_chain(call.func) == ["self", "client", "credentials"]
        and any(
            kw.arg == "HTTP_AUTHORIZATION"
            and _app_credential_lineage(index, path, function, kw.value, secret)
            for kw in call.keywords
        )
    ]
    requests = _app_client_requests(function, ["self", "client"])
    if len(headers) != 1 or not requests or creates[0].lineno >= headers[0].lineno:
        return None
    requests = [call for call in requests if call.lineno > headers[0].lineno]
    if not requests or not _app_active_call(index, path, function, headers[0]):
        return None
    if not _app_drf_same_credentials(function, creates[0], headers[0], secret):
        return None
    return {
        "profile": "DRF_TEST_USER_ENROLLMENT",
        "creation": creates[0],
        "request": requests[0],
        "header": headers[0],
    }


def _app_source_function(index, path, expression, function=None):
    if _app_expression_name(index, path, expression, function) is None:
        return None
    selected = _app_source_symbol(index, path, expression, function)
    return (
        selected
        if selected is not None and isinstance(selected[1], ast.FunctionDef)
        else None
    )


def _app_flask_datastore_factory(index, path, function):
    """Resolve the returned Flask app and the parameter installed in its store slot."""
    returns = [node for node in function.body if isinstance(node, ast.Return)]
    if len(returns) != 1 or not isinstance(returns[0].value, ast.Name):
        return None
    name = returns[0].value.id
    rows = _django_assignment(index["modules"][path], name)
    if len(rows) != 1 or not isinstance(rows[0][1], ast.Call):
        return None
    if _app_expression_name(index, path, rows[0][1].func) != "flask.Flask":
        return None
    stores = []
    for node in function.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        root, keys = _app_subscript_chain(node.targets[0])
        if _app_member_chain(root) == [name, "config"] and keys == ["DATASTORE"]:
            stores.append(node.value)
    if len(stores) != 1 or not isinstance(stores[0], ast.Name):
        return None
    parameters = [arg.arg for arg in [*function.args.posonlyargs, *function.args.args]]
    return parameters.index(stores[0].id) if stores[0].id in parameters else None


def _app_fixture_store_profile(index, fixture_path, fixture):
    yields = [
        node.value.value
        for node in fixture.body
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Yield)
    ]
    if len(yields) != 1 or not isinstance(yields[0], ast.Name):
        return None
    allocation = _app_local_assignment(fixture, yields[0].id)
    if allocation is None or not isinstance(allocation.value, ast.Call):
        return None
    factory = _app_source_function(index, fixture_path, allocation.value.func, fixture)
    if factory is None:
        return None
    position = _app_flask_datastore_factory(index, *factory)
    if position is None or len(allocation.value.args) <= position:
        return None
    selected_store = allocation.value.args[position]
    if not isinstance(selected_store, ast.Name):
        return None
    store = _app_local_assignment(fixture, selected_store.id)
    if store is None or not isinstance(store.value, ast.Call):
        return None
    canonical = _app_expression_name(index, fixture_path, store.value.func, fixture)
    module, _, cls_name = (canonical or "").rpartition(".")
    cls_path, tree = _django_mod(index, module)
    if tree is None or _django_class(index, cls_path, cls_name) is None:
        return None
    return {
        "profile": "PYTEST_FLASK_TEST_STORE_ENROLLMENT",
        "creation": store,
        "provider_path": index["source"].relative(fixture_path),
        "factory_path": index["source"].relative(factory[0]),
    }


def _app_json_encoder_init(function):
    """Custom default handlers may register codecs without changing base encoding."""
    if function.args.kwarg is None:
        return False
    kwargs = function.args.kwarg.arg
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    if binding_occurrences(function.body, kwargs):
        return False
    forwards = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "__init__"
        and isinstance(node.func.value, ast.Call)
        and isinstance(node.func.value.func, ast.Name)
        and node.func.value.func.id == "super"
    ]
    if len(forwards) != 1:
        return False
    forward = forwards[0]
    if (
        forward.args
        or len(forward.keywords) != 1
        or forward.keywords[0].arg is not None
    ):
        return False
    if (
        not isinstance(forward.keywords[0].value, ast.Name)
        or forward.keywords[0].value.id != kwargs
    ):
        return False
    return _app_json_initializer_fields(function, forward.func.value)


def _app_json_initializer_fields(function, super_call):
    protected = {
        "encode",
        "iterencode",
        "__dict__",
        "__class__",
        "skipkeys",
        "sort_keys",
        "ensure_ascii",
        "allow_nan",
        "item_separator",
        "key_separator",
        "check_circular",
    }
    for node in ast.walk(function):
        if isinstance(node, ast.Attribute) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            if _app_member_chain(node.value) == ["self"] and node.attr in protected:
                return False
        if isinstance(node, ast.Call) and node is not super_call:
            if any(isinstance(arg, ast.Name) and arg.id == "self" for arg in node.args):
                return False
    return True


def _app_type_guard(expression, parameter, types):
    if isinstance(expression, ast.BoolOp) and isinstance(expression.op, ast.And):
        expression = expression.values[0]
    return (
        isinstance(expression, ast.Call)
        and isinstance(expression.func, ast.Name)
        and expression.func.id == "isinstance"
        and len(expression.args) == 2
        and isinstance(expression.args[0], ast.Name)
        and expression.args[0].id == parameter
        and isinstance(expression.args[1], ast.Name)
        and expression.args[1].id in types
    )


def _app_json_normalizer(index, path, function, node, parameter):
    if isinstance(node, ast.Name) and node.id == parameter:
        return True
    if (
        not isinstance(node, ast.Call)
        or len(node.args) != 1
        or not isinstance(node.args[0], ast.Name)
        or node.args[0].id != parameter
    ):
        return False
    selected = _app_source_symbol(index, path, node.func, function)
    if selected is None or not isinstance(selected[1], ast.FunctionDef):
        return False
    helper = selected[1]
    if len(helper.args.args) != 1 or len(helper.body) < 2:
        return False
    name = helper.args.args[0].arg
    first, last = helper.body[0], helper.body[-1]
    if not (
        isinstance(first, ast.If)
        and not first.orelse
        and _app_type_guard(first.test, name, {"dict"})
        and isinstance(last, ast.Return)
        and isinstance(last.value, ast.Name)
        and last.value.id == name
    ):
        return False
    if not all(
        isinstance(item, ast.If)
        and not item.orelse
        and _app_type_guard(item.test, name, {"list", "float"})
        for item in helper.body[1:-1]
    ):
        return False
    return _app_recursive_string_map(first.body, helper, name)


def _app_recursive_string_map(body, function, parameter):
    if (
        len(body) != 1
        or not isinstance(body[0], ast.Return)
        or not isinstance(body[0].value, ast.DictComp)
    ):
        return False
    comp = body[0].value
    if len(comp.generators) != 1:
        return False
    generator = comp.generators[0]
    if (
        not isinstance(generator.target, ast.Tuple)
        or len(generator.target.elts) != 2
        or generator.ifs
        or generator.is_async
    ):
        return False
    if not all(isinstance(part, ast.Name) for part in generator.target.elts):
        return False
    key, value = [part.id for part in generator.target.elts]
    return (
        isinstance(comp.key, ast.Name)
        and comp.key.id == key
        and isinstance(generator.iter, ast.Call)
        and not generator.iter.args
        and not generator.iter.keywords
        and _app_member_chain(generator.iter.func) == [parameter, "items"]
        and isinstance(comp.value, ast.Call)
        and isinstance(comp.value.func, ast.Name)
        and comp.value.func.id == function.name
        and len(comp.value.args) == 1
        and not comp.value.keywords
        and isinstance(comp.value.args[0], ast.Name)
        and comp.value.args[0].id == value
    )
