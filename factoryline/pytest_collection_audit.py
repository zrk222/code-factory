"""Pytest collection configuration and source-bound collection-hook admission."""

from __future__ import annotations

import ast
import configparser
import hashlib
import re
import shlex
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path, PurePosixPath
import yaml

from .fixture_scope_value_audit import (
    _MAKE_DESCRIPTORS,
    _captured_make_pytest_argv,
    _fixture_test_invocation_closed,
    captured_makefile_names as captured_makefile_names,
)
import json
from .fixture_scope_value_audit import (
    _HASH_PYTEST_NORECURSEDIRS,
    _hash_fixture_collection_path_clear,
    _reference_local_export,
)
from .runtime_audit_common import RuntimeAuditError
from .test_callback_closure import (
    record_prefetched_tree,
    SELECTION_HOOK as _SELECTION_HOOK,
    disables_external_plugin,
    split_inactive_collection_hooks,
)
from urllib.parse import urlsplit

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

_ADVISORY_COLLECTION = ContextVar("advisory_pytest_collection", default=False)
_UNAVAILABLE_COLLECTION_INPUTS = frozenset({"invalid", "oversized", "unreadable"})
_UNRESOLVED_CONFIG_REASONS = {
    "invalid": "malformed_collection_configuration",
    "oversized": "oversized_collection_configuration",
    "unreadable": "unreadable_collection_configuration",
    "unsupported": "unsupported_collection_configuration",
    "unmodeled-builtin-collection": "unmodeled_builtin_collection_options",
}


def pytest_collection_authoritative(identity):
    """Reject fixture authority for unknown or discovery-only collection."""
    return (identity or {}).get("collection_state") not in {"UNKNOWN", "DISCOVERY_ONLY"}


@contextmanager
def advisory_collection_context(enabled=True):
    """Let repository scans retain static results when collection is unknown."""
    token = _ADVISORY_COLLECTION.set(enabled is True)
    try:
        yield
    finally:
        _ADVISORY_COLLECTION.reset(token)


def _pytest_collection_settings(value=None):
    """Normalize captured pytest file, function, and class patterns."""
    from .review_audits import (
        _TEST_CLASS_PATTERNS,
        _TEST_FILE_PATTERNS,
        _TEST_FUNCTION_PATTERNS,
    )

    if isinstance(value, dict):
        return {
            "python_files": list(value.get("python_files", _TEST_FILE_PATTERNS)),
            "python_functions": list(
                value.get("python_functions", _TEST_FUNCTION_PATTERNS)
            ),
            "python_classes": list(value.get("python_classes", _TEST_CLASS_PATTERNS)),
        }
    files = (
        sorted(value)
        if isinstance(value, (set, frozenset))
        else list(_pytest_pattern_list(value))
        if value is not None
        else list(_TEST_FILE_PATTERNS)
    )
    return {
        "python_files": files,
        "python_functions": list(_TEST_FUNCTION_PATTERNS),
        "python_classes": list(_TEST_CLASS_PATTERNS),
    }


def _pytest_name_matches(name, patterns):
    """Apply pytest's prefix-or-glob rule used for function and class names."""
    return any(
        name.startswith(pattern)
        or (any(marker in pattern for marker in "*?[") and fnmatchcase(name, pattern))
        for pattern in patterns
    )


def _pytest_file_matches(relative, patterns):
    """Match basename globs and slash-containing globs against full paths."""
    path = Path(relative)
    normalized = path.as_posix()
    return any(
        fnmatchcase(normalized, pattern.replace("\\", "/"))
        if "/" in pattern or "\\" in pattern
        else fnmatchcase(path.name, pattern)
        for pattern in patterns
    )


def _pytest_test_disabled(node, parents, nodes):
    """Honor statically false module/class/function __test__ markers."""
    scopes = [
        nodes[0],
        *(
            parent
            for parent, _child in parents.get(id(node), ())
            if isinstance(parent, ast.ClassDef)
        ),
    ]
    return any(_pytest_scope_test_disabled(scope) for scope in scopes) or any(
        _pytest_function_test_disabled(statement, node.name)
        for scope in scopes
        for statement in getattr(scope, "body", ())
    )


def _pytest_scope_test_disabled(scope):
    for statement in getattr(scope, "body", ()):
        targets = (
            statement.targets
            if isinstance(statement, ast.Assign)
            else [statement.target]
            if isinstance(statement, ast.AnnAssign)
            else []
        )
        value = getattr(statement, "value", None)
        if (
            isinstance(value, ast.Constant)
            and value.value is False
            and any(
                isinstance(target, ast.Name) and target.id == "__test__"
                for target in targets
            )
        ):
            return True
    return False


def _pytest_function_test_disabled(statement, function_name):
    if not isinstance(statement, ast.Assign) or not (
        isinstance(statement.value, ast.Constant) and statement.value.value is False
    ):
        return False
    return any(
        isinstance(target, ast.Attribute)
        and target.attr == "__test__"
        and isinstance(target.value, ast.Name)
        and target.value.id == function_name
        for target in statement.targets
    )


_PYTEST_CONFIG_SECTIONS = (
    ("pytest.toml", "toml-pytest"),
    (".pytest.toml", "toml-pytest"),
    ("pytest.ini", "pytest"),
    (".pytest.ini", "pytest"),
    ("pyproject.toml", "pyproject"),
    ("tox.ini", "pytest"),
    ("setup.cfg", "tool:pytest"),
)

_UNMODELED_TEST_WORKFLOWS = frozenset(
    {".travis.yml", ".gitlab-ci.yml", "azure-pipelines.yml"}
)


def captured_test_configuration_names(paths):
    """Use the same selectors and unmodeled descriptors in both scan passes."""
    return {name for name, _ in _PYTEST_CONFIG_SECTIONS}.union(
        _UNMODELED_TEST_WORKFLOWS.intersection(paths)
    )


def unmodeled_test_workflow_paths(root):
    """Discover external workflow descriptors without interpreting their scripts."""
    return (
        name
        for name in sorted(_UNMODELED_TEST_WORKFLOWS)
        if (Path(root) / name).is_file() or (Path(root) / name).is_symlink()
    )


def _pytest_collection_config(root, source_files=None, *, allow_unknown=False):
    """Read the selected root config, with explicit uncertainty for static scans."""
    from .review_audits import (
        ReviewAuditError,
        _TEST_CLASS_PATTERNS,
        _TEST_FILE_PATTERNS,
        _TEST_FUNCTION_PATTERNS,
    )

    allow_unknown = allow_unknown or _ADVISORY_COLLECTION.get()
    defaults = set(_TEST_FILE_PATTERNS)
    for relative, section in _PYTEST_CONFIG_SECTIONS:
        result = _pytest_config_file(root, relative, section, defaults)
        if result is not None and result[1].get("state") != "absent-section":
            state = result[1].get("state")
            if state in _UNRESOLVED_CONFIG_REASONS and not allow_unknown:
                raise ReviewAuditError(
                    f"Cannot determine pytest test collection from {relative}: "
                    f"{'unsupported' if state == 'unmodeled-builtin-collection' else state} configuration."
                )
            patterns, identity = result
            identity = _pytest_collection_source_identity(
                root, identity, source_files, allow_unknown=allow_unknown
            )
            if not pytest_collection_authoritative(identity):
                patterns = set()
            return patterns, identity
    patterns, identity = (
        defaults,
        {
            "path": None,
            "state": "missing",
            "python_files": sorted(defaults),
            "python_functions": list(_TEST_FUNCTION_PATTERNS),
            "python_classes": list(_TEST_CLASS_PATTERNS),
        },
    )
    identity = _pytest_collection_source_identity(
        root, identity, source_files, allow_unknown=allow_unknown
    )
    return (
        set() if not pytest_collection_authoritative(identity) else patterns
    ), identity


def _admit_inactive_hooks(root, identity, hooks, trees, read_source):
    """Record hooks proven inert and return only those that may change selection."""
    if not any(hook.get("names") == [_SELECTION_HOOK] for hook in hooks):
        return identity, hooks
    try:
        raw = read_source(root, identity["path"]) if identity.get("path") else None
    except (OSError, RuntimeAuditError):
        raw = None
    flags = _configured_pytest_flags(raw, identity)
    hooks, inactive = split_inactive_collection_hooks(hooks, trees, flags)
    if inactive:
        identity = {**identity, "inactive_collection_hook_sources": inactive}
    return identity, hooks


def _pytest_collection_source_identity(
    root, identity, source_files=None, *, allow_unknown=False
):
    """Bind project-local collection hooks; reject them unless explicitly unknown."""
    from .review_audits import (
        ReviewAuditError,
        RuntimeAuditError,
        MAX_BYTES,
        _security_source_bytes,
        _security_source_files,
        sha256,
    )

    sources = []
    hooks = []
    conftest_trees = {}
    roots = identity.get("static_testpaths", ())
    profile = identity.get("static_discovery")
    discovered, doctests = [], []
    settings = _pytest_collection_settings(identity)
    files = _security_source_files(root) if source_files is None else source_files
    for path in files:
        relative = path.relative_to(root).as_posix()
        is_conftest = path.name == "conftest.py"
        is_test_module = _pytest_file_matches(relative, settings["python_files"])
        in_declared_root = any(relative.startswith(p + "/") for p in roots)
        is_doctest_module = (
            profile == "doctest" and in_declared_root and not is_conftest
        )
        if not (is_conftest or is_test_module or is_doctest_module):
            continue
        data = None
        try:
            data = _security_source_bytes(root, relative)
            if len(data) > MAX_BYTES:
                raise OSError("oversized hook source")
            tree = ast.parse(data, filename=relative)
            if not is_conftest:
                from .runtime_audit_stateful import remember_import_roots

                digest = sha256(data).hexdigest()
                remember_import_roots(tree, data, digest)
                record_prefetched_tree(path, data, digest, tree)
        except (
            SyntaxError,
            OSError,
            UnicodeError,
            RuntimeAuditError,
            RecursionError,
        ):
            if allow_unknown:
                hooks.append(_pytest_collection_source_gap(relative, data, MAX_BYTES))
                continue
            if is_conftest:
                raise ReviewAuditError(
                    f"Cannot determine pytest test collection from {relative}: "
                    "unreadable or invalid hook source."
                )
            continue
        found = _pytest_collection_hook_names(tree, is_conftest, is_test_module)
        if is_conftest:
            conftest_trees[relative] = tree
        discovered.extend(
            _pytest_discovery_source(
                relative, data, in_declared_root and is_test_module
            )
        )
        doctests.extend(
            _pytest_discovery_source(
                relative, data, is_doctest_module and _pytest_has_literal_doctest(tree)
            )
        )
        plugin_assignment = (is_conftest or is_test_module) and any(
            _pytest_plugin_declaration_active(node) for node in tree.body
        )
        hooks.extend(
            [
                {
                    "path": relative,
                    "sha256": sha256(data).hexdigest(),
                    "bytes": len(data),
                    "names": sorted(set(found)),
                    "pytest_plugins": plugin_assignment,
                }
            ]
            if found or plugin_assignment
            else []
        )
        sources.extend(
            [
                {
                    "path": relative,
                    "sha256": sha256(data).hexdigest(),
                    "bytes": len(data),
                }
            ]
            if is_conftest
            else []
        )
    identity, hooks = _admit_inactive_hooks(
        root, identity, hooks, conftest_trees, _security_source_bytes
    )
    if hooks and not allow_unknown:
        raise ReviewAuditError(
            "Cannot determine pytest test collection: custom collection hooks "
            "or pytest plugins are unsupported."
        )
    return _pytest_source_collection_report(
        identity, hooks, sources, discovered, doctests
    )


def _pytest_discovery_source(relative, raw, selected):
    return (
        [{"path": relative, "sha256": hashlib.sha256(raw).hexdigest()}]
        if selected
        else []
    )


def _pytest_has_literal_doctest(tree):
    return any(
        line.lstrip().startswith(">>> ")
        for node in ast.walk(tree)
        if isinstance(
            node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        )
        for line in (ast.get_docstring(node, clean=False) or "").splitlines()
    )


def _pytest_source_collection_report(identity, hooks, sources, discovered, doctests):
    input_state = identity.get("state")
    reason = _UNRESOLVED_CONFIG_REASONS.get(input_state)
    roots = identity.get("static_testpaths", ())
    if (
        roots
        and not hooks
        and all(
            any(row["path"].startswith(p + "/") for row in (*discovered, *doctests))
            for p in roots
        )
    ):
        return {
            **identity,
            "state": "declared-static",
            "collection_state": "DISCOVERY_ONLY",
            "mode": "static_pytest_discovery",
            "reason": f"{identity['static_discovery']}_execution_unverified",
            "python_files": [],
            "python_functions": [],
            "python_classes": [],
            "static_test_sources": sorted(discovered, key=lambda row: row["path"]),
            "static_doctest_sources": sorted(doctests, key=lambda row: row["path"]),
            "conftest_sources": sources,
        }
    unknown = bool(hooks or reason)
    if unknown:
        reason = reason or _pytest_collection_hook_gap_reason(hooks)
    if reason == "unavailable_collection_source":
        input_state = "unreadable"
    return {
        **identity,
        **(
            {
                "state": input_state
                if input_state in _UNAVAILABLE_COLLECTION_INPUTS
                else "unsupported",
                "collection_state": "UNKNOWN",
                "mode": {
                    True: "static_without_collection",
                    False: "security_only",
                }[bool(_ADVISORY_COLLECTION.get())],
                "reason": reason,
                "python_files": [],
                "python_functions": [],
                "python_classes": [],
                "collection_hook_sources": hooks,
            }
            if unknown
            else {}
        ),
        "conftest_sources": sources,
    }


def _pytest_collection_source_gap(relative, data, limit):
    row = {"path": relative, "names": [], "pytest_plugins": False}
    if data is None:
        return {**row, "state": "unavailable_source"}
    if len(data) > limit:
        return {**row, "state": "oversized_source", "bytes": len(data)}
    return {
        **row,
        "state": "unparseable_source",
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }


def _pytest_collection_hook_gap_reason(hooks):
    states = {hook.get("state") for hook in hooks}
    if states & {"unavailable_source", "oversized_source"}:
        return "unavailable_collection_source"
    if "unparseable_source" in states:
        return "unparseable_collection_source"
    return "custom_collection_hooks_or_pytest_plugins"


def _pytest_collection_hook_names(tree, is_conftest, is_test_module):
    from .review_audits import _FUNCTION_NODES, _PYTEST_COLLECTION_HOOKS

    found = []
    queue = deque([tree])
    while queue:
        node = queue.popleft()
        # Function declarations can nest in suites, never in expressions.
        queue.extend(
            child
            for child in ast.iter_child_nodes(node)
            if not isinstance(child, ast.expr)
        )
        if not isinstance(node, _FUNCTION_NODES):
            continue
        if (is_conftest and node.name in _PYTEST_COLLECTION_HOOKS) or (
            is_test_module and node.name == "pytest_generate_tests"
        ):
            found.append(node.name)
    return found


def _configured_pytest_flags(raw, identity):
    """Read addopts from the exact configuration already bound, or return None."""
    if identity.get("path") is None:
        return []
    if raw is None or hashlib.sha256(raw).hexdigest() != identity.get("sha256"):
        return None
    try:
        section = dict(_PYTEST_CONFIG_SECTIONS)[identity["path"]]
        options = _pytest_configuration_options(raw.decode("utf-8"), section)
    except (ValueError, KeyError, configparser.Error, RecursionError):
        return None
    if options is _ABSENT_PYTEST_SECTION:
        return []
    flags = options.get("addopts", []) if isinstance(options, dict) else None
    if isinstance(flags, str):
        try:
            return shlex.split(flags)  # pytest splits a string value the same way
        except ValueError:
            return None
    if not isinstance(flags, list) or not all(isinstance(x, str) for x in flags):
        return None
    return flags


def _pytest_plugin_declaration_active(node):
    if not isinstance(node, (ast.Assign, ast.AnnAssign)):
        return False
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    if not any(
        isinstance(target, ast.Name) and target.id == "pytest_plugins"
        for target in targets
    ):
        return False
    try:
        value = ast.literal_eval(node.value)
    except (ValueError, TypeError):
        return True
    return not (type(value) in {list, tuple} and len(value) == 0)


def _pytest_config_file(root, relative, section, defaults):
    from .review_audits import (
        MAX_BYTES,
        RuntimeAuditError,
        local_file,
    )

    try:
        path = local_file(root, relative)
        size = path.stat().st_size
        if size > MAX_BYTES:
            return set(), {"path": relative, "state": "oversized", "bytes": size}
        data = path.read_bytes()
    except RuntimeAuditError as exc:
        if exc.code == "E_SOURCE_MISSING":
            return None
        return set(), {"path": relative, "state": "unreadable"}
    except OSError:
        return set(), {"path": relative, "state": "unreadable"}
    return _pytest_config_data(data, relative, section, defaults)


def _pytest_config_data(data, relative, section, defaults):
    from .review_audits import (
        MAX_BYTES,
        _TEST_CLASS_PATTERNS,
        _TEST_FUNCTION_PATTERNS,
        sha256,
    )

    identity = {
        "path": relative,
        "sha256": sha256(data).hexdigest(),
        "bytes": len(data),
        "state": "read",
    }
    if len(data) > MAX_BYTES:
        return set(), {**identity, "state": "oversized"}
    try:
        text = data.decode("utf-8")
        configured = _pytest_pattern_value(text, section)
    except (UnicodeError, ValueError, configparser.Error, RecursionError):
        return set(), {**identity, "state": "invalid"}
    if configured is _INVALID_PYTEST_CONFIG:
        return set(), {**identity, "state": "invalid"}
    if configured is _UNSUPPORTED_PYTEST_CONFIG:
        return defaults, {**identity, "state": "unsupported"}
    if configured is _UNMODELED_BUILTIN_COLLECTION:
        options = _pytest_configuration_options(text, section)
        discovery = _pytest_static_discovery_options(options)
        if discovery is not None:
            identity.update(_pytest_patterns_from_options(options))
            identity["static_discovery"], identity["static_testpaths"] = discovery
        return defaults, {**identity, "state": "unmodeled-builtin-collection"}
    if configured is _ABSENT_PYTEST_SECTION:
        if relative in {"pytest.toml", ".pytest.toml", "pytest.ini", ".pytest.ini"}:
            identity.update(
                {
                    "python_files": sorted(defaults),
                    "python_functions": list(_TEST_FUNCTION_PATTERNS),
                    "python_classes": list(_TEST_CLASS_PATTERNS),
                }
            )
            return defaults, identity
        return defaults, {**identity, "state": "absent-section"}
    settings = (
        configured
        if configured is not None
        else {
            "python_files": sorted(defaults),
            "python_functions": list(_TEST_FUNCTION_PATTERNS),
            "python_classes": list(_TEST_CLASS_PATTERNS),
        }
    )
    return set(settings["python_files"]), {**identity, **settings}


def _pytest_pattern_value(text, section):
    options = _pytest_configuration_options(text, section)
    if not isinstance(options, dict):
        return options
    if not _supported_pytest_function_patterns(options):
        return _INVALID_PYTEST_CONFIG
    if _pytest_config_uses_custom_collection(options):
        return _pytest_custom_collection_state(options)
    return _pytest_patterns_from_options(options)


def _pytest_configuration_options(text, section):
    """Use the same raw option parser for collection and captured authority roles."""
    if section in {"pyproject", "toml-pytest"}:
        document = tomllib.loads(text)
        options = (
            document.get("pytest")
            if section == "toml-pytest"
            else document.get("tool", {}).get("pytest")
        )
        if options is None:
            return _ABSENT_PYTEST_SECTION
        if not isinstance(options, dict):
            return _INVALID_PYTEST_CONFIG
        options = options.get("ini_options", options)
        return options if isinstance(options, dict) else _INVALID_PYTEST_CONFIG
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read_string(text)
    if section not in parser:
        return _ABSENT_PYTEST_SECTION
    parser.defaults().clear()
    return dict(parser.items(section))


def _toml_pytest_pattern_value(text, section):
    return _pytest_pattern_value(text, section)


def _select_captured_pytest_configuration(captured, complete_precedence):
    """Choose the first authoritative root file and retain its raw options."""
    from .review_audits import _TEST_FILE_PATTERNS

    for name, section in _PYTEST_CONFIG_SECTIONS:
        if name not in captured:
            continue
        raw = captured[name]
        if not isinstance(raw, bytes):
            return None
        _files, identity = _pytest_config_data(
            raw, name, section, set(_TEST_FILE_PATTERNS)
        )
        if identity["state"] == "absent-section":
            continue
        if identity["state"] != "read":
            return None
        try:
            options = _pytest_configuration_options(raw.decode("utf-8"), section)
        except (UnicodeError, ValueError, configparser.Error):
            return None
        return identity, {} if options is _ABSENT_PYTEST_SECTION else options
    if complete_precedence is not True:
        return None
    return {"path": None, "state": "missing", **_pytest_collection_settings()}, {}


def captured_pytest_configuration(
    captured,
    *,
    source_role_only=False,
    include_tox_invocations=True,
    complete_precedence=False,
):
    """Select captured root configuration with collection's exact precedence."""
    if not isinstance(captured, dict):
        return None
    selected = _select_captured_pytest_configuration(captured, complete_precedence)
    if selected is None:
        return None
    identity, options = selected
    effective = _pytest_captured_invocation_options(
        captured,
        options,
        source_role_only=source_role_only,
        include_tox_invocations=include_tox_invocations,
    )
    return None if effective is None else {"identity": identity, "options": effective}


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


def captured_pytest_function_selected(
    source, path, function, documents, *, invocation_index=None
):
    """Match a function against explicit configuration and optional declared invocations."""
    from .import_context import application_configuration_names

    if invocation_index is None:
        selection = captured_pytest_configuration(documents)
        if selection is None:
            return False
        selector = _pytest_collection_settings(selection["identity"])
    else:
        if not isinstance(documents, dict):
            return False
        names = application_configuration_names(documents)
        configs = {name: raw for name, raw in documents.items() if name in names}
        if not all(isinstance(raw, bytes) for raw in configs.values()):
            return False
        sources = {source.relative(p): raw for p, raw in source.source_bytes.items()}
        sources.update(
            (name, raw)
            for name, raw in configs.items()
            if name.startswith(".github/workflows/")
        )
        identities = {
            name: {
                "path": name,
                "state": "read",
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw),
            }
            for name, raw in configs.items()
        }
        profile = captured_test_invocation_profile(
            invocation_index, configs, sources, configuration_identities=identities
        )
        if profile["status"] != "DECLARED" or profile["runner"] != "pytest":
            return False
        selector = profile["selector"]
        if selector["configuration"][
            "state"
        ] != "read" or not _captured_pytest_setup_closed(
            source, path, invocation_index
        ):
            return False
    return _pytest_file_matches(
        source.relative(path), selector["python_files"]
    ) and _pytest_name_matches(function.name, selector["python_functions"])


def _captured_pytest_setup_closed(source, path, index):
    from .mock_fixture_provenance import _app_expression_name

    for p, tree in source.snapshots.items():
        if (
            not source.validate(p)
            or p.name == "conftest.py"
            or _pytest_collection_hook_names(tree, False, True)
        ):
            return False
        if any(
            _pytest_plugin_declaration_active(n)
            or isinstance(n, (ast.Name, ast.Attribute))
            and getattr(n, "id", getattr(n, "attr", None)) in {"__test__", "pytestmark"}
            and isinstance(n.ctx, (ast.Store, ast.Del))
            for n in ast.walk(tree)
        ):
            return False
    for stmt in source.snapshots[path].body:
        if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if stmt.name in {"setup_module", "setUpModule", "setup_function"}:
            return False
        for decorator in stmt.decorator_list:
            if (
                not isinstance(decorator, ast.Call)
                or _app_expression_name(index, path, decorator.func) != "pytest.fixture"
            ):
                return False
            if decorator.args or any(
                k.arg in {None, "autouse"}
                and not (
                    k.arg == "autouse"
                    and isinstance(k.value, ast.Constant)
                    and k.value.value is False
                )
                for k in decorator.keywords
            ):
                return False
    return True


def _rejection_single_argument(fn):
    args = fn.args
    if len(args.args) == 1 and len(tuple(ast.iter_child_nodes(args))) == 1:
        return args.args[0].arg
    return None


def _rejection_assignment(stmt):
    match stmt:
        case ast.Assign(targets=[ast.Name(id=name)]) if not name.startswith("_"):
            return name
    return None


_PROJECTION_UNKNOWN = object()
_PROJECTION_SCALARS = {"bool", "str", "int", "float", "bytes", "NoneType"}


def _projection_exact(value):
    kind = "set" if isinstance(value, frozenset) else type(value).__name__
    return frozenset({kind}), value


def _projection_unknown(*kinds):
    return frozenset(kinds), _PROJECTION_UNKNOWN


def _projection_is(value, *kinds):
    return value is not None and value[0].issubset(kinds)


def _projection_join(left, right):
    return left if left == right else _projection_unknown(*(left[0] | right[0]))


def _projection_truth(value):
    return {False, True} if value[1] is _PROJECTION_UNKNOWN else {bool(value[1])}


class ConfigurationRejectionProjection:
    """Bounded abstract scalars; an unsupported reachable effect invalidates proof."""

    def __init__(
        self, resolve_provider, owner, config, receiver=None, *, resolve_guard=None
    ):
        self.resolve_provider, self.owner = resolve_provider, owner
        self.config, self.receiver = config, receiver
        self.resolve_guard = resolve_guard
        self.budget = 128

    def namespace(self, body, parent, *, fields=False):
        """Project distinct inert assignments without accepting unknown field values."""
        names = {}
        for stmt in body:
            name = _rejection_assignment(stmt)
            if name is None or name in names:
                return None
            value = self.value(stmt.value, {**parent, **names})
            if (
                value is None
                or fields
                and not _projection_is(value, *_PROJECTION_SCALARS, "set")
            ):
                return None
            names[name] = value
        return names

    def terminal(self, body, names=None, depth=0):
        """Require every modeled reachable path to end in the same rejection."""
        if depth > 12 or self.budget < len(body):
            return None
        self.budget -= len(body)
        names = dict(names or {})
        for i, stmt in enumerate(body):
            if (name := _rejection_assignment(stmt)) is not None:
                value = self.value(stmt.value, names)
                if value is None or name == self.receiver:
                    return None
                names[name] = value
            elif isinstance(stmt, ast.If):
                return self._conditional_terminal(stmt, body[i + 1 :], names, depth)
            else:
                return self._terminal_raise(stmt, names)
        return None

    def _conditional_terminal(self, stmt, continuation, names, depth):
        result = self.value(stmt.test, names)
        if result is None:
            result = self.guard(stmt.test, names)
        if not _projection_is(result, "bool"):
            return None
        outcomes = {
            self.terminal(
                [*(stmt.body if yes else stmt.orelse), *continuation], names, depth + 1
            )
            for yes in _projection_truth(result)
        }
        return next(iter(outcomes)) if len(outcomes) == 1 else None

    def _terminal_raise(self, stmt, names):
        match stmt:
            case ast.Raise(
                cause=None, exc=ast.Call(func=func, args=args, keywords=[])
            ) if (
                len(args) <= 1
                and self.provider(func, names) == "RuntimeError"
                and all(_projection_is(self.value(arg, names), "str") for arg in args)
            ):
                return stmt
        return None

    def guard(self, node, names):
        """Resolve a captured single-return guard for the selected receiver."""
        match node:
            case ast.Call(
                func=ast.Name(id=callee), args=[ast.Name(id=receiver)], keywords=[]
            ) if (
                self.resolve_guard is not None
                and receiver == self.receiver
                and callee not in names
            ):
                helper = self.resolve_guard(node.func, self.owner)
            case _:
                return None
        if (
            helper is None
            or len(helper.body) != 1
            or not isinstance(helper.body[0], ast.Return)
        ):
            return None
        receiver = _rejection_single_argument(helper)
        if receiver is None:
            return None
        return ConfigurationRejectionProjection(
            self.resolve_provider, helper, self.config, receiver
        ).value(helper.body[0].value, {})

    def provider(self, node, names):
        """Resolve the exact provider under the current owner and bindings."""
        return self.resolve_provider(self.owner, node, names)

    def value(self, node, names, depth=0):
        """Evaluate bounded scalar expressions while preserving unknown outcomes."""
        if depth > 24:
            return None

        def read(child):
            return self.value(child, names, depth + 1)

        match node:
            case ast.Name(id=name):
                return names.get(name)
            case ast.Call():
                return self.call(node, names, read)
            case ast.Compare(left=left, ops=[op], comparators=[right]):
                return self.compare(op, read(left), read(right))
            case ast.BoolOp(op=op, values=values):
                return self.boolean(op, values, read)
            case ast.IfExp(test=test, body=body, orelse=other):
                condition = read(test)
                if _projection_is(condition, "bool"):
                    values = [
                        read(body if yes else other)
                        for yes in _projection_truth(condition)
                    ]
                    if all(v is not None for v in values):
                        return _projection_join(values[0], values[-1])
            case _:
                return self.inert_value(node, read)
        return None

    @staticmethod
    def inert_value(node, read):
        """Project literal and structural values without executing captured code."""
        match node:
            case ast.Constant(value=value) if (
                type(value).__name__ in _PROJECTION_SCALARS
            ):
                return _projection_exact(value)
            case ast.Attribute(value=child, attr="parent") if _projection_is(
                read(child), "path"
            ):
                return _projection_unknown("path")
            case ast.Set(elts=items) if len(items) <= 128:
                from .review_audits import _constant_value

                value = _constant_value(node)
                if type(value) is set and all(type(item) is str for item in value):
                    return _projection_exact(frozenset(value))
            case ast.BinOp(left=left, op=op, right=right):
                shape = {ast.Div: ("path", "str"), ast.Mult: ("int", "int")}.get(
                    type(op)
                )
                if (
                    shape
                    and _projection_is(read(left), shape[0])
                    and _projection_is(read(right), shape[1])
                ):
                    return _projection_unknown(shape[0])
            case ast.JoinedStr(values=parts) if all(
                isinstance(p, ast.Constant)
                or isinstance(p, ast.FormattedValue)
                and p.conversion == -1
                and p.format_spec is None
                and _projection_is(read(p.value), "str", "int", "float", "path")
                for p in parts
            ):
                return _projection_unknown("str")
        return None

    def call(self, node, names, read):
        """Accept only modeled receiver lookups and canonical scalar operations."""
        if node.keywords:
            return None
        func, values = node.func, [read(n) for n in node.args]
        if any(v is None for v in values):
            return None  # Python evaluates lookup defaults even when the key exists.
        if self.receiver and ast.unparse(func) == self.receiver + ".config.get":
            return self._lookup(values)
        canonical = self.provider(func, names)
        if canonical == "os.environ.get":
            return self._lookup(values, environment=True)
        if len(values) == 1:
            return self.scalar_call(canonical, values[0])
        if not values and isinstance(func, ast.Attribute):
            return self._scalar_member(func.attr, read(func.value))
        return None

    def _lookup(self, values, *, environment=False):
        if len(values) not in (1, 2) or not _projection_is(values[0], "str"):
            return None
        if not environment:
            return self.config.get(
                values[0][1]
            )  # Other fields may have framework defaults.
        default = values[1] if len(values) == 2 else _projection_exact(None)
        if _projection_is(default, "str", "NoneType"):
            return _projection_join(_projection_unknown("str"), default)
        return None

    @staticmethod
    def scalar_call(name, value):
        """Project canonical scalar conversions with explicit accepted input kinds."""
        if name == "pathlib.Path" and _projection_is(value, "str", "path"):
            return _projection_unknown("path")
        if name == "str" and _projection_is(value, *_PROJECTION_SCALARS, "path"):
            return (
                _projection_unknown("str")
                if value[1] is _PROJECTION_UNKNOWN
                else _projection_exact(str(value[1]))
            )
        if name in {"int", "float"} and _projection_is(
            value, "int", "float", "bool", "str"
        ):
            return _projection_unknown(name)
        return None

    @staticmethod
    def _scalar_member(name, value):
        if name in {"strip", "lower", "upper"} and _projection_is(value, "str"):
            return (
                value
                if value[1] is _PROJECTION_UNKNOWN
                else _projection_exact(getattr(value[1], name)())
            )
        if name in {"resolve", "as_posix"} and _projection_is(value, "path"):
            return _projection_unknown("path" if name == "resolve" else "str")
        return None

    @staticmethod
    def compare(op, left, right):
        """Compare bounded scalar domains without granting arbitrary operator effects."""
        membership = isinstance(op, (ast.In, ast.NotIn))
        if membership:
            if not (_projection_is(left, "str") and _projection_is(right, "set")):
                return None
        elif not isinstance(op, (ast.Eq, ast.NotEq)) or not all(
            _projection_is(v, *_PROJECTION_SCALARS) for v in (left, right)
        ):
            return None
        first, second = left[1], right[1]
        if first is _PROJECTION_UNKNOWN or second is _PROJECTION_UNKNOWN:
            return _projection_unknown("bool")
        same = first in second if membership else first == second
        return _projection_exact(same != isinstance(op, (ast.NotEq, ast.NotIn)))

    @staticmethod
    def boolean(op, values, read):
        """Preserve short-circuit evaluation and join only modeled scalar outcomes."""
        result = read(values[0])
        keep = isinstance(op, ast.Or)
        for operand in values[1:]:
            if not _projection_is(result, *_PROJECTION_SCALARS):
                return None
            truth = _projection_truth(result)
            if truth == {keep}:
                return result
            right = read(operand)
            if right is None:
                return None
            if truth == {not keep}:
                result = right
                continue
            if _projection_is(result, "bool"):
                result = _projection_exact(keep)
            elif keep:
                result = _projection_unknown(*(result[0] - {"NoneType"}))
            result = _projection_join(result, right)
        return result


def captured_test_invocation_profile(
    index, configuration_bytes, invocation_sources, *, configuration_identities
):
    """Return DECLARED, NO_TEST_INVOCATION or UNRESOLVED for all captured workflows."""
    result = _captured_test_invocation_profile(
        index,
        configuration_bytes,
        invocation_sources,
        configuration_identities=configuration_identities,
    )
    if result is not None:
        return result
    return {
        "schema": "factory.captured-test-invocation-profile.v1",
        "status": "UNRESOLVED",
        "reason": "capture-or-invocation-closure-failed",
        "execution_status": "NOT_EXECUTED",
        "runner": None,
        "selector": None,
        "workflows": [],
        "invocations": [],
        "workflow_dispositions": [],
        "sources": {
            name: {
                "path": name,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw),
                "verification": "UNRESOLVED",
            }
            for name, raw in invocation_sources.items()
            if isinstance(name, str) and isinstance(raw, bytes)
        }
        if isinstance(invocation_sources, dict)
        else {},
        "deployment_assurance": "UNASSESSED",
    }


def _captured_test_invocation_profile(
    index, configuration_bytes, invocation_sources, *, configuration_identities
):
    """Bind captured workflow argv to one pytest or native Django test runner."""
    source_rows = _captured_profile_source_rows(
        index, configuration_bytes, invocation_sources, configuration_identities
    )
    if source_rows is None:
        return None
    source = index["source"]
    projected = _captured_workflow_projection(
        index, invocation_sources, configuration_identities, source
    )
    if projected is None:
        return None
    workflows, workflow_dispositions = projected
    if not workflows:
        unmodeled = sorted(_UNMODELED_TEST_WORKFLOWS.intersection(configuration_bytes))
        workflow_dispositions.extend(
            {"path": name, "status": "UNRESOLVED"} for name in unmodeled
        )
        return {
            "schema": "factory.captured-test-invocation-profile.v1",
            "status": "UNRESOLVED" if unmodeled else "NO_TEST_INVOCATION",
            "reason": (
                "captured-workflow-dialect-unmodeled"
                if unmodeled
                else "all-captured-workflows-are-valid-noncontributors"
            ),
            "execution_status": "NOT_EXECUTED",
            "runner": None,
            "selector": None,
            "workflows": workflow_dispositions,
            "invocations": [],
            "workflow_dispositions": workflow_dispositions,
            "sources": source_rows,
            "configuration_identities": {
                name: {
                    key: identity[key]
                    for key in ("path", "state", "sha256", "bytes")
                    if key in identity
                }
                for name, identity in configuration_identities.items()
                if identity["state"] == "read"
            },
            "environment": "SOURCE_DECLARED_HASHES_ONLY",
            "deployment_assurance": "UNASSESSED",
        }
    if (
        len(
            {
                row["runner"]["kind"]
                if isinstance(row["runner"], dict)
                else row["runner"]
                for row in workflows
            }
        )
        != 1
    ):
        return None
    runner = (
        workflows[0]["runner"]["kind"]
        if isinstance(workflows[0]["runner"], dict)
        else workflows[0]["runner"]
    )
    if runner == "pytest":
        selection = captured_pytest_configuration(
            configuration_bytes,
            include_tox_invocations=False,
            complete_precedence=all(
                name in configuration_identities for name, _ in _PYTEST_CONFIG_SECTIONS
            ),
        )
        if selection is None:
            return None
        settings_module = selection["options"].get("DJANGO_SETTINGS_MODULE")
        for row in workflows:
            args = (
                row["argv"][3:]
                if row["argv"][:2] == ["python", "-m"]
                else row["argv"][1:]
            )
            projection = _pytest_argument_projection(args)
            if (
                projection is None
                or row["cwd"] != "."
                or projection.get("DJANGO_SETTINGS_MODULE", settings_module)
                != settings_module
            ):
                return None
            row["selector_effects"] = projection
        identity = selection["identity"]
        selector = {
            "configuration": {
                key: identity[key]
                for key in ("path", "sha256", "bytes", "state")
                if key in identity
            },
            "settings_module": settings_module,
            "python_files": _pytest_collection_settings(identity)["python_files"],
            "python_functions": _pytest_collection_settings(identity)[
                "python_functions"
            ],
            "python_classes": _pytest_collection_settings(identity)["python_classes"],
        }
    else:
        selector = workflows[0]["runner"]
        key = "start_directory" if runner == "unittest" else "settings_module"
        if len({row["runner"][key] for row in workflows}) != 1:
            return None
    return {
        "schema": "factory.captured-test-invocation-profile.v1",
        "status": "DECLARED",
        "execution_status": "NOT_EXECUTED",
        "runner": runner,
        "selector": selector,
        "workflows": workflows,
        "invocations": workflows,
        "workflow_dispositions": workflow_dispositions,
        "configuration_identities": {
            name: {
                key: configuration_identities[name][key]
                for key in ("path", "state", "sha256", "bytes")
                if key in configuration_identities[name]
            }
            for name in sorted(configuration_identities)
            if name in {row["workflow"] for row in workflows}
            or runner == "pytest"
            and (
                name in configuration_bytes
                or selector["configuration"].get("state") == "missing"
                and any(name == candidate for candidate, _ in _PYTEST_CONFIG_SECTIONS)
            )
        },
        "sources": source_rows,
        "environment": "SOURCE_DECLARED_HASHES_ONLY",
        "deployment_assurance": "UNASSESSED",
        "coordinate_units": {
            "workflow_span": "1-based-line, 0-based-unicode-column",
            "python_span": "1-based-line, 0-based-UTF8-byte-column",
        },
    }


def _captured_profile_source_rows(
    index, configuration_bytes, invocation_sources, configuration_identities
):
    if not all(
        isinstance(value, dict)
        for value in (
            index,
            configuration_bytes,
            invocation_sources,
            configuration_identities,
        )
    ):
        return None
    source = index.get("source")
    if not source or not isinstance(getattr(source, "inventory", None), dict):
        return None
    if not _captured_configuration_identities_valid(
        configuration_bytes, configuration_identities
    ):
        return None
    rows = {}
    for name, raw in sorted(invocation_sources.items()):
        row = _captured_invocation_source_row(
            name, raw, source, configuration_identities
        )
        if row is None:
            return None
        rows[name] = row
    return rows


def _captured_configuration_identities_valid(configuration_bytes, identities):
    if configuration_bytes.keys() - identities.keys():
        return False
    for name, identity in sorted(identities.items()):
        if (
            not isinstance(identity, dict)
            or identity.get("path") != name
            or identity.get("state") not in {"read", "missing"}
        ):
            return False
        raw = configuration_bytes.get(name)
        if identity["state"] == "read" and (
            not isinstance(raw, bytes)
            or identity.get("sha256") != hashlib.sha256(raw).hexdigest()
            or identity.get("bytes") != len(raw)
        ):
            return False
        if identity["state"] == "missing" and raw is not None:
            return False
    return True


def _captured_invocation_source_row(name, raw, source, identities):
    path = PurePosixPath(name)
    if (
        not isinstance(raw, bytes)
        or path.is_absolute()
        or ".." in path.parts
        or path.as_posix() != name
    ):
        return None
    digest = hashlib.sha256(raw).hexdigest()
    if path.suffix == ".py":
        selected = source.root.joinpath(*path.parts)
        if (
            selected not in source.snapshots
            or source.inventory.get(selected) != digest
            or source.source_bytes.get(selected) != raw
            or not source.validate(selected)
        ):
            return None
    elif path.suffix in {".yaml", ".yml"}:
        identity = identities.get(name)
        if (
            not name.startswith(".github/workflows/")
            or not isinstance(identity, dict)
            or identity.get("state") != "read"
            or identity.get("sha256") != digest
            or identity.get("bytes") != len(raw)
        ):
            return None
    else:
        return None
    return {"path": name, "sha256": digest, "bytes": len(raw)}


def _captured_workflow_projection(
    index, invocation_sources, configuration_identities, source
):
    from .mock_fixture_provenance import _django_imports

    workflows, dispositions = [], []
    try:
        for name, raw in sorted(invocation_sources.items()):
            if name.endswith((".yaml", ".yml")):
                found = _captured_workflow_rows(
                    name,
                    raw,
                    invocation_sources,
                    configuration_identities,
                    index,
                    source,
                    _django_imports,
                )
                if found is None:
                    return None
                rows, disposition = found
                workflows.extend(rows)
                dispositions.append(disposition)
    except (UnicodeError, ValueError, TypeError, yaml.YAMLError):
        return None
    if not _captured_unittest_sources_closed(workflows, source):
        return None
    return workflows, dispositions


def _captured_unittest_sources_closed(workflows, source):
    roots = {
        row["runner"]["start_directory"]
        for row in workflows
        if isinstance(row["runner"], dict) and row["runner"]["kind"] == "unittest"
    }
    if not roots:
        return True
    if not source.bounded:
        return False
    paths = {PurePosixPath(source.relative(path)): path for path in source.snapshots}
    if any(
        path.parts[0] == "unittest" or path.name in {"unittest.py", "sitecustomize.py"}
        for path in paths
    ):
        return False
    return all(
        any(
            path.is_relative_to(root)
            and path.match("test*.py")
            and source.validate(origin)
            for path, origin in paths.items()
        )
        for root in roots
    )


def _captured_workflow_rows(
    name, raw, invocation_sources, identities, index, source, django_imports
):
    document = yaml.compose(raw.decode("utf-8"))
    jobs = _captured_yaml_mapping_value(document, "jobs")
    if not isinstance(jobs, yaml.MappingNode):
        return None
    context = {
        "workflow": name,
        "workflow_if": _captured_yaml_mapping_value(document, "if"),
        "workflow_env": _captured_yaml_mapping_value(document, "env"),
        "workflow_cwd": _captured_yaml_mapping_value(
            _captured_yaml_mapping_value(document, "defaults"), "run"
        ),
        "yaml_lines": raw.decode("utf-8").splitlines(),
    }
    if isinstance(context["workflow_cwd"], yaml.MappingNode):
        context["workflow_cwd"] = _captured_yaml_mapping_value(
            context["workflow_cwd"], "working-directory"
        )
    if context["workflow_cwd"] is not None and not isinstance(
        context["workflow_cwd"], yaml.ScalarNode
    ):
        return None
    rows = []
    for _, job in jobs.value:
        found = _captured_job_rows(
            job,
            context,
            invocation_sources,
            identities,
            index,
            source,
            django_imports,
            PurePosixPath,
        )
        if found is None:
            return None
        rows.extend(found)
    return rows, {"path": name, "status": "DECLARED" if rows else "NO_TEST_INVOCATION"}


def _captured_job_rows(
    job,
    context,
    invocation_sources,
    identities,
    index,
    source,
    django_imports,
    posix_path,
):
    steps = _captured_yaml_mapping_value(job, "steps")
    if not isinstance(steps, yaml.SequenceNode):
        return []
    defaults = _captured_yaml_mapping_value(
        _captured_yaml_mapping_value(job, "defaults"), "run"
    )
    job_cwd = (
        _captured_yaml_mapping_value(defaults, "working-directory")
        if defaults
        else None
    )
    if job_cwd is not None and not isinstance(job_cwd, yaml.ScalarNode):
        return None
    job_context = {
        **context,
        "job_if": _captured_yaml_mapping_value(job, "if"),
        "job_env": _captured_yaml_mapping_value(job, "env"),
        "job_cwd": job_cwd,
    }
    effects, rows = [], []
    for step in steps.value:
        found = _captured_step_rows(
            step,
            job_context,
            effects,
            invocation_sources,
            identities,
            index,
            source,
            django_imports,
            posix_path,
        )
        if found is None:
            return None
        step_rows, step_effects = found
        rows.extend(step_rows)
        effects.extend(
            row for row in step_effects if row["scope"] == "workflow-next-step"
        )
    return rows


def _captured_step_rows(
    step,
    context,
    prior_effects,
    invocation_sources,
    identities,
    index,
    source,
    django_imports,
    posix_path,
):
    run = _captured_yaml_mapping_value(step, "run")
    if not isinstance(run, yaml.ScalarNode) or run.tag != "tag:yaml.org,2002:str":
        return [], []
    step_cwd = _captured_yaml_mapping_value(step, "working-directory")
    if step_cwd is not None and not isinstance(step_cwd, yaml.ScalarNode):
        return None
    cwd = (
        step_cwd.value
        if step_cwd
        else context["job_cwd"].value
        if context["job_cwd"]
        else context["workflow_cwd"].value
        if context["workflow_cwd"]
        else "."
    )
    if not _captured_repository_relative(cwd):
        return None
    env = _captured_yaml_environment(
        ("workflow", context["workflow_env"]),
        ("job", context["job_env"]),
        ("step", _captured_yaml_mapping_value(step, "env")),
    )
    if env is None:
        return None
    return _captured_step_commands(
        run,
        step,
        context,
        prior_effects,
        invocation_sources,
        index,
        source,
        django_imports,
        posix_path,
        cwd,
        env,
    )


def _captured_step_commands(
    run,
    step,
    context,
    prior_effects,
    invocation_sources,
    index,
    source,
    django_imports,
    posix_path,
    cwd,
    env,
):
    rows, effects, shell_env = [], [], []
    for start, end, command in _captured_shell_commands(run.value):
        found = _captured_step_command(
            command,
            start,
            end,
            run,
            step,
            context,
            prior_effects,
            invocation_sources,
            index,
            source,
            django_imports,
            posix_path,
            cwd,
            env,
            shell_env,
            effects,
        )
        if found is None:
            return None
        row, row_effects, row_env = found
        effects.extend(row_effects)
        shell_env.extend(row_env)
        if row:
            rows.append(row)
    return rows, effects


def _captured_step_command(
    command,
    start,
    end,
    run,
    step,
    context,
    prior_effects,
    invocation_sources,
    index,
    source,
    django_imports,
    posix_path,
    cwd,
    env,
    shell_env,
    effects,
):
    try:
        argv = shlex.split(command, comments=True)
    except ValueError:
        return None
    if not argv:
        return [], [], []
    row_effects = _captured_shell_effects(argv, command, start)
    if _captured_shell_target_unresolved(argv, command):
        return None
    if "${{" in command or _captured_shell_compound(command):
        return [], row_effects, []
    row_env = _captured_shell_environment(argv, command, start)
    row = _captured_invocation_row(
        argv,
        context,
        run,
        start,
        end,
        context["yaml_lines"],
        cwd,
        env,
        [*shell_env, *row_env],
        [*effects, *row_effects],
        prior_effects,
        step,
    )
    if row is None:
        return None
    if not row or "runner" in row:
        return row, row_effects, row_env
    runner_path = (posix_path(cwd) / argv[1]).as_posix()
    if (
        not _captured_repository_relative(argv[1])
        or runner_path not in invocation_sources
    ):
        return None
    path = source.root.joinpath(*posix_path(runner_path).parts)
    runner = _captured_django_runner(
        index, path, source.snapshots.get(path), django_imports(index, path)
    )
    if runner is None:
        return None
    row.update(script=runner_path, runner=runner)
    return row, row_effects, row_env


def _captured_shell_target_unresolved(argv, command):
    if "${{" in command:
        return _captured_test_like_command(argv) or _captured_unknown_python_command(
            argv
        )
    return _captured_shell_compound(command) and (
        _captured_test_like_command(argv) or _captured_unknown_python_command(argv)
    )


def _captured_shell_compound(command):
    return any(token in command for token in ("&&", "||", ";", "|", ">", "<"))


def captured_flask_fixture_configuration(scope):
    """Prove selection of one captured class through a pytest-owned Flask factory."""
    docs = scope.index["configuration_bytes"]
    if (
        _MAKE_DESCRIPTORS.intersection(docs) != {"Makefile"}
        or (origin := _fixture_config_origin(scope)) is None
    ):
        return False
    owner = origin[1]
    argv = _captured_make_pytest_argv(docs.get("Makefile"))
    if (
        not argv
        or scope.configured_settings_invocation_profile()["status"]
        != "NO_TEST_INVOCATION"
    ):
        return False
    selected = captured_pytest_configuration(docs, complete_precedence=True)
    if selected is None or not scope._pytest_collection(selected):
        return False
    if (endpoint := _fixture_configuration_call(scope, origin)) is None:
        return False
    path, derive, fixture, sibling = endpoint
    factory = scope.declaration(path, sibling.func)
    if not _fixture_flask_factory(
        scope, factory, origin, path, sibling
    ) or not _fixture_material_calls(scope, path, fixture, selected):
        return False
    scope.witness(scope.path, owner, "closed_test_configuration_class")
    scope.witness(path, derive, "captured_fixture_configuration_inheritance")
    scope.witness(path, sibling, "captured_fixture_factory_argument")
    scope.witness(
        factory[0], factory[1].body[1], "captured_flask_configuration_selection"
    )
    scope.settings_selection = {
        "authority_role": "SOURCE_BOUND_TEST_CONFIGURATION",
        "selection_assurance": "SOURCE_BOUND_CONDITIONAL",
        "execution_status": "NOT_EXECUTED",
        "invocation": {
            "path": "Makefile",
            "sha256": hashlib.sha256(docs["Makefile"]).hexdigest(),
            "argv": argv,
        },
        "configuration": selected["identity"],
    }
    return True


def _fixture_configuration_call(scope, origin):
    """Close the captured class use through a canonical fixture forwarding call."""
    loads = list(_fixture_factory_references(scope, origin))
    if len(loads) != 1:
        return None
    path, base = loads[0]
    parents = scope.source.parents[path]
    bases = parents[id(base)]
    derive = parents.get(id(bases))
    if (
        not isinstance(derive, ast.Call)
        or derive.args[1:2] != [bases]
        or not isinstance(bases, ast.Tuple)
        or bases.elts != [base]
    ):
        return None
    assignment = parents.get(id(derive))
    nested = parents.get(id(assignment))
    fixture = parents.get(id(nested))
    if not _fixture_configuration_definition(
        scope, path, fixture, nested, assignment, derive
    ):
        return None
    decorators = fixture.decorator_list
    if len(decorators) != 1 or scope.canonical(path, decorators[0]) != "pytest.fixture":
        return None
    sibling = nested.body[2].value
    return path, derive, fixture, sibling


def _fixture_config_origin(scope):
    """Bind one fixture-configured Flask signing field with no observed mixed role."""
    from .captured_security_audit import _captured_text_may_be_secret
    from .credential_role_constructor_provider import binding_occurrences

    if (
        scope.fact is None
        or scope.fact.source_role != "class_literal"
        or scope.secret != "SECRET_KEY"
    ):
        return None
    value = scope.assignment.value.value
    if _captured_text_may_be_secret(value) or not re.fullmatch(
        r"[a-z]{2,16}(?:-[a-z]{2,16}){1,4}", value
    ):
        return None
    origin = scope.path, scope.source.parents[scope.path].get(id(scope.assignment))
    owner = origin[1]
    if (
        owner not in scope.index["modules"][scope.path].body
        or owner.keywords
        or owner.decorator_list
    ):
        return None
    if binding_occurrences(owner.body, scope.secret) != [
        scope.assignment.targets[0]
        if isinstance(scope.assignment, ast.Assign)
        else scope.assignment.target
    ]:
        return None
    flags = binding_occurrences(owner.body, "TESTING")
    if (
        len(flags) != 1
        or not isinstance(
            flag := scope.source.parents[scope.path].get(id(flags[0])), ast.Assign
        )
        or flag not in owner.body
        or not isinstance(flag.value, ast.Constant)
        or flag.value.value is not True
    ):
        return None
    if (
        not scope.view
        or not scope.view.complete
        or scope.view._data_reflection_conflict(scope.fact)
        or scope.view._reflection_conflict(scope.fact, {(scope.path, owner.name)})
    ):
        return None
    ancestry = scope.view._chain(scope.path, owner.name)
    if not ancestry or not all(
        _fixture_config_class_closed(cls) for _, _, cls in ancestry
    ):
        return None
    if any(
        isinstance(n, ast.Constant)
        and n is not scope.assignment.value
        and n.value == value
        for module in scope.index["modules"].values()
        for n in ast.walk(module)
    ):
        return None
    return origin


def _fixture_config_class_closed(owner):
    """Keep class namespace behavior, descriptors and custom metaclasses unresolved."""
    return (
        not owner.keywords
        and not owner.decorator_list
        and all(
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and not stmt.targets[0].id.startswith("_")
            and isinstance(stmt.value, ast.Constant)
            or isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            or isinstance(stmt, ast.Pass)
            for stmt in owner.body
        )
    )


def _fixture_factory_references(scope, selected):
    """Find exact loads, including aliases, reexports, and non-call escapes."""
    names = {selected[1].name}
    names.update(
        row.asname
        for tree in scope.index["modules"].values()
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for row in node.names
        if row.asname
    )
    for name in names:
        for path, node in scope.view.references.get(name, ()):
            if (
                isinstance(node.ctx, ast.Load)
                and scope.declaration(path, node) == selected
            ):
                yield path, node


def _fixture_configuration_definition(scope, path, fixture, nested, assignment, derive):
    """Bind the closure so the derived class can reach only one exact factory call."""
    from .credential_role_constructor_provider import binding_occurrences

    if (
        path.name != "conftest.py"
        or not isinstance(fixture, ast.FunctionDef)
        or fixture not in scope.index["modules"][path].body
        or any(ast.iter_child_nodes(fixture.args))
        or not isinstance(nested, ast.FunctionDef)
        or nested.decorator_list
        or len(nested.body) != 3
        or binding_occurrences(fixture.body, nested.name) != [nested]
    ):
        return False
    match fixture.body:
        case [*prefix, selected, ast.Return(value=ast.Name(id=returned))] if (
            selected is nested and returned == nested.name
        ):
            if not all(
                isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
                for n in prefix
            ):
                return False
        case _:
            return False
    overlay, creation, forwarding = nested.body
    derived = _rejection_assignment(assignment)
    overlay_name = _rejection_assignment(overlay)
    if not derived or not overlay_name or creation is not assignment:
        return False
    match nested.args, overlay.value, forwarding, derive:
        case (
            ast.arguments(
                posonlyargs=[],
                args=[],
                kwonlyargs=[],
                vararg=None,
                kwarg=ast.arg(arg=overrides),
            ),
            ast.Dict(keys=[*keys, None], values=[*_, ast.Name(id=spread)]),
            ast.Return(value=ast.Call(args=[ast.Name(id=forward)], keywords=[])),
            ast.Call(
                func=ast.Name(id="type"),
                args=[ast.Constant(value=str()), _, ast.Name(id=mapping)],
                keywords=[],
            ),
        ) if spread == overrides and forward == derived and mapping == overlay_name:
            return (
                scope.fixture._django_builtins_unshadowed(scope.index, path, {"type"})
                and not any(
                    binding_occurrences(nested.body, name)
                    for name in ("type", overrides)
                )
                and all(
                    isinstance(key, ast.Constant)
                    and _fixture_override_key_allowed(key.value)
                    for key in keys
                )
            )
    return False


def _fixture_flask_factory(scope, factory, origin, fixture_path, invocation):
    """Close the provider's configuration operand and all alternate call sites."""
    if factory is None or not isinstance(factory[1], ast.FunctionDef):
        return False
    path, function = factory
    args = function.args
    if (
        function.decorator_list
        or len(function.body) != 3
        or len(args.args) != 1
        or len(args.defaults) != 1
    ):
        return False
    default = scope.declaration(path, args.defaults[0])
    if default is None or default == origin or not isinstance(default[1], ast.ClassDef):
        return False
    chain = scope.view._chain(default[0], default[1].name)
    if not chain or any((p, cls) == origin for p, _, cls in chain):
        return False
    if (load := _fixture_flask_load(scope, path, function)) is None:
        return False
    origin_names = (
        origin[1].name,
        scope.fixture._django_name(scope.index, origin[0]) + "." + origin[1].name,
    )
    if any(
        isinstance(node, ast.Attribute) and node is not load.func
        for _, node in scope.view.references.get("from_object", ())
    ) or any(
        isinstance(node, ast.Constant) and node.value in origin_names
        for module in scope.index["modules"].values()
        for node in ast.walk(module)
    ):
        return False
    uses = []
    for use_path, use in _fixture_factory_references(scope, factory):
        parent = scope.source.parents[use_path].get(id(use))
        if not isinstance(parent, ast.Call) or parent.func is not use:
            return False
        if parent.args or parent.keywords:
            uses.append((use_path, parent))
    return uses == [(fixture_path, invocation)]


def _fixture_flask_load(scope, path, function):
    from .captured_security_audit import (
        _CapturedConfigRejection,
        _rejection_call_statement,
        _settings_names,
    )
    from .credential_role_constructor_provider import binding_occurrences

    allocate, inject = function.body[:2]
    receiver = _CapturedConfigRejection(scope.source, path).allocated_receiver(
        path, function, allocate
    )
    load = _rejection_call_statement(inject)
    formal = function.args.args[0].arg
    if (
        not receiver
        or allocate.value.keywords
        or not load
        or load.keywords
        or ast.unparse(load.func) != receiver + ".config.from_object"
        or len(load.args) != 1
        or tuple(_settings_names(function, formal)) != tuple(load.args)
        or binding_occurrences(function.body, formal)
        or not isinstance(function.body[-1], ast.Return)
        or not isinstance(function.body[-1].value, ast.Name)
        or function.body[-1].value.id != receiver
    ):
        return None
    return load


def _fixture_material_calls(scope, fixture_path, fixture, selected):
    """Close injected callable arguments and exact helper forwarding."""
    from .mock_fixture_provenance import _app_test_function_external_uses_clear

    name = fixture.name
    if selected["options"].get(
        "testpaths"
    ) or not _app_test_function_external_uses_clear(scope.index, fixture_path, fixture):
        return False
    for target in ("pytest.fixture", "flask.Flask", "flask.config.Config.from_object"):
        if not scope.audit._app_signing_terminal_stable(scope.index, target):
            return False
    settings = _pytest_collection_settings(selected["identity"])
    functions = _fixture_material_owners(scope, fixture_path, fixture, settings)
    if (
        not functions
        or (edges := _fixture_material_edges(scope, name, functions)) is None
    ):
        return False
    forwarded, material, collected_edges = edges
    if not (material & collected_edges or any(functions[key][2] for key in material)):
        return False
    for (path, function), (owner, _position, _collected) in functions.items():
        if owner:
            scope.witness(path, function, "captured_fixture_callable_owner")
            continue
        actual = {
            (p, scope.source.parents[p].get(id(use)))
            for p, use in _fixture_factory_references(scope, (path, function))
        }
        if not actual or actual != {
            (p, call) for callee, p, call in forwarded if callee == (path, function)
        }:
            return False
    return True


def _fixture_material_owners(scope, fixture_path, fixture, settings):
    from .credential_role_constructor_provider import binding_occurrences

    name, functions = fixture.name, {}
    for path, tree in scope.index["modules"].items():
        if any(_pytest_plugin_declaration_active(n) for n in tree.body) or any(
            isinstance(n, ast.Attribute)
            and n.attr in {"getfixturevalue", "__builtins__"}
            or isinstance(n, (ast.Name, ast.Attribute))
            and getattr(n, "id", getattr(n, "attr", None))
            in {"eval", "exec", "__import__", "__builtins__"}
            or isinstance(n, ast.Attribute)
            and n.attr in {"modules", "import_module"}
            and scope.canonical(path, n) in {"sys.modules", "importlib.import_module"}
            or isinstance(n, (ast.Name, ast.Attribute))
            and getattr(n, "id", getattr(n, "attr", None)) in {"pytestmark", "__test__"}
            and isinstance(n.ctx, (ast.Store, ast.Del))
            for n in ast.walk(tree)
        ):
            return None
        if binding_occurrences(tree.body, name) != (
            [fixture] if path == fixture_path else []
        ):
            return None
        owners = _fixture_module_owners(scope, path, tree, fixture_path, name, settings)
        if owners is None:
            return None
        functions.update(owners)
    return functions


def _fixture_module_owners(scope, path, tree, fixture_path, name, settings):
    from .credential_role_constructor_provider import binding_occurrences
    from .credential_role_identity_effects import _argument_names
    from .mock_fixture_provenance import _app_test_function_external_uses_clear

    functions = {}
    for function in ast.walk(tree):
        if not isinstance(
            function, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        ):
            continue
        if any(
            isinstance(mark, ast.Call)
            and scope.canonical(path, mark.func) == "pytest.fixture"
            and any(k.arg == "name" for k in mark.keywords)
            for mark in getattr(function, "decorator_list", ())
        ):
            return None
        if name not in _argument_names(function):
            continue
        if not isinstance(function, ast.FunctionDef) or function not in tree.body:
            return None
        positions = [i for i, arg in enumerate(function.args.args) if arg.arg == name]
        if not path.is_relative_to(fixture_path.parent) or len(positions) != 1:
            return None
        if binding_occurrences(
            function.body, name
        ) or not _fixture_test_invocation_closed(scope, path, function, name):
            return None
        decorators = function.decorator_list
        fixture_owner = (
            path == fixture_path
            and len(decorators) == 1
            and scope.canonical(path, decorators[0]) == "pytest.fixture"
        )
        collected = (
            _pytest_file_matches(scope.source.relative(path), settings["python_files"])
            and _pytest_name_matches(function.name, settings["python_functions"])
            and not _pytest_test_disabled(function, {}, [tree])
            and _app_test_function_external_uses_clear(scope.index, path, function)
        )
        functions[path, function] = (
            fixture_owner or collected,
            positions[0],
            collected,
        )
    return functions


def _fixture_material_edges(scope, name, functions):
    forwarded, material, collected_edges = set(), set(), set()
    for path, function in functions:
        for node in ast.walk(function):
            if not isinstance(node, ast.Name) or node.id != name:
                continue
            edge = _fixture_material_operand(scope, functions, path, function, node)
            if edge is None:
                return None
            callee, call, active = edge
            if callee is not None:
                forwarded.add((callee, path, call))
                if active and functions[path, function][2]:
                    collected_edges.add(callee)
            elif active:
                material.add((path, function))
    return forwarded, material, collected_edges


def _fixture_material_operand(scope, functions, path, function, node):
    parents = scope.source.parents[path]
    parent = parents.get(id(node))
    if (
        not isinstance(node.ctx, ast.Load)
        or not isinstance(parent, ast.Call)
        or scope.audit._legacy._enclosing_function(node, parents) is not function
        or scope.audit._legacy._has_nested_scope(node, function, parents)
    ):
        return None
    active = scope.fixture._app_active_call(scope.index, path, function, parent)
    if parent.func is node:
        if (
            parent.args
            or not _fixture_override_keys(parent, function)
            or not isinstance(parents.get(id(parent)), ast.Expr)
        ):
            return None
        return (
            None,
            parent,
            active and not any(k.arg == "SECRET_KEY" for k in parent.keywords),
        )
    callee = scope.declaration(path, parent.func)
    if not functions[path, function][0] or callee not in functions:
        return None
    target_is_owner, position, _ = functions[callee]
    if (
        target_is_owner
        or parent.keywords
        or any(isinstance(a, ast.Starred) for a in parent.args)
        or parent.args[position : position + 1] != [node]
    ):
        return None
    return callee, parent, active


def _fixture_override_key_allowed(name):
    return (
        isinstance(name, str)
        and name.isupper()
        and name.isidentifier()
        and not name.startswith("_")
        and name not in {"TESTING", "SECRET_KEY", "SECRET_KEY_FALLBACKS"}
    )


def _fixture_override_keys(call, function):
    for keyword in call.keywords:
        if keyword.arg is not None:
            if not (
                _fixture_override_key_allowed(keyword.arg)
                or keyword.arg == "SECRET_KEY"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is None
            ):
                return False
            continue
        if not isinstance(keyword.value, ast.Dict):
            return False
        for key in keyword.value.keys:
            if isinstance(key, ast.Constant) and _fixture_override_key_allowed(
                key.value
            ):
                continue
            if isinstance(key, ast.Name) and any(
                len(mark.args) == 2
                and not mark.keywords
                and isinstance(mark.args[0], ast.Constant)
                and mark.args[0].value == key.id
                and isinstance(mark.args[1], (ast.List, ast.Tuple))
                and bool(mark.args[1].elts)
                and all(
                    isinstance(n, ast.Constant)
                    and _fixture_override_key_allowed(n.value)
                    for n in mark.args[1].elts
                )
                for mark in function.decorator_list
                if isinstance(mark, ast.Call)
            ):
                continue
            return False
    return True


def _captured_invocation_row(
    argv,
    context,
    run,
    start,
    end,
    lines,
    cwd,
    env,
    shell_env,
    effects,
    prior_effects,
    step,
):
    python_script = (
        argv[0].rsplit("/", 1)[-1] in {"python", "python3", "python.exe"}
        and len(argv) == 2
        and argv[1].endswith(".py")
    )
    pytest = (
        argv[0] == "pytest"
        or argv[:2] == ["python", "-m"]
        and len(argv) >= 3
        and argv[2] == "pytest"
    )
    unittest = _captured_unittest_selection(argv, cwd)
    if not (python_script or pytest or unittest):
        return (
            None
            if _captured_test_like_command(argv)
            or _captured_unknown_python_command(argv)
            else {}
        )
    conditions = _captured_workflow_conditions(
        context["workflow_if"],
        context["job_if"],
        _captured_yaml_mapping_value(step, "if"),
    )
    if conditions is None or _captured_environment_conflict(
        env, shell_env, effects, prior_effects
    ):
        return None
    row_line = run.start_mark.line + start + 1
    row_end = run.start_mark.line + end + 1
    row = {
        "workflow": context["workflow"],
        "argv": argv,
        "cwd": cwd,
        "span": [
            row_line,
            len(lines[row_line - 1]) - len(lines[row_line - 1].lstrip()),
            row_end,
            len(lines[row_end - 1]),
        ],
        "condition": conditions,
        "declared_environment": [*env, *shell_env],
    }
    if pytest or unittest:
        row["runner"] = "pytest" if pytest else unittest
    return row


def _captured_unittest_selection(argv, cwd):
    """Return default discovery only for a captured, static repository start directory."""

    match argv:
        case ["python", "-m", "unittest", "discover", "-s", directory, *flags] if (
            _captured_repository_relative(directory)
            and flags in ([], ["-v"], ["-q"])
            and cwd == "."
        ):
            return {
                "kind": "unittest",
                "start_directory": PurePosixPath(directory).as_posix(),
                "pattern": "test*.py",
            }
    return None


def _captured_test_like_command(argv):
    tokens = [str(value).lower().replace("\\", "/") for value in argv]
    return any(
        token in {"pytest", "tox", "nox", "unittest", "manage.py", "discoverrunner"}
        or token.endswith("/manage.py")
        or token.endswith("/pytest")
        or token.endswith(".py")
        and "test" in token.rsplit("/", 1)[-1]
        for token in tokens
    )


def _captured_shell_commands(script):
    lines = script.splitlines()
    start, parts = 0, []
    for index, line in enumerate(lines):
        if not parts:
            start = index
        continued = line.rstrip().endswith("\\")
        parts.append(line.rstrip()[:-1] if continued else line)
        if not continued:
            yield start, index, " ".join(parts)
            parts = []
    if parts:
        yield start, len(lines) - 1, " ".join(parts)


def _captured_unknown_python_command(argv):
    tokens = [str(value).lower().replace("\\", "/") for value in argv]
    if tokens[0].rsplit("/", 1)[-1] in {"python", "python3", "python.exe"}:
        if len(tokens) > 1 and tokens[1] == "-m":
            return len(tokens) < 3 or tokens[2] not in {
                "pip",
                "sphinx",
                "build",
                "setuptools",
                "twine",
                "compileall",
                "ensurepip",
            }
        return len(argv) > 1 and argv[1:] not in (["-V"], ["-VV"], ["--version"])
    return any(
        token.endswith(".py") or token in {"python", "python3", "pytest", "tox", "nox"}
        for token in tokens
    )


def _captured_yaml_mapping_value(node, key):
    if not isinstance(node, yaml.MappingNode):
        return None
    matches = [value for name, value in node.value if name.value == key]
    if len(matches) > 1:
        raise ValueError("duplicate workflow key")
    return matches[0] if len(matches) == 1 else None


def _captured_repository_relative(value):
    return bool(
        isinstance(value, str)
        and value
        and "${{" not in value
        and "\\" not in value
        and ":" not in value
        and not PurePosixPath(value).is_absolute()
        and ".." not in PurePosixPath(value).parts
        and PurePosixPath(value).as_posix() == value
    )


def _captured_workflow_conditions(*nodes):
    conditions = []
    for node in nodes:
        if node is None:
            continue
        if (
            not isinstance(node, yaml.ScalarNode)
            or node.tag != "tag:yaml.org,2002:bool"
            or node.value.lower() != "true"
        ):
            return None
        conditions.append(
            {
                "state": "literal-true",
                "span": [
                    node.start_mark.line + 1,
                    node.start_mark.column,
                    node.end_mark.line + 1,
                    node.end_mark.column,
                ],
            }
        )
    return conditions or [{"state": "unconditional"}]


def _captured_yaml_environment(*scopes):
    rows = []
    for scope, node in scopes:
        if node is None:
            continue
        if not isinstance(node, yaml.MappingNode):
            return None
        for key, value in node.value:
            if key.tag != "tag:yaml.org,2002:str" or not isinstance(
                value, yaml.ScalarNode
            ):
                return None
            raw = value.value.encode("utf-8")
            rows.append(
                {
                    "name": key.value,
                    "scope": scope,
                    "value_sha256": hashlib.sha256(raw).hexdigest(),
                    "span": [
                        key.start_mark.line + 1,
                        key.start_mark.column,
                        value.end_mark.line + 1,
                        value.end_mark.column,
                    ],
                }
            )
    return rows


def _captured_shell_environment(argv, command, start):
    rows = []
    if argv[0] in {".", "source", "eval", "exec", "env"}:
        return [
            {
                "name": "<dynamic-shell-environment>",
                "scope": "workflow-shell",
                "value_sha256": hashlib.sha256(command.encode()).hexdigest(),
                "line_offset": start,
            }
        ]
    assignments = argv[1:] if argv[0] == "export" else argv
    for token in assignments:
        match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", token)
        if match:
            rows.append(
                {
                    "name": match.group(1),
                    "scope": "workflow-shell",
                    "value_sha256": hashlib.sha256(match.group(2).encode()).hexdigest(),
                    "line_offset": start,
                }
            )
        elif argv[0] != "export":
            break
    return rows


def _captured_shell_effects(argv, command, start):
    """Find shell effects that can change later command selection or reachability."""
    rows = []
    dynamic = any(token in command for token in ("&&", "||", ";", "|", ">", "<"))
    control = re.search(
        r"\b(?:if|then|elif|else|fi|for|while|until|case|function|do|done)\b", command
    )
    if dynamic or control or any(arg in {"cd", "pushd", "popd"} for arg in argv):
        rows.append(
            {
                "name": "<unmodeled-shell-effect>",
                "scope": "workflow-shell",
                "value_sha256": hashlib.sha256(command.encode()).hexdigest(),
                "line_offset": start,
            }
        )
    env_write = re.search(
        r"(?:>>?|\|)\s*\$\{?GITHUB_(?:ENV|PATH)\}?\b", command, re.IGNORECASE
    )
    if env_write:
        names = re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", command, re.MULTILINE)
        for name in names or ["<dynamic-github-env>"]:
            rows.append(
                {
                    "name": name,
                    "scope": "workflow-next-step",
                    "value_sha256": hashlib.sha256(command.encode()).hexdigest(),
                    "line_offset": start,
                }
            )
    return rows


def _captured_environment_conflict(*rows):
    selector_names = {
        "PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "VIRTUAL_ENV",
        "DJANGO_SETTINGS_MODULE",
        "DJANGO_CONFIGURATION",
        "GITHUB_PATH",
        "GITHUB_ENV",
        "PYTEST_ADDOPTS",
        "PYTEST_PLUGINS",
        "PYTEST_CONFIG",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        "TOX_ENV",
        "NOX_CURRENT_SESSION",
    }
    return any(
        row["name"] == "<dynamic-shell-environment>"
        or row["name"] in {"<unmodeled-shell-effect>", "<dynamic-github-env>"}
        or row["name"].upper() in selector_names
        or row["name"].upper().startswith(("PYTEST_", "TOX_", "NOX_"))
        for collection in rows
        for row in collection
    )


# These APIs may consume configured settings or hide unmodeled consumers.
# A catalog hit is an unresolved effect, never proof that the key was used.
# Model basis: https://docs.djangoproject.com/en/5.2/ref/settings/#secret-key
DJANGO_IMPLICIT_KEY_EFFECTS = frozenset(
    {
        "__import__",
        "builtins.__import__",
        "__builtins__",
        "sys.modules",
        "builtins.__dict__",
        "django.utils.module_loading.import_string",
        "pkgutil.resolve_name",
        *(
            prefix + name
            for prefix in ("", "builtins.")
            for name in ("globals", "locals", "vars", "dir", "eval", "exec", "compile")
        ),
        "django.setup",
        "django.conf.LazySettings",
        "django.conf.Settings",
        "django.utils.crypto.salted_hmac",
        "django.core.wsgi.get_wsgi_application",
        "django.core.asgi.get_asgi_application",
        "django.core.management.execute_from_command_line",
        *(
            "django.core.signing." + name
            for name in (
                "dumps",
                "loads",
                "Signer",
                "TimestampSigner",
                "get_cookie_signer",
            )
        ),
        "django.contrib.auth.tokens.default_token_generator",
        "django.contrib.auth.tokens.PasswordResetTokenGenerator",
        *(
            "django.contrib.auth." + name
            for name in ("login", "get_user", "update_session_auth_hash")
        ),
        *(
            "django.contrib.sessions.backends." + name
            for name in (
                "base.SessionBase",
                "db.SessionStore",
                "cached_db.SessionStore",
                "cache.SessionStore",
                "file.SessionStore",
                "signed_cookies.SessionStore",
            )
        ),
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
        "django.contrib.messages.storage.cookie.CookieStorage",
        "django.contrib.messages.storage.fallback.FallbackStorage",
        *(
            prefix + name
            for prefix in ("django.contrib.messages.", "django.contrib.messages.api.")
            for name in ("add_message", "debug", "info", "success", "warning", "error")
        ),
    }
)
DJANGO_IMPLICIT_KEY_METHODS = frozenset(
    {
        "__dict__",
        "__class__",
        "__globals__",
        "__getattribute__",
        "__subclasses__",
        "__mro__",
        "__base__",
        "__bases__",
        "__builtins__",
        "_wrapped",
        "set_signed_cookie",
        "get_signed_cookie",
        "get_session_auth_hash",
        "get_session_auth_fallback_hash",
    }
)

NATIVE_DJANGO_RUNNER_PROVIDERS = (
    "django.test.runner.DiscoverRunner",
    "django.test.runner.DiscoverRunner.run_tests",
    "django.test.utils.get_runner",
    "django.conf.global_settings.TEST_RUNNER",
    "django.conf.settings.TEST_RUNNER",
)


def _captured_django_runner(index, path, tree, aliases):
    """Bind a captured Django setup and DiscoverRunner invocation by imports."""
    if not isinstance(tree, ast.Module) or not isinstance(aliases, dict):
        return None
    from .import_context import captured_django_startup_statements
    from .intent_quality import _canary_main_guard_test

    statements = _captured_native_guard_body(tree, _canary_main_guard_test)
    if statements is None or len(statements) not in {4, 5, 6}:
        return None
    startup = captured_django_startup_statements(
        {"index": index["source"], "aliases": {path: aliases}}, path
    )
    if startup[-len(statements) :] != statements:
        return None
    selector, setup, *flow = statements
    settings_module = _captured_selector_assignment(selector, aliases)
    if not settings_module or not _captured_setup_call(setup, aliases):
        return None
    resolution = None
    if len(flow) == 4:
        resolution, allocation, invocation, *exit_statements = flow
        if not _captured_default_runner_resolution(
            index, path, settings_module, resolution, allocation, aliases
        ):
            return None
    else:
        allocation, invocation, *exit_statements = flow
        if not _captured_runner_allocation(allocation, aliases):
            return None
    result = _captured_runner_invocation(
        invocation, allocation, settings_module, resolution, aliases
    )
    if result is None or (
        exit_statements
        and not _captured_system_exit(exit_statements[0], aliases, result)
    ):
        return None
    return {
        "kind": "django.DiscoverRunner",
        "settings_module": settings_module,
        "bootstrap_effect": "MODELED_IMPLICIT_SETTINGS_LOAD",
        "settings_selector_span": [
            selector.lineno,
            selector.col_offset,
            selector.end_lineno,
            selector.end_col_offset,
        ],
        "effect_model": "django.settings-module-import-uppercase-attributes.v1",
        "setup_span": [
            setup.lineno,
            setup.col_offset,
            setup.end_lineno,
            setup.end_col_offset,
        ],
        "runner_allocation_span": [
            allocation.lineno,
            allocation.col_offset,
            allocation.end_lineno,
            allocation.end_col_offset,
        ],
        "runner_span": [
            invocation.lineno,
            invocation.col_offset,
            invocation.end_lineno,
            invocation.end_col_offset,
        ],
        **(
            {
                "runner_test_package": settings_module.rpartition(".")[0],
                "runner_resolution_span": [
                    resolution.lineno,
                    resolution.col_offset,
                    resolution.end_lineno,
                    resolution.end_col_offset,
                ],
            }
            if resolution is not None
            else {}
        ),
        "settings_selector": "SOURCE_BOUND_LITERAL",
    }


def _captured_runner_invocation(
    invocation, allocation, settings_module, resolution, aliases
):
    """Bind run_tests to the allocated runner and its exact literal label."""
    match invocation:
        case ast.Assign(
            targets=[ast.Name(id=result)],
            value=ast.Call(
                func=ast.Attribute(value=ast.Name(id=receiver), attr="run_tests"),
                args=[ast.List() as labels],
                keywords=[],
            ),
        ) if receiver == allocation.targets[0].id:
            pass
        case _:
            return None
    if not _captured_runner_labels(labels, settings_module, resolution):
        return None
    if resolution is not None:
        bindings = {resolution.targets[0].id, receiver, result}
        if (
            len(bindings) != 3
            or bindings.intersection({*aliases, "bool", "__name__"})
            or "__name__" in aliases
        ):
            return None
    return result


def _captured_runner_labels(labels, settings_module, resolution):
    if resolution is None:
        return not labels.elts
    match labels.elts:
        case [ast.Constant(value=str() as label)]:
            return label == settings_module.rpartition(".")[0]
    return False


def native_django_runner_roots(root, profile):
    """Project the selected package; direct discovery retains its working directory."""
    return {
        (root / row["cwd"]).joinpath(
            *row["runner"].get("runner_test_package", "").split(".")
        )
        for row in profile["invocations"]
    }


def native_django_settings_argument(scope, path, node, invocation):
    """Recognize only the settings proxy passed in a witnessed runner resolution."""
    return (
        id(node) in scope.native_profile_nodes
        and isinstance(invocation, ast.Call)
        and invocation.args == [node]
        and scope.canonical(path, invocation.func) == "django.test.utils.get_runner"
    )


def _captured_default_runner_resolution(index, path, module, node, allocation, aliases):
    """Bind get_runner(settings) to default DiscoverRunner without loading Django."""
    from .mock_fixture_provenance import _django_provider_root_shadowed
    from .review_audits import _resolved_ast_name

    match node, allocation:
        case (
            ast.Assign(
                targets=[ast.Name(id=runner)],
                value=ast.Call(func=getter, args=[ast.Name() as proxy], keywords=[]),
            ),
            ast.Assign(
                targets=[ast.Name()],
                value=ast.Call(func=ast.Name(id=allocated), args=[], keywords=[]),
            ),
        ) if runner == allocated:
            pass
        case _:
            return False
    if (
        _resolved_ast_name(getter, aliases) != "django.test.utils.get_runner"
        or _resolved_ast_name(proxy, aliases) != "django.conf.settings"
        or any(
            _django_provider_root_shadowed(index["module_paths"], name)
            for name in ("django", "os", "sys")
        )
    ):
        return False
    if not _captured_runner_imports_closed(index["modules"][path]):
        return False
    tree = _captured_default_runner_settings(index, path, module)
    if tree is None:
        return False
    for statement in tree.body:
        if isinstance(statement, ast.Expr) and isinstance(
            statement.value, ast.Constant
        ):
            continue
        if not (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance(target := statement.targets[0], ast.Name)
            and target.id.isupper()
            and target.id != "TEST_RUNNER"
        ):
            return False
        try:
            ast.literal_eval(statement.value)
        except (ValueError, SyntaxError, TypeError, RecursionError):
            return False
    return True


def _captured_runner_imports_closed(tree):
    allowed = {"django", "os", "sys", "django.conf", "django.test.utils"}
    return all(
        all(item.name in allowed for item in stmt.names)
        if isinstance(stmt, ast.Import)
        else not stmt.level and stmt.module in allowed
        for stmt in tree.body
        if isinstance(stmt, (ast.Import, ast.ImportFrom))
    )


def _captured_default_runner_settings(index, path, module):
    from .mock_fixture_provenance import _django_mod

    source = index["source"]
    parts = module.split(".")
    if (
        path.parent != source.root
        or len(parts) < 2
        or not all(part.isidentifier() for part in parts)
    ):
        return None
    selected, tree = _django_mod(index, module)
    stem = source.root.joinpath(*parts)
    if selected != stem.with_suffix(".py") or stem / "__init__.py" in source.snapshots:
        return None
    for depth in range(1, len(parts)):
        folder = source.root.joinpath(*parts[:depth])
        package = folder / "__init__.py"
        if (
            folder.with_suffix(".py") in source.snapshots
            or package not in source.snapshots
            or not source.validate(package)
            or not all(
                _captured_runner_docstring(stmt)
                for stmt in source.snapshots[package].body
            )
        ):
            return None
    return tree


def _captured_runner_docstring(node):
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and type(node.value.value) is str
    )


def _captured_native_guard_body(tree, main_guard_test):
    body = [
        node
        for node in tree.body
        if not (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        )
    ]
    guards = [
        node for node in body if isinstance(node, ast.If) and main_guard_test(node.test)
    ]
    if len(guards) != 1 or body[-1] is not guards[0] or guards[0].orelse:
        return None
    if any(not isinstance(node, (ast.Import, ast.ImportFrom)) for node in body[:-1]):
        return None
    return guards[0].body


def _captured_setup_call(node, aliases):
    from .review_audits import _resolved_ast_name

    return bool(
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Call)
        and _resolved_ast_name(node.value.func, aliases) == "django.setup"
        and not node.value.args
        and not node.value.keywords
    )


def _captured_runner_allocation(node, aliases):
    from .review_audits import _resolved_ast_name

    if (
        not isinstance(node, ast.Assign)
        or len(node.targets) != 1
        or not isinstance(node.targets[0], ast.Name)
    ):
        return False
    call = node.value
    if (
        not isinstance(call, ast.Call)
        or _resolved_ast_name(call.func, aliases) != "django.test.runner.DiscoverRunner"
        or call.args
        or len(call.keywords) != 1
    ):
        return False
    keyword = call.keywords[0]
    return (
        keyword.arg == "verbosity"
        and isinstance(keyword.value, ast.Constant)
        and type(keyword.value.value) is int
    )


def _captured_selector_assignment(node, aliases):
    from .review_audits import _resolved_ast_name

    if not isinstance(node, ast.Assign) or len(node.targets) != 1:
        return None
    target = node.targets[0]
    if (
        not isinstance(target, ast.Subscript)
        or not isinstance(target.slice, ast.Constant)
        or target.slice.value != "DJANGO_SETTINGS_MODULE"
        or _resolved_ast_name(target.value, aliases) != "os.environ"
    ):
        return None
    value = node.value
    return (
        value.value
        if isinstance(value, ast.Constant)
        and isinstance(value.value, str)
        and value.value
        else None
    )


def _captured_system_exit(node, aliases, result_name):
    from .review_audits import _resolved_ast_name

    if not (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Call)
        and _resolved_ast_name(node.value.func, aliases) == "sys.exit"
        and len(node.value.args) == 1
        and not node.value.keywords
    ):
        return False
    argument = node.value.args[0]
    if isinstance(argument, ast.Call):
        return (
            _resolved_ast_name(argument.func, aliases) in {"bool", "builtins.bool"}
            and len(argument.args) == 1
            and not argument.keywords
            and isinstance(argument.args[0], ast.Name)
            and argument.args[0].id == result_name
        )
    allowed = (
        ast.Expression,
        ast.Name,
        ast.Load,
        ast.Constant,
        ast.BoolOp,
        ast.And,
        ast.Or,
        ast.UnaryOp,
        ast.Not,
        ast.Compare,
        ast.Eq,
        ast.NotEq,
        ast.Gt,
        ast.GtE,
        ast.Lt,
        ast.LtE,
    )
    return all(
        isinstance(child, allowed)
        and (not isinstance(child, ast.Name) or child.id == result_name)
        for child in ast.walk(ast.Expression(argument))
    )


def _pytest_effective_settings_options(
    options, *, coverage_provider=False, source_role_only=False
):
    """Apply exact captured --ds selection; other source overrides stay unknown."""
    if not isinstance(options, dict):
        return None
    value = options.get("addopts", "")
    try:
        tokens = shlex.split(value) if isinstance(value, str) else value
    except ValueError:
        return None
    if not isinstance(tokens, list) or not all(isinstance(t, str) for t in tokens):
        return None
    projection = _pytest_argument_projection(
        tokens, coverage_provider=coverage_provider, source_role_only=source_role_only
    )
    if projection is None:
        return None
    effective = dict(options)
    effective.update(projection)
    return effective


def _pytest_captured_invocation_options(
    captured, options, *, source_role_only=False, include_tox_invocations=True
):
    """Reconcile captured tox argv/environment with the selected config defaults."""
    if not include_tox_invocations and "tox.ini" in captured:
        captured = captured.copy()
        captured.pop("tox.ini")
    coverage_provider = _pytest_cov_provider(captured)
    effective = _pytest_effective_settings_options(
        options, coverage_provider=coverage_provider, source_role_only=source_role_only
    )
    if effective is None or "tox.ini" not in captured:
        return effective
    try:
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(captured["tox.ini"].decode("utf-8"))
        invocations = [
            (
                section,
                parser.get(
                    section,
                    "commands",
                    fallback=parser.get("testenv", "commands", fallback=""),
                ),
            )
            for section in parser.sections()
            if section == "testenv" or section.startswith("testenv:")
        ]
        selections = [
            selection
            for section, commands in invocations
            for line in commands.splitlines()
            if line.strip()
            for selection in [
                _pytest_tox_selection(
                    parser,
                    section,
                    line,
                    options,
                    coverage_provider=coverage_provider,
                )
            ]
        ]
    except (AttributeError, UnicodeError, ValueError, configparser.Error):
        return None
    if not selections:
        return None
    if any(selection is None for selection in selections) or any(
        selection != selections[0] for selection in selections[1:]
    ):
        return None
    result = selections[0]
    result["captured_invocations"] = {
        "path": "tox.ini",
        "sha256": hashlib.sha256(captured["tox.ini"]).hexdigest(),
        "commands": invocations,
        "profile": "CAPTURED_LITERAL_COMMANDS_ONLY",
        "execution_status": "NOT_EXECUTED",
    }
    return result


def _pytest_tox_selection(parser, section, line, options, *, coverage_provider=False):
    """Bind a literal default pytest invocation; unknown wrappers stay unresolved."""
    tokens = shlex.split(line)
    prefix = 3 if tokens[:3] == ["python", "-m", "pytest"] else 1
    if not tokens or (prefix == 1 and tokens[0] != "pytest"):
        return None
    args = tokens[prefix:]
    if not _pytest_tox_context_closed(parser, section) or any(
        "{" in token or "}" in token for token in args
    ):
        return None
    environment = _pytest_tox_environment(parser, section)
    if environment is None:
        return None
    effective = dict(options)
    if "DJANGO_SETTINGS_MODULE" in environment:
        effective["DJANGO_SETTINGS_MODULE"] = environment["DJANGO_SETTINGS_MODULE"]
    # Configuration addopts precede command arguments, but their --ds still
    # outranks the environment; apply them together in argparse order.
    configured = effective.get("addopts", "")
    configured = shlex.split(configured) if isinstance(configured, str) else configured
    if not isinstance(configured, list):
        return None
    selected = _pytest_effective_settings_options(
        {**effective, "addopts": configured + args},
        coverage_provider=coverage_provider,
    )
    if selected is None or not _pytest_tox_arguments_closed(
        args, coverage_provider=coverage_provider
    ):
        return None
    selected["addopts"] = options.get("addopts", "")
    return selected


def _pytest_tox_context_closed(parser, section):
    """Only this literal INI command subset is modeled, not arbitrary Tox execution."""
    supported = {"commands", "setenv", "passenv", "deps", "description"}
    return not any(
        key not in supported
        for owner in {"testenv", section}
        if parser.has_section(owner)
        for key in parser.options(owner)
    )


def _pytest_tox_environment(parser, section):
    """Only literal environment assignments with closed selector inheritance count."""
    selectors = {
        "PYTEST_ADDOPTS",
        "PYTEST_PLUGINS",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        "DJANGO_SETTINGS_MODULE",
        "DJANGO_CONFIGURATION",
        "PYTHONPATH",
        "PYTHONHOME",
        "PATH",
        "VIRTUAL_ENV",
    }
    passthrough = parser.get(
        section, "passenv", fallback=parser.get("testenv", "passenv", fallback="")
    )
    if any(
        fnmatchcase(name, pattern.upper())
        for pattern in re.split(r"[\s,]+", passthrough)
        for name in selectors
    ):
        return None
    environment = {}
    configured = parser.get(
        section, "setenv", fallback=parser.get("testenv", "setenv", fallback="")
    )
    for item in configured.splitlines():
        if not item.strip() or item.lstrip().startswith("#"):
            continue
        name, separator, value = item.strip().partition("=")
        name, value = name.strip().upper(), value.strip()
        if not separator or not name.isidentifier() or "{" in value or "}" in value:
            return None
        if name in selectors - {"DJANGO_SETTINGS_MODULE"}:
            return None
        environment[name] = value
    module = environment.get("DJANGO_SETTINGS_MODULE", "unused")
    return (
        environment if all(part.isidentifier() for part in module.split(".")) else None
    )


_PYTEST_CACHE_DISABLE = ("-p", "no:cacheprovider")
_PYTEST_ARGUMENT_EFFECTS = (
    ("-q", (0, "report")),
    ("-v", (0, "report")),
    ("-vv", (0, "report")),
    ("-ra", (0, "report")),
    ("--strict-markers", (0, "validation")),
    ("--junitxml", (1, "report-output")),
    ("--cov", ("optional", "coverage")),
    ("--cov-report", (1, "coverage")),
    ("--reuse-db", (0, "database-reuse")),
    ("--pdbcls", (1, "debugger-class")),
)


def _pytest_argument_projection(
    tokens, *, coverage_provider=False, source_role_only=False
):
    """Project one allowlisted argument grammar onto settings selection."""
    if not isinstance(tokens, list) or not all(isinstance(t, str) for t in tokens):
        return None
    projection = {}
    arguments = iter(tokens)
    for token in arguments:
        effect = _pytest_argument_effect(
            token,
            arguments,
            coverage_provider=coverage_provider,
            source_role_only=source_role_only,
        )
        if effect is None:
            return None
        projection.update(effect)
    return projection


def _pytest_argument_effect(
    token, arguments, *, coverage_provider, source_role_only=False
):
    """Project one recognized argument or refuse its missing/unknown effect."""
    cache_flag, cache_selection = _PYTEST_CACHE_DISABLE
    if token in {"--", cache_flag}:
        return (
            {}
            if token == cache_flag and next(arguments, None) == cache_selection
            else None
        )
    flag, separator, inline_value = token.partition("=")
    if token == "--ds" or flag == "--ds" and separator:
        module = next(arguments, None) if token == "--ds" else inline_value
        if (
            not isinstance(module, str)
            or not module
            or not all(part.isidentifier() for part in module.split("."))
        ):
            return None
        return {"DJANGO_SETTINGS_MODULE": module}
    effect = dict(_PYTEST_ARGUMENT_EFFECTS).get(flag)
    if effect is None or effect[1] == "coverage" and not coverage_provider:
        return None
    if effect[1] in {"database-reuse", "debugger-class"} and not source_role_only:
        return None
    arity = effect[0]
    if arity == 0:
        return {} if not separator else None
    if arity == "optional":
        return (
            {} if not separator or _pytest_argument_value_valid(inline_value) else None
        )
    value = inline_value if separator else next(arguments, None)
    if not separator and isinstance(value, str) and value.startswith("-"):
        return None
    if (
        flag == "--pdbcls"
        and re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*",
            value or "",
        )
        is None
    ):
        return None
    return {} if _pytest_argument_value_valid(value) else None


def _pytest_argument_value_valid(value):
    return (
        isinstance(value, str) and bool(value) and "{" not in value and "}" not in value
    )


def _pytest_tox_arguments_closed(args, *, coverage_provider=False):
    """Use the same selector and effect grammar for literal Tox argv."""
    return (
        _pytest_argument_projection(args, coverage_provider=coverage_provider)
        is not None
    )


def _pytest_cov_provider(captured):
    """Require coverage to be declared in the selected captured test profile."""
    if not isinstance(captured, dict) or any(
        not isinstance(value, bytes) for value in captured.values()
    ):
        return False
    if "tox.ini" in captured:
        try:
            profiles = _pytest_cov_tox_profiles(captured["tox.ini"])
            if profiles:
                return all(profiles)
        except (UnicodeError, configparser.Error):
            return False
    try:
        project = (
            tomllib.loads(captured["pyproject.toml"].decode())
            if "pyproject.toml" in captured
            else {}
        )
        if _pytest_cov_project(project):
            return True
        requirements = captured.get("requirements.txt", b"").decode()
    except (UnicodeError, ValueError):
        return False
    return any(_pytest_cov_requirement(line) for line in requirements.splitlines())


def _pytest_cov_tox_profiles(raw):
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(raw.decode())
    profiles = []
    for section in parser.sections():
        if section != "testenv" and not section.startswith("testenv:"):
            continue
        commands = parser.get(
            section, "commands", fallback=parser.get("testenv", "commands", fallback="")
        )
        if not any(
            re.match(r"^(?:python\s+-m\s+)?pytest(?:\s|$)", line.strip())
            for line in commands.splitlines()
        ):
            continue
        dependencies = parser.get(
            section, "deps", fallback=parser.get("testenv", "deps", fallback="")
        )
        profiles.append(
            any(_pytest_cov_requirement(line) for line in dependencies.splitlines())
        )
    return profiles


def _pytest_cov_project(project):
    metadata = project.get("project", {})
    dependencies = (
        metadata.get("dependencies", []) if isinstance(metadata, dict) else []
    )
    if not isinstance(dependencies, list) or not all(
        isinstance(line, str) for line in dependencies
    ):
        return False
    if any(_pytest_cov_requirement(line) for line in dependencies):
        return True
    tools = project.get("tool", {})
    poetry = tools.get("poetry", {}) if isinstance(tools, dict) else {}
    if not isinstance(poetry, dict):
        return False
    groups = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    named = poetry.get("group", {})
    if isinstance(named, dict):
        groups.extend(
            group.get("dependencies", {})
            for group in named.values()
            if isinstance(group, dict) and group.get("optional", False) is False
        )
    return any(
        isinstance(dependencies, dict)
        and any(
            name.lower().replace("_", "-") == "pytest-cov" and isinstance(value, str)
            for name, value in dependencies.items()
        )
        for dependencies in groups
    )


def _pytest_cov_requirement(line):
    return (
        re.fullmatch(
            r"\s*pytest[-_]cov(?:\s*[<>=!~][A-Za-z0-9.*,+<>=!~ -]+)?\s*",
            line,
            re.IGNORECASE,
        )
        is not None
    )


def captured_distribution_provider(captured, distribution, *, include_optional=False):
    """Bind an exact captured distribution declaration, never installation or activation."""
    canonical = _distribution_name(distribution)
    if (
        canonical is None
        or not isinstance(captured, dict)
        or any(not isinstance(name, str) for name in captured)
    ):
        return None
    matches = []
    for name in ("requirements.txt", "pyproject.toml", "tox.ini"):
        if name not in captured:
            continue
        resolved = _captured_provider_file(
            name, captured[name], canonical, include_optional
        )
        if resolved is None:
            return None
        raw, declarations = resolved
        if declarations:
            matches.append((name, raw, declarations))
    if not matches:
        return None
    name, raw, declarations = matches[0]
    return {
        "path": name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "provider": canonical,
        "declaration_only": True,
        "declarations": declarations,
    }


def _captured_provider_file(name, raw, canonical, include_optional):
    if not isinstance(raw, bytes):
        return None
    try:
        decoded = raw.decode("utf-8")
        if name == "requirements.txt":
            declarations = _distribution_requirement_file(decoded, canonical)
        elif name == "pyproject.toml":
            declarations = _distribution_project_declarations(
                tomllib.loads(decoded), canonical, include_optional=include_optional
            )
        else:
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_string(decoded)
            commands = parser.get("testenv", "commands", fallback="")
            declarations = (
                _distribution_requirement_file(
                    parser.get("testenv", "deps", fallback=""), canonical
                )
                if commands.strip()
                else None
            )
            if canonical == "pytest-django" and not any(
                re.match(r"^(?:python\s+-m\s+)?pytest(?:\s|$)", line.strip())
                for line in commands.splitlines()
            ):
                declarations = []
    except (UnicodeError, ValueError, configparser.Error):
        return None
    return (raw, declarations) if declarations is not None else None


def captured_pytest_django_provider(captured):
    """Preserve the legacy pytest plugin declaration receipt and provider spelling."""
    result = captured_distribution_provider(
        captured, "pytest-django", include_optional=True
    )
    if result is None:
        return None
    return {
        "path": result["path"],
        "sha256": result["sha256"],
        "provider": "pytest_django",
        "declaration_only": True,
        **(
            {"declarations": result["declarations"]}
            if result["path"] == "pyproject.toml"
            else {}
        ),
    }


def captured_pytest_django_user_fixture(index, path, function, secret, scope_dynamic):
    """Bind a unique local password to the builtin database-backed user fixture."""
    if not _pytest_django_user_owner(index, path, function):
        return None
    call = _pytest_django_user_enrollment(index, path, function, secret)
    binding = _pytest_django_user_configuration(index, path, function)
    if call is None or binding is None:
        return None
    provider, selected, settings = binding
    settings_path = (
        index["source"].root.joinpath(*settings.split(".")).with_suffix(".py")
    )
    if not _pytest_django_user_settings(index, settings_path, scope_dynamic):
        return None
    if not _pytest_django_fixture_namespace_closed(index, path, scope_dynamic):
        return None
    fixture_provider = _pytest_django_user_receipt(
        index, path, settings_path, provider, selected, settings
    )
    return {
        **fixture_provider,
        "fixture_provider": fixture_provider,
        "profile": "SOURCE_BOUND_TEST_ACCOUNT_ENROLLMENT",
        "enrollment": call,
    }


def _pytest_django_user_owner(index, path, function):
    """Require an ordinary collected function with a required fixture argument."""
    if not isinstance(index["configuration_bytes"], dict):
        return False
    match function:
        case ast.FunctionDef(
            decorator_list=[],
            args=ast.arguments(posonlyargs=[], vararg=None, kwarg=None),
        ):
            pass
        case _:
            return False
    required = function.args.args[
        : len(function.args.args) - len(function.args.defaults)
    ]
    required += [
        arg
        for arg, default in zip(function.args.kwonlyargs, function.args.kw_defaults)
        if default is None
    ]
    source = index["source"]
    return (
        source.validate(path)
        and source.parents[path].get(id(function)) is index["modules"].get(path)
        and any(item.arg == "django_user_model" for item in required)
    )


def _pytest_django_user_enrollment(index, path, function, secret):
    """Locate one unpatched, direct enrollment using only the fixture provider."""
    calls = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "create_user"
    ]
    if len(calls) != 1:
        return None
    call = calls[0]
    if not _pytest_django_user_enrollment_arguments(call, secret):
        return None
    model = call.func.value.value
    provider_names = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Name) and node.id == "django_user_model"
    ]
    parent = index["source"].parents[path].get(id(call))
    if (
        provider_names != [model]
        or parent not in function.body
        or _pytest_django_user_provider_patched(function)
    ):
        return None
    return call


def _pytest_django_user_enrollment_arguments(call, secret):
    match call:
        case ast.Call(
            func=ast.Attribute(
                value=ast.Attribute(
                    value=ast.Name(id="django_user_model"), attr="objects"
                ),
                attr="create_user",
            ),
            args=[],
        ):
            pass
        case _:
            return False
    passwords = [item.value for item in call.keywords if item.arg == "password"]
    return (
        len(passwords) == 1
        and isinstance(passwords[0], ast.Name)
        and passwords[0].id == secret
    )


def _pytest_django_user_configuration(index, path, function):
    """Co-select the declared fixture provider, pytest configuration and settings."""
    captured = index["configuration_bytes"]
    provider = captured_pytest_django_provider(captured)
    active_groups = {
        "project.dependencies",
        "tool.poetry.dependencies",
        "tool.poetry.group.dev.dependencies",
        "dependency-groups.dev",
    }
    if not provider or not any(
        item.get("group") in active_groups
        for item in provider.get("declarations", ())
        if isinstance(item, dict)
    ):
        return None
    config_names = {
        "pytest.toml",
        ".pytest.toml",
        "pytest.ini",
        ".pytest.ini",
        "pyproject.toml",
        "setup.cfg",
    }
    selected = captured_pytest_configuration(
        {name: raw for name, raw in captured.items() if name in config_names},
        source_role_only=True,
    )
    if selected is None:
        return None
    settings = selected["options"].get("DJANGO_SETTINGS_MODULE")
    if not isinstance(settings, str):
        return None
    if not all(part.isidentifier() for part in settings.split(".")):
        return None
    if not _pytest_django_user_collection_selected(index, path, function, selected):
        return None
    return provider, selected, settings


def _pytest_django_user_collection_selected(index, path, function, selected):
    source = index["source"]
    relative = source.relative(path)
    options = selected["options"] if selected is not None else {}
    if (
        not isinstance(relative, str)
        or not _pytest_name_matches(
            relative.rsplit("/", 1)[-1],
            _pytest_patterns_from_options(options)["python_files"],
        )
        or not _pytest_name_matches(
            function.name, _pytest_patterns_from_options(options)["python_functions"]
        )
        or any(
            name == "pytest_django.py" or name.startswith("pytest_django/")
            for name in (source.relative(item) for item in index["modules"])
        )
    ):
        return False
    return True


def _pytest_django_user_settings(index, settings_path, scope_dynamic):
    """Close the captured settings namespace around Django's default user model."""
    settings_tree = index["modules"].get(settings_path)
    if settings_tree is None or not index["source"].validate(settings_path):
        return False
    installed_apps = _pytest_django_installed_apps(settings_tree)
    return (
        installed_apps is not None
        and "django.contrib.auth" in installed_apps
        and _pytest_django_default_user_closed(settings_tree)
        and not scope_dynamic(
            index, settings_path, settings_tree, tuple(ast.walk(settings_tree))
        )
    )


def _pytest_django_installed_apps(settings_tree):
    installed_rows = (
        [
            node
            for node in settings_tree.body
            if isinstance(node, (ast.Assign, ast.AnnAssign))
            and any(
                isinstance(target, ast.Name) and target.id == "INSTALLED_APPS"
                for target in (
                    node.targets if isinstance(node, ast.Assign) else [node.target]
                )
            )
        ]
        if settings_tree is not None
        else []
    )
    return (
        _pytest_literal_setting_values(
            settings_tree,
            installed_rows[0].value,
        )
        if len(installed_rows) == 1 and isinstance(installed_rows[0], ast.Assign)
        else None
    )


def _pytest_django_user_receipt(
    index, path, settings_path, provider, selected, settings
):
    source = index["source"]
    return {
        "schema": "factory.pytest-django-user-fixture.v1",
        "fixture": "django_user_model",
        "provider": "pytest-django",
        "provider_declaration": {
            key: provider[key] for key in ("path", "sha256", "provider")
        },
        "configuration": {
            key: selected["identity"][key] for key in ("path", "sha256", "bytes")
        },
        "test": {"path": source.relative(path), "sha256": source.inventory[path]},
        "settings_module": settings,
        "settings": {
            "path": source.relative(settings_path),
            "sha256": source.inventory[settings_path],
        },
        "database_semantics": "pytest-django-django_user_model-requires-db",
        "runtime_effects_unassessed": [
            option
            for option in ("--reuse-db", "--pdbcls")
            if option in str(selected["options"].get("addopts", ""))
        ],
        "execution_status": "NOT_EXECUTED",
        "runtime_assurance": "UNASSESSED",
    }


def _pytest_literal_setting_values(tree, expression, seen=()):
    """Resolve only stable module-local string collections and concatenations."""
    if isinstance(expression, ast.Constant) and isinstance(expression.value, str):
        return (expression.value,)
    if isinstance(expression, (ast.List, ast.Tuple, ast.Set)):
        values = [
            _pytest_literal_setting_values(tree, item, seen) for item in expression.elts
        ]
        return (
            tuple(value for group in values for value in group)
            if all(group is not None for group in values)
            else None
        )
    if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Add):
        left = _pytest_literal_setting_values(tree, expression.left, seen)
        right = _pytest_literal_setting_values(tree, expression.right, seen)
        return left + right if left is not None and right is not None else None
    if not isinstance(expression, ast.Name) or expression.id in seen:
        return None
    name = expression.id
    rows = [
        statement
        for statement in tree.body
        if isinstance(statement, ast.Assign)
        and len(statement.targets) == 1
        and isinstance(statement.targets[0], ast.Name)
        and statement.targets[0].id == name
    ]
    stores = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and node.id == name
        and isinstance(node.ctx, (ast.Store, ast.Del))
    ]
    if len(rows) != 1 or stores != [rows[0].targets[0]]:
        return None
    return _pytest_literal_setting_values(tree, rows[0].value, (*seen, name))


def _pytest_django_user_provider_patched(function):
    for call in (node for node in ast.walk(function) if isinstance(node, ast.Call)):
        if getattr(call.func, "attr", None) not in {"patch", "setattr"}:
            continue
        values = [
            node.value
            for node in ast.walk(call)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
        if not values or any(
            "django.contrib.auth" in value or "create_user" in value for value in values
        ):
            return True
    return False


def _pytest_django_fixture_namespace_closed(index, path, scope_dynamic):
    """Reject applicable fixture replacement, autouse effects and plugin injection."""
    source, modules = index["source"], index["modules"]
    parts = source.relative(path).split("/")
    for offset in range(len(parts) + 1):
        selected = (
            path
            if offset == len(parts)
            else source.root.joinpath(*parts[:offset], "conftest.py")
        )
        if selected in modules and (
            any(
                scope_dynamic(index, selected, owner, tuple(ast.walk(owner)))
                for owner in ast.walk(modules[selected])
                if isinstance(
                    owner, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)
                )
            )
            or not _pytest_django_fixture_scope_closed(source, modules, selected, path)
        ):
            return False
    return True


def _pytest_django_fixture_scope_closed(source, modules, selected, path):
    from .credential_role_constructor_provider import binding_occurrences

    tree = modules[selected]
    protected = {
        "django_user_model",
        "db",
        "django_db",
        "django_db_setup",
        "django_db_modify_db_settings",
        "django_db_blocker",
    }
    if any(
        binding_occurrences(tree.body, name) for name in protected | {"pytest_plugins"}
    ):
        return False
    aliases = {}
    for statement in tree.body:
        if isinstance(statement, ast.ImportFrom):
            if any(item.name in {"*", "pytest_plugins"} for item in statement.names):
                return False
            if statement.module == "pytest":
                aliases.update(
                    (item.asname or item.name, "pytest." + item.name)
                    for item in statement.names
                    if item.name == "fixture"
                )
        elif isinstance(statement, ast.Import):
            aliases.update(
                (item.asname or item.name.split(".")[0], "pytest")
                for item in statement.names
                if item.name == "pytest"
            )
    return _pytest_django_fixture_definitions_closed(
        tree, selected, path, protected, aliases
    )


def _pytest_django_fixture_definitions_closed(tree, selected, path, protected, aliases):
    for statement in tree.body:
        if isinstance(statement, (ast.Assign, ast.AnnAssign)) and any(
            isinstance(node, ast.Name) and node.id == "pytest_plugins"
            for node in ast.walk(statement)
        ):
            return False
        if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if statement.name in protected and selected != path:
            return False
        for decorator in statement.decorator_list:
            if not _pytest_protected_fixture(statement, decorator, aliases, protected):
                continue
            return False
    return True


def _pytest_protected_fixture(statement, decorator, aliases, protected):
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    canonical = (
        aliases.get(target.id)
        if isinstance(target, ast.Name)
        else aliases.get(target.value.id) + "." + target.attr
        if isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name)
        and target.value.id in aliases
        else None
    )
    if canonical != "pytest.fixture":
        return False
    name = statement.name
    if isinstance(decorator, ast.Call):
        for keyword in decorator.keywords:
            if keyword.arg == "name":
                if not isinstance(keyword.value, ast.Constant) or not isinstance(
                    keyword.value.value, str
                ):
                    return True
                name = keyword.value.value
            if keyword.arg == "autouse" and keyword.value is not None:
                if (
                    not isinstance(keyword.value, ast.Constant)
                    or type(keyword.value.value) is not bool
                    or keyword.value.value
                ):
                    return True
    return name in protected


def _pytest_django_default_user_closed(tree):
    protected = {"AUTH_USER_MODEL", "DATABASE_ROUTERS"}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Name)
            and node.id in protected
            or isinstance(node, ast.Attribute)
            and node.attr in protected
            or isinstance(node, ast.Constant)
            and node.value in protected
            or isinstance(node, ast.ImportFrom)
            and any(item.name == "*" or item.name in protected for item in node.names)
        ):
            return False
    return True


def _distribution_project_declarations(
    project, distribution, *, include_optional=False
):
    """Read required project/Poetry declarations; optional groups cannot supply providers."""
    if not isinstance(project, dict):
        return None
    declarations = _distribution_project_metadata(
        project.get("project", {}), distribution, include_optional
    )
    tools = project.get("tool", {})
    if declarations is None or not isinstance(tools, dict):
        return None
    dependency_groups = _distribution_dependency_groups(
        project.get("dependency-groups", {}), distribution, include_optional
    )
    if dependency_groups is None:
        return None
    poetry = _distribution_poetry_declarations(tools.get("poetry", {}), distribution)
    if poetry is None:
        return None
    return declarations + dependency_groups + poetry


def _distribution_dependency_groups(groups, distribution, include_optional):
    if not isinstance(groups, dict):
        return None
    declarations = []
    for group, values in groups.items():
        found = _distribution_declarations(
            values, "dependency-groups." + group, distribution
        )
        if found is None:
            return None
        if include_optional:
            declarations.extend(found)
    return declarations


def _distribution_project_metadata(metadata, distribution, include_optional):
    if not isinstance(metadata, dict):
        return None
    declarations = []
    for field, group in (
        ("dependencies", "project.dependencies"),
        ("optional-dependencies", "project.optional-dependencies"),
    ):
        values = metadata.get(field, [] if field == "dependencies" else {})
        if field == "dependencies":
            if not isinstance(values, list) or not all(
                isinstance(item, str) for item in values
            ):
                return None
            found = _distribution_declarations(values, group, distribution)
            if found is None:
                return None
            declarations.extend(found)
            continue
        if not isinstance(values, dict):
            return None
        for subgroup, items in values.items():
            found = _distribution_declarations(
                items, group + "." + subgroup, distribution
            )
            if found is None:
                return None
            if include_optional:
                declarations.extend(found)
    return declarations


def _distribution_poetry_declarations(poetry, distribution):
    groups = _distribution_poetry_groups(poetry, distribution)
    if groups is None:
        return None
    declarations = []
    for group, values in groups:
        if not isinstance(values, dict):
            return None
        for name, constraint in values.items():
            if not isinstance(name, str) or _distribution_name(name) != distribution:
                continue
            if not isinstance(constraint, str) or not re.fullmatch(
                r"(?:\*|[\^~<>=!0-9][0-9.*,+<>=!~^| -]*)", constraint.strip()
            ):
                return None
            declarations.append(
                {"group": group, "requirement": f"{distribution} {constraint}"}
            )
    return declarations


def _distribution_poetry_groups(poetry, distribution):
    if not isinstance(poetry, dict) or not isinstance(poetry.get("group", {}), dict):
        return None
    groups = [
        ("tool.poetry.dependencies", poetry.get("dependencies", {})),
        ("tool.poetry.dev-dependencies", poetry.get("dev-dependencies", {})),
    ]
    for name, group in poetry.get("group", {}).items():
        if (
            not isinstance(group, dict)
            or type(group.get("optional", False)) is not bool
        ):
            return None
        dependencies = group.get("dependencies", {})
        if not isinstance(dependencies, dict):
            return None
        if group.get("optional", False) is False:
            groups.append(("tool.poetry.group." + name + ".dependencies", dependencies))
        elif distribution in {
            _distribution_name(key) for key in dependencies if isinstance(key, str)
        }:
            return None
    return groups


def _distribution_name(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._-]*", value
    ):
        return None
    return re.sub(r"[-_.]+", "-", value).lower()


def _distribution_candidate(line):
    match = (
        re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if isinstance(line, str)
        else None
    )
    return _distribution_name(match.group(1)) if match else None


def _distribution_requirement(line, distribution):
    match = (
        re.fullmatch(
            r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*([<>=!~][A-Za-z0-9.*,+<>=!~ -]*))?\s*",
            line,
        )
        if isinstance(line, str)
        else None
    )
    return bool(match and _distribution_name(match.group(1)) == distribution)


def _distribution_declarations(lines, group, distribution):
    declarations = []
    for line in lines:
        candidate = _distribution_candidate(line)
        if candidate == distribution:
            if not _distribution_requirement(line, distribution):
                return None
            declarations.append({"group": group, "requirement": line.strip()})
    return declarations


def _distribution_requirement_file(text, distribution):
    lines = text.splitlines()
    if any(
        line.strip().startswith(
            ("-r", "--requirement", "-c", "--constraint", "-e", "--editable")
        )
        for line in lines
    ):
        return None
    return _distribution_declarations(lines, "requirements.txt", distribution)


def _supported_pytest_function_patterns(options):
    for option in ("python_files", "python_functions", "python_classes"):
        if option not in options:
            continue
        patterns = _pytest_pattern_list(options[option])
        if not isinstance(patterns, list) or any(
            not isinstance(pattern, str)
            or not pattern.strip()
            or len(pattern) > 256
            or any(ord(character) < 32 for character in pattern)
            for pattern in patterns
        ):
            return False
        if len(patterns) > 64:
            return False
    return True


def _pytest_patterns_from_options(options):
    from .review_audits import (
        _TEST_CLASS_PATTERNS,
        _TEST_FILE_PATTERNS,
        _TEST_FUNCTION_PATTERNS,
    )

    defaults = {
        "python_files": list(_TEST_FILE_PATTERNS),
        "python_functions": list(_TEST_FUNCTION_PATTERNS),
        "python_classes": list(_TEST_CLASS_PATTERNS),
    }
    return {
        name: _pytest_pattern_list(options[name]) if name in options else values
        for name, values in defaults.items()
    }


def _pytest_config_uses_custom_collection(options):
    if "pytest_plugins" in options:
        return True
    addopts = options.get("addopts", "")
    if isinstance(addopts, list) and all(isinstance(value, str) for value in addopts):
        addopts = " ".join(addopts)
    if not isinstance(addopts, str):
        return True
    return any(
        token.startswith("-p")
        or token.split("=", 1)[0]
        in {
            "--",
            "--cache-clear",
            "--cache-show",
            "--failed-first",
            "--ff",
            "--last-failed",
            "--last-failed-no-failures",
            "--lf",
            "--lfnf",
            "--new-first",
            "--nf",
            "--ignore",
            "--ignore-glob",
            "--deselect",
            "--doctest-modules",
            "--pyargs",
            "--confcutdir",
            "--noconftest",
            "--collect-in-virtualenv",
            "--import-mode",
            "--override-ini",
        }
        for token in _pytest_collection_flags(addopts.split())
    )


def _pytest_collection_flags(tokens):
    """Omit cache and external plugin disables from collection analysis."""
    position = 0
    while position < len(tokens):
        if position + 1 < len(tokens) and disables_external_plugin(
            tokens[position], tokens[position + 1]
        ):
            position += 2
        else:
            yield tokens[position]
            position += 1


def _pytest_custom_collection_state(options):
    """Distinguish builtin collector modes from invalid/external configuration."""
    addopts = options.get("addopts", "")
    if isinstance(addopts, list) and all(isinstance(value, str) for value in addopts):
        addopts = " ".join(addopts)
    if not isinstance(addopts, str):
        return _INVALID_PYTEST_CONFIG
    tokens = iter(addopts.split())
    remaining = []
    for token in tokens:
        if token == "--doctest-modules":
            continue
        if token == "--import-mode" or token.startswith("--import-mode="):
            mode = (
                next(tokens, None)
                if token == "--import-mode"
                else token.partition("=")[2]
            )
            if mode not in {"prepend", "append", "importlib"}:
                return _INVALID_PYTEST_CONFIG
            continue
        remaining.append(token)
    if _pytest_config_uses_custom_collection({**options, "addopts": remaining}):
        return _UNSUPPORTED_PYTEST_CONFIG
    return _UNMODELED_BUILTIN_COLLECTION


def _pytest_static_discovery_options(options):
    """Select literal roots only when no other option changes test discovery."""
    if set(options) - {
        "addopts",
        "doctest_optionflags",
        "filterwarnings",
        "minversion",
        "python_classes",
        "python_files",
        "python_functions",
        "strict",
        "testpaths",
    }:
        return None
    flags = _pytest_pattern_list(options.get("addopts"))
    paths = _pytest_pattern_list(options.get("testpaths"))
    if (
        not isinstance(flags, list)
        or not isinstance(paths, list)
        or not 0 < len(paths) <= 64
    ):
        return None
    if not all(
        isinstance(path, str)
        and len(path) <= 240
        and re.fullmatch(
            r"[A-Za-z0-9_-]+(?:[.][A-Za-z0-9_-]+)*(?:/[A-Za-z0-9_-]+(?:[.][A-Za-z0-9_-]+)*)*",
            path,
        )
        for path in paths
    ):
        return None
    # A TOML array is already tokenized; neither embedded whitespace nor
    # unexpected options may be silently interpreted as reporting flags.
    reporting = {"-ra", "-q", "-v", "--quiet", "--verbose", "--disable-warnings"}
    values = [flag for flag in _pytest_collection_flags(flags) if flag not in reporting]
    if values in (["--import-mode=importlib"], ["--import-mode", "importlib"]):
        return "importlib", sorted(set(paths))
    if values == ["--doctest-modules"]:
        return "doctest", sorted(set(paths))
    return None


def _pytest_pattern_list(value):
    return value.split() if isinstance(value, str) else value


_ABSENT_PYTEST_SECTION = object()


_INVALID_PYTEST_CONFIG = object()


_UNSUPPORTED_PYTEST_CONFIG = object()


_UNMODELED_BUILTIN_COLLECTION = object()


def captured_pytest_helpers():
    """Bind live parser predicates and immutable policies into cache epochs."""
    return tuple(
        value
        for name, value in globals().items()
        if callable(value) and getattr(value, "__module__", None) == __name__
    ) + (
        _PYTEST_CACHE_DISABLE,
        _PYTEST_ARGUMENT_EFFECTS,
        DJANGO_IMPLICIT_KEY_EFFECTS,
        DJANGO_IMPLICIT_KEY_METHODS,
        NATIVE_DJANGO_RUNNER_PROVIDERS,
        yaml.compose,
        yaml.Loader,
        yaml.MappingNode,
        yaml.SequenceNode,
        yaml.ScalarNode,
        shlex.split,
        shlex.shlex,
    )


def _setup_cfg_allows_static_selection(captured):
    setup_cfg = captured.get("setup.cfg")
    if setup_cfg is not None:
        if not isinstance(setup_cfg, bytes):
            return False
        sections = _distribution_setup_cfg_sections(setup_cfg)
        if sections is None:
            return False
        if any(
            section in sections
            for section in ("options", "options.packages", "options.packages.find")
        ):
            return False
    return True


def _distribution_selection_excludes_source(captured, path):
    """Resolve an exclusion only from a supported captured build configuration."""
    if not _setup_cfg_allows_static_selection(captured):
        return None
    raw = captured.get("pyproject.toml")
    if raw is not None and not isinstance(raw, bytes):
        return None
    document = _distribution_toml_document(raw) if raw is not None else {}
    if document is None:
        return None
    build_system = document.get("build-system", {})
    if not isinstance(build_system, dict):
        return None
    backend = build_system.get("build-backend")
    if backend == "hatchling.build":
        if "hatch.toml" in captured:
            return None
        return _hatch_default_wheel_scope(captured, document, raw, path)
    if backend not in {
        "setuptools.build_meta",
        "setuptools.build_meta:__legacy__",
        None,
    }:
        return None
    if raw is None:
        setup_py = captured.get("setup.py")
        return _package_scope_proof(
            "setup.py", setup_py, _literal_setup_packages(setup_py), path.parts
        )
    if backend is None or "setup.py" in captured:
        return None
    return _setuptools_distribution_exclusion(document, raw, path)


def _setuptools_distribution_exclusion(document, raw, path):
    tool = document.get("tool")
    if not isinstance(tool, dict):
        return None
    setuptools = tool.get("setuptools")
    if not isinstance(setuptools, dict):
        return None
    if not _setuptools_package_data_is_bounded(setuptools):
        return None
    if "packages" in setuptools and isinstance(setuptools["packages"], list):
        packages = setuptools["packages"]
        if "package-dir" in setuptools or not all(
            isinstance(item, str) and item for item in packages
        ):
            return None
        return _package_scope_proof(
            "pyproject.toml", raw, packages, path.parts, "setuptools_static_packages"
        )
    packages = setuptools.get("packages")
    if isinstance(packages, dict) and set(packages) - {"find"}:
        return None
    find = packages.get("find") if isinstance(packages, dict) else None
    if not isinstance(find, dict):
        return None
    if (
        set(find) - {"include", "exclude", "where", "namespaces"}
        or type(find.get("namespaces", True)) is not bool
    ):
        return None
    if "package-dir" in setuptools:
        return _setuptools_mapped_root_exclusion(
            setuptools["package-dir"], find, path, raw
        )
    return _setuptools_find_exclusion(find, path, raw)


def _setuptools_mapped_root_exclusion(mapping, find, path, raw):
    if not isinstance(mapping, dict) or set(mapping) != {""}:
        return None
    root = mapping[""]
    if not (
        isinstance(root, str)
        and re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", root) is not None
        and find.get("where") == [root]
        and _setuptools_find_inputs(find) is not None
    ):
        return None
    # Inside the source root, an omitted package can still ship as package data.
    if PurePosixPath(path.as_posix().casefold()).is_relative_to(root.casefold()):
        return None
    return _manifest_scope_proof("pyproject.toml", raw, "setuptools_mapped_source_root")


def _setuptools_find_inputs(find):
    include = find.get("include", ["*"])
    exclude = find.get("exclude", [])
    where = find.get("where", ["."])
    if not all(
        isinstance(items, list) and all(isinstance(x, str) for x in items)
        for items in (include, exclude, where)
    ):
        return None
    roots = [PurePosixPath(root.replace("\\", "/")) for root in where]
    if any(
        root.is_absolute()
        or ".." in root.parts
        or root.as_posix().startswith("/")
        or re.match(r"^[A-Za-z]:", root.as_posix())
        for root in roots
    ):
        return None
    return roots, include, exclude


def _setuptools_find_exclusion(find, path, raw):
    inputs = _setuptools_find_inputs(find)
    if inputs is None:
        return None
    roots, include, exclude = inputs
    matched_root = False
    for root in roots:
        try:
            relative = path if root == PurePosixPath(".") else path.relative_to(root)
        except ValueError:
            continue
        package_parts = relative.parts[:-1]
        if not package_parts:
            return None
        matched_root = True
        package = ".".join(package_parts)
        if any(fnmatchcase(package, pattern) for pattern in exclude):
            continue
        if include and not any(fnmatchcase(package, pattern) for pattern in include):
            continue
        return None
    basis = (
        "setuptools_package_name_filter" if matched_root else "setuptools_find_roots"
    )
    return _manifest_scope_proof("pyproject.toml", raw, basis)


@lru_cache(maxsize=32)
def _distribution_toml_document(raw):
    if not isinstance(raw, bytes):
        return None
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, TypeError):
        return None


@lru_cache(maxsize=32)
def _distribution_setup_cfg_sections(raw):
    if not isinstance(raw, bytes):
        return None
    parser = configparser.ConfigParser()
    try:
        parser.read_string(raw.decode("utf-8"))
    except (UnicodeError, configparser.Error):
        return None
    return frozenset(parser.sections())


def captured_hatch_wheel_roots(raw):
    """Read explicit Hatch wheel package roots, with no file or hook overrides."""
    document = _distribution_toml_document(raw) or {}
    if document.get("build-system") != {
        "build-backend": "hatchling.build",
        "requires": ["hatchling"],
    }:
        return ()
    settings = document
    for key in ("tool", "hatch", "build", "targets", "wheel"):
        settings = settings.get(key)
        if not isinstance(settings, dict):
            return ()
        next_key = {
            "hatch": "build",
            "build": "targets",
            "targets": "wheel",
            "wheel": "packages",
        }.get(key)
        if next_key and set(settings) != {next_key}:
            return ()
    return _hatch_package_roots(settings["packages"])


def _hatch_package_roots(packages):
    if (
        not isinstance(packages, list)
        or not packages
        or not all(
            isinstance(p, str)
            and re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", p)
            for p in packages
        )
    ):
        return ()
    return tuple(PurePosixPath(package) for package in packages)


def captured_unpacked_consumer(root_raw, consumer_raw):
    """Check that a distinct unpacked consumer explicitly depends on the root project."""
    root = _distribution_toml_document(root_raw) or {}
    consumer = _distribution_toml_document(consumer_raw) or {}
    project, local = root.get("project"), consumer.get("project")
    tools = consumer.get("tool")
    uv = tools.get("uv") if isinstance(tools, dict) else None
    if not all(isinstance(row, dict) for row in (project, local, uv)):
        return False
    name = _distribution_name(project.get("name"))
    if (
        not name
        or not _distribution_name(local.get("name"))
        or name == _distribution_name(local.get("name"))
    ):
        return False
    return uv.get("package") is False and bool(
        captured_distribution_provider({"pyproject.toml": consumer_raw}, name)
    )


def _hatch_default_wheel_scope(captured, document, raw, path):
    project = document.get("project")
    name = project.get("name") if isinstance(project, dict) else None
    if not isinstance(name, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._-]*", name
    ):
        return None
    tool = document.get("tool")
    hatch = tool.get("hatch") if isinstance(tool, dict) else None
    build = hatch.get("build", {}) if isinstance(hatch, dict) else None
    targets = build.get("targets", {}) if isinstance(build, dict) else None
    sdist = targets.get("sdist", {}) if isinstance(targets, dict) else None
    if (
        not isinstance(build, dict)
        or set(build) - {"targets"}
        or not isinstance(targets, dict)
        or set(targets) - {"sdist"}
        or not isinstance(sdist, dict)
    ):
        return None
    package = re.sub(r"[-_.]+", "_", name).lower()
    selected = next(
        (
            candidate
            for candidate in (
                PurePosixPath(package, "__init__.py"),
                PurePosixPath("src", package, "__init__.py"),
                PurePosixPath(package + ".py"),
            )
            if isinstance(captured.get(candidate.as_posix()), bytes)
        ),
        None,
    )
    if selected is not None:
        selected_roots = [selected.parent] if selected.name == "__init__.py" else []
        selected_files = {selected}
    else:
        selected_roots = sorted(
            {
                candidate.parent
                for candidate in (
                    PurePosixPath(relative.replace("\\", "/"))
                    for relative in captured
                    if isinstance(relative, str)
                )
                if candidate.name == "__init__.py"
                and candidate.parent.name == package
                and len(candidate.parent.parts) > 1
                and isinstance(captured.get(candidate.as_posix()), bytes)
            }
        )
        selected_files = set()
    if not selected_roots and not selected_files:
        return None
    if any(path == root or root in path.parents for root in selected_roots):
        return None
    if path in selected_files:
        return None
    return _manifest_scope_proof(
        "pyproject.toml", raw, "hatch_default_project_name_wheel_heuristic"
    )


def _literal_setup_packages(raw):
    if not isinstance(raw, bytes):
        return None
    try:
        tree = ast.parse(raw.decode("utf-8"))
    except (UnicodeError, SyntaxError, ValueError):
        return None
    imported = {
        alias.asname or alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        and node.module in {"setuptools", "distutils.core"}
        for alias in node.names
        if alias.name == "setup"
    }
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in imported
    ]
    if (
        len(calls) != 1
        or not any(
            isinstance(statement, ast.Expr) and statement.value is calls[0]
            for statement in tree.body
        )
        or any(
            keyword.arg is None
            or keyword.arg
            in {
                "package_dir",
                "py_modules",
                "data_files",
                "scripts",
                "script_files",
                "package_data",
                "include_package_data",
            }
            for keyword in calls[0].keywords
        )
        or any(
            isinstance(node, ast.Name)
            and node.id in imported
            and isinstance(node.ctx, (ast.Store, ast.Del))
            for node in ast.walk(tree)
        )
    ):
        return None
    values = [
        keyword.value for keyword in calls[0].keywords if keyword.arg == "packages"
    ]
    if len(values) != 1 or not isinstance(values[0], ast.List):
        return None
    packages = [item.value for item in values[0].elts if isinstance(item, ast.Constant)]
    return (
        packages
        if len(packages) == len(values[0].elts)
        and all(isinstance(item, str) for item in packages)
        else None
    )


def _setuptools_package_data_is_bounded(setuptools):
    """Validate data options without treating them as package-selection inputs."""
    allowed = {
        "packages",
        "package-dir",
        "include-package-data",
        "package-data",
        "exclude-package-data",
    }
    if set(setuptools) - allowed:
        return False
    include_data = setuptools.get("include-package-data")
    if include_data is not None and type(include_data) is not bool:
        return False
    for key in ("package-data", "exclude-package-data"):
        mapping = setuptools.get(key, {})
        if not isinstance(mapping, dict):
            return False
        for package, patterns in mapping.items():
            if (
                not isinstance(package, str)
                or not isinstance(patterns, list)
                or not all(isinstance(pattern, str) for pattern in patterns)
            ):
                return False
            for pattern in patterns:
                normalized = pattern.replace("\\", "/")
                path = PurePosixPath(normalized)
                if (
                    path.is_absolute()
                    or ".." in path.parts
                    or re.match(r"^[A-Za-z]:", normalized)
                ):
                    return False
    # These options affect files in selected packages; they do not add package
    # names. Other distribution inputs remain unsupported.
    return True


def _package_scope_proof(
    path, raw, packages, parts, basis="setuptools_static_packages"
):
    if packages is None or not all(
        isinstance(package, str)
        and package
        and all(part.isidentifier() for part in package.split("."))
        for package in packages
    ):
        return None
    candidate = ".".join(parts[:-1])
    if any(
        candidate == package or candidate.startswith(package + ".")
        for package in packages
    ):
        return None
    return _manifest_scope_proof(path, raw, basis)


def _manifest_scope_proof(path, raw, basis):
    if not isinstance(raw, bytes):
        return None
    return {"path": path, "sha256": hashlib.sha256(raw).hexdigest(), "basis": basis}


def captured_validation_marker_context(index, path, node):
    """Describe a captured validation-only test assertion and its unresolved consumer."""
    if not _marker_literal_assignment(node) or len(index.snapshots) > 128:
        return None
    if not index.validate(path):
        return None
    tree = index.snapshots[path]
    owner = index.parents[path].get(id(node))
    if not _marker_selected_test(index, path, tree, owner):
        return None
    paths = index.module_paths()
    if paths is None or any(
        stem + suffix in paths
        for stem in ("fastapi", "pydantic", "pytest", "starlette")
        for suffix in (".py", "/__init__.py")
    ):
        return None
    context = {"source": index, "module_paths": paths, "modules": index.snapshots}
    request = _marker_request_context(context, path, owner, node)
    if request is None:
        return None
    call, installation, route, status, no_echo = request
    chain = _marker_unresolved_dispatch(context, path, owner, installation)
    if chain is None:
        return None
    return {
        "scope": "CAPTURED_IN_PROCESS_VALIDATION_TEST",
        "operand_role": "INPUT_MARKER_IN_VALIDATION_ASSERTION",
        "disposition": "RETAIN_REVIEW",
        "consumer_authority": "UNRESOLVED_SHARED_CLASSIFIER_REGISTRY",
        "consumer_resolution": "CAPTURED_REGISTRATION_AND_DECLARED_ENGINE_TYPE",
        "test": _marker_evidence(index, path, owner),
        "route": _marker_evidence(index, path, route),
        "request": _marker_evidence(index, path, call),
        "assertions": [
            _marker_evidence(index, path, item) for item in (status, no_echo)
        ],
        "unresolved_consumer": [
            _marker_evidence(index, origin, item) for origin, item in chain
        ],
        "runtime_execution": "UNASSESSED",
    }


def _marker_literal_assignment(node):
    match node:
        case ast.Assign(targets=[ast.Name()], value=ast.Constant(value=str() as text)):
            return 0 < len(text) <= 1024
    return False


def _marker_selected_test(index, path, tree, owner):
    if not isinstance(owner, ast.FunctionDef) or owner not in tree.body:
        return False
    a = owner.args
    if any(
        (a.args, a.posonlyargs, a.kwonlyargs, a.vararg, a.kwarg, owner.decorator_list)
    ):
        return False
    return captured_pytest_function_selected(
        index, path, owner, captured_pytest_documents(tree)
    )


def _marker_request_context(context, path, owner, node):
    from .credential_role_constructor_provider import binding_occurrences
    from .mock_fixture_provenance import _app_expression_name

    marker = node.targets[0].id
    if binding_occurrences(owner.body, marker) != [node.targets[0]]:
        return None
    position = owner.body.index(node)
    following = owner.body[position + 1 : position + 5]
    if len(following) != 4:
        return None
    match following[0]:
        case ast.Assign(
            targets=[ast.Name(id=response)],
            value=ast.Call(
                func=ast.Attribute(
                    value=ast.Call(func=client, args=[ast.Name(id=app)], keywords=[]),
                    attr="post",
                ),
                args=[ast.Constant(value=str() as endpoint)],
                keywords=[ast.keyword(arg="json", value=ast.Dict() as payload)],
            ) as call,
        ) if endpoint.startswith("/") and _app_expression_name(
            context, path, client, owner
        ) in {"fastapi.testclient.TestClient", "starlette.testclient.TestClient"}:
            pass
        case _:
            return None
    schema = _marker_inert_route(context, path, owner, app, endpoint, position)
    checks = _marker_negative_assertions(following[1:], marker, response)
    if schema is None or checks is None:
        return None
    install, route, fields, decorator = schema
    status, no_echo = checks
    if not _marker_invalid_payload(payload, fields, marker):
        return None
    if _marker_loads(owner, marker) != _marker_loads(call, marker) | _marker_loads(
        no_echo, marker
    ):
        return None
    if _marker_loads(owner, app) != {
        install.args[0],
        decorator.func.value,
        call.func.value.args[0],
    }:
        return None
    return call, install, route, status, no_echo


def _marker_loads(node, name):
    return {
        item
        for item in ast.walk(node)
        if isinstance(item, ast.Name)
        and item.id == name
        and isinstance(item.ctx, ast.Load)
    }


def _marker_inert_route(context, path, owner, app, endpoint, marker_position):
    from .credential_role_constructor_provider import binding_occurrences
    from .mock_fixture_provenance import _app_expression_name

    if marker_position < 3:
        return None
    allocation, placement, route = owner.body[marker_position - 3 : marker_position]
    match allocation, placement, route:
        case (
            ast.Assign(
                targets=[ast.Name(id=allocated)],
                value=ast.Call(func=factory, args=[], keywords=[]),
            ),
            ast.Expr(
                value=ast.Call(args=[ast.Name(id=passed)], keywords=[]) as install
            ),
            ast.FunctionDef(
                decorator_list=[
                    ast.Call(
                        func=ast.Attribute(value=ast.Name(id=receiver), attr="post"),
                        args=[ast.Constant(value=route_path)],
                        keywords=[],
                    ) as decorator
                ],
                args=ast.arguments(
                    posonlyargs=[],
                    args=[ast.arg(annotation=ast.Name(id=model))],
                    kwonlyargs=[],
                    defaults=[],
                    vararg=None,
                    kwarg=None,
                ),
                body=[ast.Return(value=ast.Dict(keys=[], values=[]))],
            ),
        ) if app == allocated == passed == receiver and route_path == endpoint:
            pass
        case _:
            return None
    if (
        _app_expression_name(context, path, factory, owner) != "fastapi.FastAPI"
        or binding_occurrences(owner.body, app) != allocation.targets
    ):
        return None
    fields = _marker_model_fields(context, path, owner, model, marker_position)
    return (install, route, fields, decorator) if fields else None


def _marker_model_fields(context, path, owner, model, marker_position):
    from .credential_role_constructor_provider import binding_occurrences
    from .mock_fixture_provenance import _app_expression_name

    if binding_occurrences(owner.body, "str") or binding_occurrences(
        context["modules"][path].body, "str"
    ):
        return None
    match binding_occurrences(owner.body, model):
        case [ast.ClassDef(bases=[base], keywords=[], decorator_list=[]) as cls] if (
            cls in owner.body[: marker_position - 3]
            and _app_expression_name(context, path, base, owner) == "pydantic.BaseModel"
            and not getattr(cls, "type_params", ())
        ):
            pass
        case _:
            return None
    fields = set()
    for member in cls.body:
        match member:
            case ast.AnnAssign(
                target=ast.Name(id=name), annotation=ast.Name(id="str"), value=None
            ) if name not in fields and not name.startswith("_"):
                fields.add(name)
            case _:
                return None
    return fields


def _marker_invalid_payload(payload, fields, marker):
    if any(
        not isinstance(item, ast.Constant) or type(item.value) is not str
        for item in payload.keys
    ):
        return False
    names = [item.value for item in payload.keys]
    if set(names) != fields or len(names) != len(fields):
        return False
    marker_values = [
        item
        for item in payload.values
        if isinstance(item, ast.Name) and item.id == marker
    ]
    return (
        len(marker_values) == 1
        and all(
            item is marker_values[0] or isinstance(item, ast.Constant)
            for item in payload.values
        )
        and any(
            isinstance(item, ast.Constant) and type(item.value) is int
            for item in payload.values
        )
    )


def _marker_negative_assertions(statements, marker, response):
    match statements:
        case [
            ast.Assign(
                targets=[ast.Name(id=text)],
                value=ast.Attribute(value=ast.Name(id=body_source), attr="text"),
            ),
            ast.Assert(
                test=ast.Compare(
                    left=ast.Attribute(
                        value=ast.Name(id=status_source), attr="status_code"
                    ),
                    ops=[ast.Eq()],
                    comparators=[ast.Constant(value=422)],
                ),
                msg=None,
            ) as status,
            ast.Assert(
                test=ast.Compare(
                    left=ast.Name(id=found),
                    ops=[ast.NotIn()],
                    comparators=[ast.Name(id=observed)],
                ),
                msg=None,
            ) as no_echo,
        ] if (
            body_source == status_source == response
            and found == marker
            and observed == text
        ):
            return status, no_echo
    return None


def _marker_source_export(context, name):
    from .credential_role_constructor_provider import binding_occurrences

    if not isinstance(name, str) or "." not in name:
        return None
    module, member = name.rsplit(".", 1)
    stem = module.replace(".", "/")
    paths = context["module_paths"]
    choices = [
        paths[key] for key in (stem + ".py", stem + "/__init__.py") if key in paths
    ]
    if len(choices) != 1 or choices[0] is None:
        return None
    path = choices[0]
    source = context["source"]
    if not source.validate(path):
        return None
    tree = source.snapshots[path]
    match binding_occurrences(tree.body, member):
        case [ast.AsyncFunctionDef() as fn] if fn in tree.body:
            return path, fn
    return _reference_local_export(source, path, member)


def _marker_unresolved_dispatch(context, path, owner, install):
    from .mock_fixture_provenance import _app_expression_name

    selected = _marker_source_export(
        context, _app_expression_name(context, path, install.func, owner)
    )
    if selected is None or not isinstance(selected[1], ast.FunctionDef):
        return None
    install_path, installer = selected
    handler = _marker_selected_handler(context, install_path, installer)
    if handler is None:
        return None
    handler_path, callback = handler
    pipeline = _marker_exception_forwarding(context, handler_path, callback)
    if pipeline is None:
        return None
    pipeline_path, handler_fn = pipeline
    dispatch = _marker_registry_dispatch(context, pipeline_path, handler_fn)
    if dispatch is None:
        return None
    return (
        (install_path, installer),
        (handler_path, callback),
        (pipeline_path, handler_fn),
        *dispatch,
    )


def _marker_selected_handler(context, path, installer):
    from .credential_role_constructor_provider import binding_occurrences
    from .mock_fixture_provenance import _app_expression_name

    if not installer.args.args or installer.decorator_list:
        return None
    receiver = installer.args.args[0].arg
    if binding_occurrences(installer.body, receiver):
        return None
    handlers = []
    for row in installer.body:
        match row:
            case ast.Expr(
                value=ast.Call(
                    func=ast.Attribute(
                        value=ast.Name(id=app), attr="add_exception_handler"
                    ),
                    args=[error, function],
                    keywords=[],
                )
            ) if app == receiver:
                if (
                    _app_expression_name(context, path, error, installer)
                    == "fastapi.exceptions.RequestValidationError"
                ):
                    handlers.append(
                        _marker_source_export(
                            context,
                            _app_expression_name(context, path, function, installer),
                        )
                    )
    return handlers[0] if len(handlers) == 1 else None


def _marker_exception_forwarding(context, path, callback):
    from .credential_role_constructor_provider import binding_occurrences
    from .mock_fixture_provenance import _app_expression_name

    if not isinstance(callback, ast.AsyncFunctionDef) or callback.decorator_list:
        return None
    kinds = [
        arg.arg
        for arg in callback.args.args
        if _app_expression_name(context, path, arg.annotation, callback)
        == "fastapi.exceptions.RequestValidationError"
    ]
    if len(kinds) != 1 or binding_occurrences(callback.body, kinds[0]):
        return None
    match callback.body[-1]:
        case ast.Return(
            value=ast.Call(
                args=[
                    ast.Call(
                        func=forward, args=[ast.Name(id=original)], keywords=keywords
                    )
                ],
                keywords=[],
            )
        ) if original == kinds[0] and {item.arg for item in keywords} >= {
            "engine",
            "formatter",
        }:
            return _marker_source_export(
                context, _app_expression_name(context, path, forward, callback)
            )
    return None


def _marker_registry_dispatch(context, path, pipeline):
    from .credential_role_constructor_provider import binding_occurrences
    from .mock_fixture_provenance import _app_expression_name

    if not isinstance(pipeline, ast.FunctionDef) or not pipeline.args.args:
        return None
    original = pipeline.args.args[0].arg
    dispatches = [
        item
        for item in ast.walk(pipeline)
        if isinstance(item, ast.Call)
        and isinstance(item.func, ast.Attribute)
        and item.func.attr == "classify"
        and len(item.args) == 1
        and isinstance(item.args[0], ast.Name)
        and item.args[0].id == original
    ]
    if len(dispatches) != 1 or not isinstance(dispatches[0].func.value, ast.Name):
        return None
    name = dispatches[0].func.value.id
    candidates = [arg.annotation for arg in pipeline.args.kwonlyargs if arg.arg == name]
    if len(candidates) != 1 or binding_occurrences(pipeline.body, name):
        return None
    selected = _marker_source_export(
        context, _app_expression_name(context, path, candidates[0], pipeline)
    )
    return (
        _marker_selected_registry(context, selected) if selected is not None else None
    )


def _marker_selected_registry(context, selected):
    from .credential_role_constructor_provider import binding_occurrences
    from .mock_fixture_provenance import _app_expression_name

    path, engine = selected
    if not isinstance(engine, ast.ClassDef):
        return None
    match binding_occurrences(engine.body, "classify"):
        case [ast.FunctionDef() as classify]:
            pass
        case _:
            return None
    match _marker_classifier_iteration(classify):
        case str() as method:
            pass
        case _:
            return None
    match binding_occurrences(engine.body, method):
        case [ast.FunctionDef() as active]:
            pass
        case _:
            return None
    reads = [
        item
        for item in ast.walk(active)
        if isinstance(item, ast.Call)
        and getattr(item.func, "attr", None) == "registered_classifiers"
        and not item.args
        and not item.keywords
    ]
    if len(reads) != 1:
        return None
    registry = _marker_source_export(
        context, _app_expression_name(context, path, reads[0].func, active)
    )
    if registry is None or not isinstance(registry[1], ast.FunctionDef):
        return None
    match registry[1].body:
        case [
            ast.Return(
                value=ast.Call(func=ast.Name(id="list"), args=[ast.Name()], keywords=[])
            )
        ]:
            return ((path, classify), (path, reads[0]), registry)
    return None


def _marker_classifier_iteration(classify):
    if len(classify.args.args) != 2:
        return None
    owner, exception = [item.arg for item in classify.args.args]
    for row in classify.body:
        match row:
            case ast.For(
                target=ast.Name(id=member),
                iter=ast.Call(
                    func=ast.Attribute(value=ast.Name(id=receiver), attr=method),
                    args=[],
                    keywords=[],
                ),
                body=[
                    ast.Assign(
                        value=ast.Call(
                            func=ast.Attribute(
                                value=ast.Name(id=classifier), attr="classify"
                            ),
                            args=[ast.Name(id=item)],
                            keywords=[],
                        )
                    ),
                    *_,
                ],
            ) if receiver == owner and member == classifier and item == exception:
                return method
    return None


def _marker_evidence(index, path, item):
    return {
        "path": index.relative(path),
        "sha256": index.inventory[path],
        "span": [item.lineno, item.col_offset, item.end_lineno, item.end_col_offset],
    }


def validation_marker_proof_helpers():
    """Bind callable lookup slots for the retained validation-context witness."""
    from .credential_role_constructor_provider import binding_occurrences
    from .mock_fixture_provenance import _app_expression_name

    return (
        captured_validation_marker_context,
        *(globals()[name] for name in _MARKER_CONTEXT_HELPERS),
        binding_occurrences,
        captured_pytest_documents,
        captured_pytest_function_selected,
        _reference_local_export,
        _app_expression_name,
    )


_MARKER_CONTEXT_HELPERS = tuple(
    name for name in globals() if name.startswith("_marker_")
)


# Published access_token response example in GitHub's OAuth authorization docs.
# https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps
_HTTP_FIXTURE_PUBLIC_SAMPLE_SHA256 = (
    "bc3ae723f57c6b9e3fd80b699fcc420f6074b0b1718039669d22631d508ac0a7"
)
_HTTP_FIXTURE_PUBLIC_SOURCE = (
    "https://github.com/github/docs/blob/74d2d500a67997b55f366c2387dc0280104fd9bc/"
    "content/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps.md#L126-L134",
    "b4c8481a707440f70f49cc8198e2ba8a15ce68b72a26480841a007f38947d574",
)


def captured_http_fixture_token_proof(index, path, node):
    """Bind a documented token to a mock payload and a fixed intercepted request."""
    if not _marker_literal_assignment(node) or len(index.snapshots) > 128:
        return None
    literal = node.value.value.encode("utf-8", "surrogatepass")
    if hashlib.sha256(literal).hexdigest() != _HTTP_FIXTURE_PUBLIC_SAMPLE_SHA256:
        return None
    context = _http_fixture_context(index, path)
    if context is None:
        return None
    matches = _http_fixture_pair(context, path, node)
    if matches is None:
        return None
    issuer, reader, sample = matches
    if not _http_fixture_sample_closed(index, path, node.value, sample, literal):
        return None
    if not _http_fixture_providers_stable(context, issuer, reader):
        return None
    return _http_fixture_receipt(context, path, node, issuer, reader, sample)


def _http_fixture_context(index, path):
    if not index.validate(path):
        return None
    tree = index.snapshots[path]
    documents = captured_pytest_documents(tree)
    selected = captured_pytest_configuration(
        documents, source_role_only=True, complete_precedence=True
    )
    paths = index.module_paths()
    if (
        selected is None
        or paths is None
        or any(
            name + suffix in paths
            for name in ("aiohttp", "aioresponses", "pytest", "pytest_asyncio")
            for suffix in (".py", "/__init__.py")
        )
    ):
        return None
    providers = [
        captured_distribution_provider(documents, name, include_optional=True)
        for name in ("aiohttp", "aioresponses", "pytest", "pytest-asyncio")
    ]
    if not all(providers) or not _http_fixture_collection_closed(index, path):
        return None
    options = selected["options"]
    if "pythonpath" in options or not _hash_fixture_collection_path_clear(
        PurePosixPath(index.relative(path)), options
    ):
        return None
    return {
        "source": index,
        "module_paths": paths,
        "modules": index.snapshots,
        "selector": selected["identity"],
        "providers": providers,
    }


def _http_fixture_collection_closed(index, path):
    for peer, tree in index.snapshots.items():
        if not index.validate(peer):
            return False
        if peer.name == "conftest.py" and peer.parent in path.parents and tree.body:
            return False
        if _pytest_collection_hook_names(tree, peer.name == "conftest.py", True):
            return False
        if any(_pytest_plugin_declaration_active(node) for node in ast.walk(tree)):
            return False
    return True


def _http_fixture_test_selected(context, path, owner):
    from .credential_role_constructor_provider import binding_occurrences
    from .mock_fixture_provenance import _app_expression_name

    tree = context["modules"][path]
    if binding_occurrences(tree.body, owner.name) != [owner]:
        return None
    selector = context["selector"]
    relative = context["source"].relative(path)
    if not _pytest_file_matches(relative, selector["python_files"]):
        return None
    if not _pytest_name_matches(owner.name, selector["python_functions"]):
        return None
    marks = binding_occurrences(tree.body, "pytestmark")
    match marks:
        case [ast.Name() as target]:
            mark = context["source"].parents[path].get(id(target))
        case _:
            return None
    if (
        mark in tree.body
        and isinstance(mark, ast.Assign)
        and len(mark.targets) == 1
        and _http_fixture_global_names_stable(tree, {"pytestmark", owner.name})
        and _http_fixture_expression_root_stable(tree, mark.value)
        and _app_expression_name(context, path, mark.value) == "pytest.mark.asyncio"
        and all(_http_fixture_test_module_statement(item, mark) for item in tree.body)
    ):
        return mark
    return None


def _http_fixture_test_module_statement(item, mark):
    return (
        item is mark
        or isinstance(item, (ast.Import, ast.ImportFrom))
        or isinstance(item, ast.AsyncFunctionDef)
        and not item.decorator_list
        and not list(ast.iter_child_nodes(item.args))
        and (
            item.returns is None
            or isinstance(item.returns, ast.Constant)
            and item.returns.value is None
        )
    )


def _http_fixture_global_names_stable(tree, names):
    return not any(
        isinstance(node, ast.Global) and names.intersection(node.names)
        for node in ast.walk(tree)
    )


def _http_fixture_expression_root_stable(tree, expression):
    while isinstance(expression, ast.Attribute):
        expression = expression.value
    return isinstance(expression, ast.Name) and _http_fixture_global_names_stable(
        tree, {expression.id}
    )


def _http_fixture_pair(context, path, node):
    tree = context["modules"][path]
    parents = context["source"].parents[path]
    owner = parents.get(id(parents.get(id(node))))
    if not isinstance(owner, ast.AsyncFunctionDef):
        return None
    reader = _http_fixture_test(context, path, owner, "get")
    if reader is None or reader["inputs"] != [node]:
        return None
    issuers = []
    for item in tree.body:
        issuer = _http_fixture_test(context, path, item, "post")
        if issuer is not None and issuer["sample"].value == node.value.value:
            issuers.append(issuer)
    if len(issuers) != 1 or issuers[0]["origin"] != reader["origin"]:
        return None
    return issuers[0], reader, issuers[0]["sample"]


def _http_fixture_test(context, path, owner, method):
    from .mock_fixture_provenance import _app_expression_name

    match owner:
        case ast.AsyncFunctionDef(body=[ast.With(items=[item], body=body)]) if (
            not owner.decorator_list and not list(ast.iter_child_nodes(owner.args))
        ):
            pass
        case _:
            return None
    match item:
        case ast.withitem(
            context_expr=ast.Call(func=factory, args=[], keywords=[]),
            optional_vars=ast.Name(id=mock),
        ) if (
            _app_expression_name(context, path, factory, owner)
            == "aioresponses.aioresponses"
        ):
            pass
        case _:
            return None
    if not _http_fixture_expression_root_stable(context["modules"][path], factory):
        return None
    match body:
        case [*inputs, payload, register, observe, assertion] if len(inputs) == (
            1 if method == "get" else 2
        ):
            pass
        case _:
            return None
    mark = _http_fixture_test_selected(context, path, owner)
    if mark is None:
        return None
    request = _http_fixture_response(
        mock, method, payload, register, observe, assertion
    )
    if request is None:
        return None
    request.update(owner=owner, inputs=inputs, mock=item.context_expr, mark=mark)
    return _http_fixture_bind_request(context, path, request, method)


def _http_fixture_response(mock, method, payload, register, observe, assertion):
    match payload, register, observe, assertion:
        case (
            ast.Assign(targets=[ast.Name(id=data)], value=ast.Dict() as fixture),
            ast.Expr(
                value=ast.Call(
                    func=ast.Attribute(value=ast.Name(id=receiver), attr=verb),
                    args=[endpoint],
                    keywords=keywords,
                ) as registration
            ),
            ast.Assign(
                targets=[ast.Name(id=result)],
                value=ast.Await(
                    value=ast.Call(args=[ast.Name() as argument], keywords=[]) as call
                ),
            ),
            ast.Assert(
                test=ast.Compare(
                    left=ast.Name(id=observed),
                    ops=[ast.Eq()],
                    comparators=[
                        ast.Subscript(
                            value=ast.Name(id=expected),
                            slice=ast.Constant(value=str() as key),
                        )
                    ],
                ),
                msg=None,
            ),
        ) if (receiver, verb, result, data) == (mock, method, observed, expected):
            pass
        case _:
            return None
    if not _http_fixture_registration_options(keywords, data):
        return None
    sample = _http_fixture_json_field(fixture, key)
    if (
        sample is None
        or (method == "post" and key != "access_token")
        or len({mock, data, result}) != 3
    ):
        return None
    return {
        "endpoint": endpoint,
        "key": key,
        "sample": sample,
        "argument": argument,
        "registration": registration,
        "call": call,
        "assertion": assertion,
        "locals": {mock, data, result},
    }


def _http_fixture_registration_options(keywords, data):
    values = {item.arg: item.value for item in keywords}
    match values:
        case {
            "status": ast.Constant(value=200 as status),
            "payload": ast.Name(id=value),
        }:
            return (
                len(keywords) == len(values) == 2
                and type(status) is int
                and value == data
            )
    return False


def _http_fixture_json_field(fixture, key):
    try:
        json.dumps(ast.literal_eval(fixture), allow_nan=False)
    except (TypeError, ValueError, OverflowError):
        return None
    fields = {
        name.value: value
        for name, value in zip(fixture.keys, fixture.values)
        if isinstance(name, ast.Constant) and isinstance(name.value, str)
    }
    value = fields.get(key)
    if len(fields) != len(fixture.keys):
        return None
    return (
        value
        if isinstance(value, ast.Constant) and isinstance(value.value, str)
        else None
    )


def _http_fixture_bind_request(context, path, request, method):
    from .mock_fixture_provenance import _app_expression_name

    owner, call = request["owner"], request["call"]
    canonical = _app_expression_name(context, path, call.func, owner)
    resolved = _http_fixture_direct_symbol(context, path, owner, call.func)
    if canonical is None or resolved is None:
        return None
    origin, callback, _ = resolved
    if not isinstance(callback, ast.AsyncFunctionDef):
        return None
    argument = _http_fixture_test_argument(request, method)
    if argument is None:
        return None
    consumer = _http_fixture_transport(
        context, origin, callback, method, request["key"]
    )
    if consumer is None:
        return None
    setup, outgoing, header = consumer
    url = _http_fixture_test_url(context, path, request, method, argument)
    sent = _http_fixture_transport_url(
        context, origin, callback, setup, outgoing, argument, method
    )
    if url is None or url != sent:
        return None
    return {
        **request,
        "origin": origin,
        "canonical": canonical,
        "callback": callback,
        "outgoing": outgoing,
        "header": header,
        "endpoint_providers": _http_fixture_endpoint_providers(url),
        "route_binding": _http_fixture_route_binding(url, method),
    }


def _http_fixture_direct_symbol(context, path, owner, expression):
    from .mock_fixture_provenance import _app_source_symbol

    if not _http_fixture_expression_root_stable(context["modules"][path], expression):
        return None
    chain = []
    site = _app_source_symbol(context, path, expression, owner, provider_chain=chain)
    if site is None or len(chain) != 1:
        return None
    origin, declaration = site
    canonical, _, name = chain[0]
    tree = context["modules"][origin]
    if declaration in tree.body and _http_fixture_global_names_stable(tree, {name}):
        return origin, declaration, canonical.rpartition(".")[0]
    return None


def _http_fixture_endpoint_providers(projection):
    match projection:
        case ("endpoint", provider, _, _, _):
            return {provider}
        case ("template", parts):
            return set().union(*map(_http_fixture_endpoint_providers, parts))
    return set()


def _http_fixture_route_binding(projection, method):
    if method == "get":
        return "MATCHED_FIXED_HTTPS_URL"
    if _http_fixture_config_references(projection):
        # The sample is only in the POST mock response. Matching URL syntax
        # does not establish that the captured config produces matching values.
        return "SHARED_URL_TEMPLATE_CONFIGURATION_VALUES_UNASSESSED"
    return "MATCHED_LITERAL_URL_TEMPLATE"


def _http_fixture_config_references(projection):
    match projection:
        case ("configuration", _):
            return True
        case ("template", parts):
            return any(map(_http_fixture_config_references, parts))
    return False


def _http_fixture_test_argument(request, method):
    match request["inputs"][0]:
        case ast.Assign(
            targets=[ast.Name(id=name)], value=ast.Constant(value=str() as value)
        ):
            pass
        case _:
            return None
    if name != request["argument"].id or name in request["locals"]:
        return None
    owner = request["owner"]
    expected = 1 if method == "get" else 2
    if len(_marker_loads(owner, name)) != expected:
        return None
    return value


def _http_fixture_transport(context, path, callback, method, key):
    from .mock_fixture_provenance import _app_expression_name, _app_has_dynamic_scope

    parameter = _rejection_single_argument(callback)
    if parameter is None or callback.decorator_list:
        return None
    if _app_has_dynamic_scope(context, path, callback, tuple(ast.walk(callback))):
        return None
    position = 1 if method == "get" else 2
    setup = callback.body[:position]
    match callback.body[position:]:
        case [
            ast.AsyncWith(items=[entry], body=[inner, *inside]),
            *tail,
            ast.Return(value=result),
        ]:
            pass
        case _:
            return None
    match entry, inner:
        case (
            ast.withitem(
                context_expr=ast.Call(func=factory, args=[], keywords=[]),
                optional_vars=ast.Name(id=session),
            ),
            ast.AsyncWith(
                items=[
                    ast.withitem(
                        context_expr=ast.Call(
                            func=ast.Attribute(value=ast.Name(id=receiver), attr=verb),
                            args=[_],
                            keywords=[
                                ast.keyword(arg="headers", value=ast.Name(id=headers))
                            ],
                        ) as outgoing,
                        optional_vars=ast.Name(id=response),
                    )
                ],
                body=[read, *within],
            ),
        ) if (receiver, verb) == (session, method) and _app_expression_name(
            context, path, factory, callback
        ) == "aiohttp.ClientSession":
            pass
        case _:
            return None
    if not _http_fixture_expression_root_stable(context["modules"][path], factory):
        return None
    if not _http_fixture_response_projection(
        read, response, [*within, *inside, *tail], result, key
    ):
        return None
    header = _http_fixture_request_header(setup, headers, parameter, method)
    if header is None or len(_marker_loads(callback, parameter)) != 1:
        return None
    if _marker_loads(callback, headers) != {outgoing.keywords[0].value}:
        return None
    if len({parameter, headers, session, response}) != 4:
        return None
    return setup, outgoing, header


def _http_fixture_response_projection(read, response, statements, result, key):
    match read:
        case ast.Assign(
            targets=[ast.Name(id=decoded)],
            value=ast.Await(
                value=ast.Call(
                    func=ast.Attribute(value=ast.Name(id=source), attr="json"),
                    args=[],
                    keywords=[],
                )
            ),
        ) if source == response:
            pass
        case _:
            return False
    match statements:
        case [
            ast.Try(
                body=[ast.Assign() | ast.AnnAssign() as lookup],
                handlers=[
                    ast.ExceptHandler(
                        type=ast.Name(id="KeyError"),
                        name=None,
                    )
                ],
                orelse=[],
                finalbody=[],
            )
        ]:
            pass
        case [ast.Assign() | ast.AnnAssign() as lookup]:
            pass
        case _:
            return False
    match lookup.value, result:
        case ast.Subscript(
            value=ast.Name(id=data), slice=ast.Constant(value=member)
        ), ast.Name(id=returned):
            return (data, member, returned) == (
                decoded,
                key,
                _http_fixture_result_name(lookup),
            )
    return False


def _http_fixture_result_name(statement):
    match statement:
        case (
            ast.Assign(targets=[ast.Name(id=name)])
            | ast.AnnAssign(
                target=ast.Name(id=name),
                annotation=ast.Name(id="str"),
                simple=1,
            )
        ):
            return name
    return None


def _http_fixture_request_header(setup, name, parameter, method):
    if len(setup) != (1 if method == "get" else 2):
        return None
    match setup[-1]:
        case (
            ast.Assign(
                targets=[ast.Name(id=target)],
                value=ast.Dict(keys=[ast.Constant(value=key)], values=[value]),
            ) as header
        ) if target == name:
            pass
        case _:
            return None
    match method, key, value:
        case "post", "Accept", ast.Constant(value="application/json"):
            return header
        case "get", "Authorization", ast.JoinedStr(
            values=[
                ast.Constant(value="Bearer "),
                ast.FormattedValue(
                    value=ast.Name(id=argument), conversion=-1, format_spec=None
                ),
            ]
        ) if argument == parameter:
            return header
    return None


def _http_fixture_test_url(context, path, request, method, argument):
    owner, endpoint = request["owner"], request["endpoint"]
    if method == "get":
        return _http_fixture_fixed_url(context, path, owner, endpoint)
    match request["inputs"][1], endpoint:
        case ast.Assign(targets=[ast.Name(id=name)], value=value), ast.Name(
            id=target
        ) if name == target:
            if name in request["locals"] or name == request["argument"].id:
                return None
            return _http_fixture_url_parts(
                context, path, owner, value, {request["argument"].id: argument}
            )
    return None


def _http_fixture_transport_url(
    context, path, callback, setup, outgoing, argument, method
):
    from .credential_role_constructor_provider import binding_occurrences

    endpoint = outgoing.args[0]
    if method == "get":
        return _http_fixture_fixed_url(context, path, callback, endpoint)
    match setup[0], endpoint:
        case ast.Assign(targets=[ast.Name(id=name) as binding], value=value), ast.Name(
            id=target
        ) if name == target:
            parameter = callback.args.args[0].arg
            if (
                name != parameter
                and binding_occurrences(callback.body, name) == [binding]
                and _marker_loads(callback, name) == {endpoint}
            ):
                return _http_fixture_url_parts(
                    context, path, callback, value, {parameter: argument}
                )
    return None


def _http_fixture_fixed_url(context, path, owner, endpoint):
    if not isinstance(endpoint, (ast.Name, ast.Constant)):
        return None
    projection = _http_fixture_url_parts(context, path, owner, endpoint, {})
    if projection is None:
        return None
    value = projection[-1]
    try:
        url = urlsplit(value)
    except ValueError:
        return None
    if url.scheme == "https" and url.hostname and not url.username and not url.fragment:
        return projection
    return None


def _http_fixture_url_parts(context, path, owner, node, values):
    from .mock_fixture_provenance import _app_expression_name

    match node:
        case ast.Name(id=name) if name in values:
            return "literal", values[name]
        case ast.Name():
            site = _http_fixture_direct_symbol(context, path, owner, node)
            match site:
                case origin, ast.Assign(
                    value=ast.Constant(value=str() as address)
                ) as declaration, provider if address.startswith("https://"):
                    return "endpoint", provider, origin, declaration, address
            return None
        case ast.Attribute() if _http_fixture_expression_root_stable(
            context["modules"][path], node
        ):
            provider = _app_expression_name(context, path, node, owner)
            return ("configuration", provider) if provider else None
        case ast.Constant(value=str() as value):
            return "literal", value
        case ast.FormattedValue(value=value, conversion=-1, format_spec=None):
            return _http_fixture_url_parts(context, path, owner, value, values)
        case ast.JoinedStr(values=parts):
            projected = tuple(
                _http_fixture_url_parts(context, path, owner, part, values)
                for part in parts
            )
            return ("template", projected) if all(projected) else None
    return None


def _http_fixture_sample_closed(index, path, candidate, sample, literal):
    tree = index.snapshots[path]
    matches = {
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and node.value == candidate.value
    }
    if matches != {candidate, sample} or index.source_bytes[path].count(literal) != 2:
        return False
    if any(
        isinstance(item, ast.Constant) and item.value == candidate.value
        for peer, snapshot in index.snapshots.items()
        if peer != path
        for item in ast.walk(snapshot)
    ):
        return False
    documents = captured_pytest_documents(tree) or {}
    relative = index.relative(path)
    if relative in documents and documents[relative] != index.source_bytes[path]:
        return False
    return not any(
        literal in raw
        for peer, raw in (
            *index.source_bytes.items(),
            *documents.items(),
        )
        if peer not in {path, relative} and isinstance(raw, bytes)
    )


def _http_fixture_providers_stable(context, issuer, reader):
    from . import review_audits as audit
    from .credential_role_constructor_provider import _presentation_provider_facts

    protected = {
        "aiohttp",
        "aioresponses",
        "pytest",
        "pytest_asyncio",
        "sys.modules",
        issuer["canonical"].rpartition(".")[0],
        reader["canonical"].rpartition(".")[0],
        *issuer["endpoint_providers"],
        *reader["endpoint_providers"],
    }
    # These effects are already accounted for by the exact fixture shape.
    known = {
        node
        for root in (issuer["registration"], reader["registration"], reader["mark"])
        for node in ast.walk(root)
    }
    known.add(reader["outgoing"].args[0])
    index = context["source"]
    for path, tree in index.snapshots.items():
        # The validated workspace loop owns every peer. Omitting the module
        # sentinel keeps the shared analysis from re-scanning unprojected peers.
        nodes = [
            item for item in ast.walk(tree) if item is not tree and item not in known
        ]
        _, mutations, star = _presentation_provider_facts(
            tree, nodes, index.parents[path], audit
        )
        if star or any(
            _http_fixture_provider_overlap(change, protected) for change in mutations
        ):
            return False
    return True


def _http_fixture_provider_overlap(change, protected):
    owner, attribute = change
    target = owner if attribute == "*" else owner + "." + attribute
    return any(
        target == provider
        or target.startswith(provider + ".")
        or provider.startswith(target + ".")
        for provider in protected
    )


def _http_fixture_receipt(context, path, node, issuer, reader, sample):
    index = context["source"]
    return {
        "hypothesis": "CAPTURED_OPERATIVE_HTTP_AUTHENTICATION_TOKEN",
        "scope": "CAPTURED_PYTHON_SOURCE",
        "literal_role": "PUBLISHED_OAUTH_EXAMPLE_IN_INTERCEPTED_FIXTURE",
        "published_example": {
            "source": _HTTP_FIXTURE_PUBLIC_SOURCE[0],
            "source_sha256": _HTTP_FIXTURE_PUBLIC_SOURCE[1],
            "field": "access_token",
            "value_sha256": _HTTP_FIXTURE_PUBLIC_SAMPLE_SHA256,
        },
        "declaration": _marker_evidence(index, path, node),
        "mock_response_origin": _marker_evidence(index, path, sample),
        "provider_declarations": context["providers"],
        "transfers": [
            {
                "method": method,
                "route_binding": case["route_binding"],
                "mock": _marker_evidence(index, path, case["mock"]),
                "registration": _marker_evidence(index, path, case["registration"]),
                "consumer_call": _marker_evidence(index, path, case["call"]),
                "request": _marker_evidence(index, case["origin"], case["outgoing"]),
                "header": _marker_evidence(index, case["origin"], case["header"]),
                "assertion": _marker_evidence(index, path, case["assertion"]),
            }
            for method, case in (("POST", issuer), ("GET", reader))
        ],
        "credential_literal_observation": "RETAINED",
        "runtime_execution": "UNASSESSED",
    }


def http_fixture_token_proof_helpers():
    """Bind the actual HTTP fixture proof lookups used across cache epochs."""
    from .credential_role_constructor_provider import (
        _presentation_provider_facts,
        binding_occurrences,
    )
    from .mock_fixture_provenance import (
        _app_expression_name,
        _app_has_dynamic_scope,
        _app_source_symbol,
    )

    return (
        captured_http_fixture_token_proof,
        *(globals()[name] for name in _HTTP_FIXTURE_HELPERS),
        _HTTP_FIXTURE_PUBLIC_SAMPLE_SHA256,
        _HTTP_FIXTURE_PUBLIC_SOURCE,
        _marker_literal_assignment,
        _marker_loads,
        _marker_evidence,
        _pytest_collection_hook_names,
        _pytest_file_matches,
        _pytest_name_matches,
        _pytest_pattern_list,
        _pytest_plugin_declaration_active,
        _app_expression_name,
        _app_has_dynamic_scope,
        _presentation_provider_facts,
        _app_source_symbol,
        _HASH_PYTEST_NORECURSEDIRS,
        _hash_fixture_collection_path_clear,
        _rejection_single_argument,
        binding_occurrences,
        captured_distribution_provider,
        captured_pytest_configuration,
        captured_pytest_documents,
    )


_HTTP_FIXTURE_HELPERS = tuple(
    name for name in globals() if name.startswith("_http_fixture_")
)
