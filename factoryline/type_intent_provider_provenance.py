"""Hash-bound local provider closure for type-intent fallback decisions."""

from __future__ import annotations

import ast
from collections import OrderedDict
from copy import copy
from contextvars import ContextVar
from functools import lru_cache
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace

_STOCK_AST_PARSE = ast.parse
_LOCAL_SENSORS = ContextVar("scan_local_sensors", default=None)
_PROVIDER_CAP_MAX_ENTRIES = 4096
_PROVIDER_CAP_MAX_DISK_BYTES = 512 * 1024
_PROVIDER_CAP_LOCK = threading.RLock()
_PROVIDER_CAP_CACHE: OrderedDict[str, bool] = OrderedDict()
_PROVIDER_CAP_DISK_PATH: Path | None = None
_PROVIDER_CAP_DISK_LOADED = False
_PROVIDER_CAP_DISK_DIRTY = False
_DYNAMIC_CAP_NAMES = frozenset(
    {
        "__builtins__",
        "__import__",
        "delattr",
        "eval",
        "exec",
        "getattr",
        "globals",
        "locals",
        "setattr",
        "vars",
    }
)
_DYNAMIC_CAP_ATTRS = _DYNAMIC_CAP_NAMES | frozenset({"import_module", "modules"})
_DYNAMIC_CAP_MODS = frozenset({"builtins", "importlib", "sys"})

_MAX_CLOSURE_MODULES = 64


def _captured_closure_closed(root, sources, closure):
    if not isinstance(closure, list) or len(closure) > _MAX_CLOSURE_MODULES:
        return False
    seen = set()
    for row in closure:
        if not isinstance(row, dict):
            return False
        path, digest, local = (
            row.get("path"),
            row.get("sha256"),
            row.get("local_imports"),
        )
        if (
            not isinstance(path, str)
            or not isinstance(digest, str)
            or not isinstance(local, list)
            or any(not isinstance(alias, str) for alias in local)
            or path in seen
        ):
            return False
        seen.add(path)
        parts = Path(path).parts
        if (
            parts
            and parts[-1] in {"typing.py", "typing_extensions.py"}
            or (
                len(parts) > 1
                and parts[-1] == "__init__.py"
                and parts[-2] in {"typing", "typing_extensions"}
            )
        ):
            return False
        raw = sources.get(root / path)
        if not isinstance(raw, bytes) or sha256(raw).hexdigest() != digest:
            return False
        try:
            tree = ast.parse(raw, filename=path)
        except (SyntaxError, ValueError, RecursionError):
            return False
        if dynamic_provider_capability(tree, local):
            return False
    return True


def _import_binding_names(node):
    return [(item.asname or item.name, item.name) for item in node.names]


def _collect_plain_import(node, local, bindings, sys_names, typing_names):
    imports = _import_binding_names(node)
    names = {name for name, _module in imports}
    if len(names) < len(imports) or bindings.intersection(names):
        return False
    if any(
        name not in local and module not in {"sys", "typing"}
        for name, module in imports
    ):
        return False
    sys_names.update(
        name for name, module in imports if module == "sys" and name not in local
    )
    typing_names.update(
        name for name, module in imports if module == "typing" and name not in local
    )
    bindings.update(names)
    return True


def _collect_from_import(node, local, bindings, type_names):
    names = _import_binding_names(node)
    bound_names = {name for name, _symbol in names}
    if (
        any(symbol == "*" or name not in local for name, symbol in names)
        or len(bound_names) < len(names)
        or bindings.intersection(bound_names)
    ):
        return False
    if node.level == 0 and node.module == "typing":
        type_names.update(name for name, symbol in names if symbol == "assert_type")
    bindings.update(bound_names)
    return True


def dynamic_provider_capability(tree, local_imports=()):
    """Report capabilities outside the modeled inert module subset."""
    if not isinstance(tree, ast.Module):
        return True
    local = set(local_imports)
    sys_names, typing_names, type_names, bindings = set(), set(), set(), set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            if not _collect_plain_import(
                node, local, bindings, sys_names, typing_names
            ):
                return True
        elif isinstance(node, ast.ImportFrom):
            if not _collect_from_import(node, local, bindings, type_names):
                return True
    protected = sys_names | typing_names | type_names
    profile = local, protected, sys_names, type_names, typing_names
    return not _inert_body(tree.body, profile)


def _selected_owner_test_is_exact(tree, selected_test, canonical, noop_write):
    if (
        canonical != "typing.assert_type"
        or not isinstance(tree, ast.Module)
        or not isinstance(selected_test, (ast.FunctionDef, ast.AsyncFunctionDef))
        or sum(statement is selected_test for statement in tree.body) != 1
        or noop_write is not None
        and sum(statement is noop_write for statement in tree.body) != 1
    ):
        return False
    return True


def _owner_body_without_test(tree, selected_test, noop_write):
    return [
        _without_selected_test_body(item) if item is selected_test else item
        for item in tree.body
        if item is not noop_write
    ]


def owner_module_effects_closed(
    tree, selected_test, canonical, noop_write=None, local_imports=()
):
    """Confirm provider effects after removing the selected test and proven no-op write."""
    if not _selected_owner_test_is_exact(tree, selected_test, canonical, noop_write):
        return False
    allowed_imports = set(local_imports) | {
        alias.asname or alias.name
        for statement in tree.body
        if isinstance(statement, ast.ImportFrom)
        and statement.level == 0
        and statement.module == "typing"
        for alias in statement.names
        if alias.name == "assert_type"
    }
    body = _owner_body_without_test(tree, selected_test, noop_write)
    return not dynamic_provider_capability(
        ast.Module(body=body, type_ignores=tree.type_ignores), allowed_imports
    )


def _without_selected_test_body(statement):
    shell = copy(statement)
    shell.body = []
    return shell


def _inert_body(body, profile, imports_allowed=True):
    local, protected, sys_names, type_names, typing_names = profile
    for node in body:
        if isinstance(node, ast.Pass):
            continue
        if imports_allowed and isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(node, ast.Expr) and (
            _inert_value(node.value, sys_names)
            or _canonical_type_call(node.value, type_names, typing_names)
        ):
            continue
        if isinstance(node, ast.Return) and (
            node.value is None or _inert_value(node.value, sys_names)
        ):
            continue
        if isinstance(node, ast.Assign) and _inert_assignment(
            node, protected, sys_names
        ):
            continue
        if isinstance(node, ast.FunctionDef) and _inert_function(node, profile):
            continue
        return False
    return True


def _inert_assignment(node, protected, sys_names):
    return bool(
        node.targets
        and all(
            isinstance(target, ast.Name)
            and target.id != "pytest_plugins"
            and target.id not in protected
            for target in node.targets
        )
        and _inert_value(node.value, sys_names)
    )


def _inert_function(node, profile):
    local, protected, sys_names, type_names, typing_names = profile
    args = node.args
    parameters = (*args.posonlyargs, *args.args, *args.kwonlyargs)
    parameters += tuple(arg for arg in (args.vararg, args.kwarg) if arg is not None)
    return bool(
        not node.decorator_list
        and not args.defaults
        and not any(args.kw_defaults)
        and not node.returns
        and not any(arg.annotation for arg in parameters)
        and not getattr(node, "type_params", ())
        and node.name not in protected
        and not any(arg.arg in protected for arg in parameters)
        and _inert_body(node.body, profile, imports_allowed=False)
    )


def _inert_value(node, sys_modules):
    return (
        isinstance(node, ast.Constant)
        or (
            isinstance(node, ast.Tuple)
            and all(_inert_value(item, sys_modules) for item in node.elts)
        )
        or isinstance(node, ast.Attribute)
        and isinstance(node.ctx, ast.Load)
        and node.attr == "version"
        and isinstance(node.value, ast.Name)
        and node.value.id in sys_modules
    )


def _simple_type_call(call):
    return (
        isinstance(call, ast.Call)
        and len(call.args) == 2
        and not call.keywords
        and all(isinstance(arg, (ast.Name, ast.Constant)) for arg in call.args)
        and not any(
            isinstance(child, ast.Call) and child is not call
            for child in ast.walk(call)
        )
    )


def _canonical_type_call(call, type_names, typing_names):
    if not _simple_type_call(call):
        return False
    function = call.func
    return (
        isinstance(function, ast.Name)
        and function.id in type_names
        or isinstance(function, ast.Attribute)
        and function.attr == "assert_type"
        and isinstance(function.value, ast.Name)
        and function.value.id in typing_names
    ) and not any(
        isinstance(arg, ast.Name) and arg.id in (type_names | typing_names)
        for arg in call.args
    )


def _source_name(node, aliases):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in aliases:
        return None
    return ".".join((aliases[node.id], *reversed(parts)))


_MAX_PROVIDER_SOURCE_MODULES = 64


def _initializer_probes(root, snapshots, eligible, initializer_helper):
    """Bound path probes to one pass over the producer-owned inventory."""
    native = (initializer_helper, initializer_helper.__code__) == _NATIVE_INITIALIZERS

    @lru_cache(maxsize=4 * len(snapshots) + 1)
    def resolve(path):
        return path.resolve()

    def probe(group):
        if native:
            return tuple(initializer_helper(root, group, eligible, resolve=resolve))
        return tuple(initializer_helper(root, group, eligible))

    return probe, resolve.cache_clear


def captured_initializer_lookup(root, snapshots, eligible, check_generation):
    """Memoize exact requests and require a fresh final filesystem comparison."""
    initializer_helper = _provider_package_initializers
    initializer_code = initializer_helper.__code__
    initializer_cache = {}
    canonical_inventory = isinstance(eligible, dict) and all(
        key == value for key, value in eligible.items()
    )
    probe, reset = _initializer_probes(root, snapshots, eligible, initializer_helper)

    def check_initializers():
        check_generation(root, eligible)
        if (
            _provider_package_initializers is not initializer_helper
            or initializer_helper.__code__ is not initializer_code
        ):
            raise ValueError("Initializer helper changed during captured generation")

    def initializers(sources):
        check_initializers()
        key = tuple(sources)
        if not canonical_inventory or any(source not in eligible for source in key):
            return list(initializer_helper(root, key, eligible))
        if key not in initializer_cache:
            values = probe(key)
            if len(initializer_cache) < 2 * len(snapshots) + 1:
                initializer_cache[key] = values
            return list(values)
        return list(initializer_cache[key])

    def validate_initializers():
        check_initializers()
        # A new probe generation must observe changes even to previously absent paths.
        reset()
        try:
            for sources, expected in initializer_cache.items():
                if probe(sources) != expected:
                    raise ValueError(
                        "Initializer paths changed during captured generation"
                    )
        finally:
            reset()
        check_initializers()

    return initializers, validate_initializers


def captured_local_import_closure(
    root,
    imports,
    snapshots,
    eligible,
    resolver,
    extra_sources=(),
    initializer_lookup=None,
):
    """Build a bounded, hash-bound closure from already captured source trees."""
    if initializer_lookup is None:

        def initializer_lookup(sources):
            return _provider_package_initializers(root, sources, eligible)

    pending = [source for source, _symbol in imports.values()] + list(extra_sources)
    pending.extend(initializer_lookup(pending))
    seen, rows = set(), []
    while pending:
        source = pending.pop()
        if source in seen:
            continue
        seen.add(source)
        if len(seen) > _MAX_PROVIDER_SOURCE_MODULES:
            return [], False
        tree = snapshots.get(source)
        digest = getattr(tree, "_oracle_source_sha256", None)
        if not isinstance(tree, ast.Module) or not isinstance(digest, str):
            return [], False
        resolved = resolver(root, source, tree, eligible)
        try:
            relative = source.relative_to(root).as_posix()
        except ValueError:
            return [], False
        rows.append(
            {"path": relative, "sha256": digest, "local_imports": sorted(resolved)}
        )
        imported = [target for target, _symbol in resolved.values()]
        pending.extend(imported)
        pending.extend(initializer_lookup(imported))
    return sorted(rows, key=lambda row: row["path"]), True


def _provider_package_initializers(root, sources, eligible, *, resolve=None):
    resolve = resolve or Path.resolve
    paths = (
        eligible
        if isinstance(eligible, dict)
        else {path.resolve(): path for path in eligible}
    )
    resolved_root = resolve(root)
    result = set()
    for source in sources:
        for parent in resolve(source).parents:
            initializer = resolve(parent / "__init__.py")
            if initializer in paths:
                result.add(paths[initializer])
            if parent == resolved_root:
                break
    return sorted(result)


_NATIVE_INITIALIZERS = (
    _provider_package_initializers,
    _provider_package_initializers.__code__,
)


def bind_provider_context(
    context, root, path, imports, snapshots, eligible, resolver, initializer_lookup=None
):
    """Bind transitive local imports and ancestor conftests to one test source."""
    conftests = sorted(
        (
            source
            for source in snapshots
            if source.name == "conftest.py"
            and source != path
            and path.is_relative_to(source.parent)
        ),
        key=lambda source: (len(source.parts), source.as_posix()),
    )
    closure, complete = captured_local_import_closure(
        root, imports, snapshots, eligible, resolver, conftests, initializer_lookup
    )
    context["provider_source_closure"] = closure
    context["provider_source_closure_complete"] = complete
    context["provider_owner_local_imports"] = sorted(imports)


def _module_import_alias_candidates(statement, target_module, api=None):
    """List imported names that bind the target module or one of its parents."""
    if isinstance(statement, ast.Import):
        bindings = [
            (
                item.asname or item.name.split(".", 1)[0],
                item.name if item.asname else item.name.split(".", 1)[0],
                item,
            )
            for item in statement.names
        ]
    elif isinstance(statement, ast.ImportFrom) and statement.level == 0:
        module_name = statement.module or ""
        has_relevant_star = any(item.name == "*" for item in statement.names) and (
            _module_path_controls_target(module_name, target_module)
        )
        if has_relevant_star:
            return None
        bindings = [
            (
                item.asname or item.name,
                f"{module_name}.{item.name}" if module_name else item.name,
                item,
            )
            for item in statement.names
            if item.name != "*"
        ]
    else:
        return []
    return [
        item
        for item in bindings
        if _module_path_controls_target(item[1], target_module) or item[1] == api
    ]


def _module_path_controls_target(imported_path, target_module):
    """Whether a nonempty imported module controls this target path."""
    if not isinstance(imported_path, str) or not isinstance(target_module, str):
        return False
    return bool(imported_path and target_module) and (
        imported_path == target_module or target_module.startswith(imported_path + ".")
    )


def _capability_reflection_names():
    return {
        "__builtins__",
        "__import__",
        "delattr",
        "eval",
        "exec",
        "getattr",
        "globals",
        "locals",
        "setattr",
        "vars",
    }


def _module_has_dynamic_capability_access(nodes):
    """Fail closed on reflective calls that can reacquire imported modules."""
    dynamic_names = _capability_reflection_names()
    dynamic_aliases = set(dynamic_names)
    for node in nodes:
        if not isinstance(node, ast.ImportFrom):
            continue
        if node.module == "sys" and any(item.name == "*" for item in node.names):
            return True
        if node.module in {"builtins", "importlib", "sys"}:
            dynamic_aliases.update(
                item.asname or item.name
                for item in node.names
                if item.name in dynamic_names
                or node.module == "importlib"
                and item.name == "import_module"
                or node.module == "sys"
                and item.name == "modules"
            )
    return any(
        isinstance(node, ast.Name)
        and node.id in dynamic_aliases
        or isinstance(node, ast.Attribute)
        and node.attr in dynamic_names | {"import_module", "modules"}
        for node in nodes
    )


def _fast_collect_ast_nodes(tree):
    ast_cls, list_cls = ast.AST, list
    nodes, pending = [], [tree]
    while pending:
        node = pending.pop()
        nodes.append(node)
        ndict = node.__dict__
        for field in node._fields:
            val = ndict.get(field)
            if type(val) is list_cls:
                for item in val:
                    if isinstance(item, ast_cls):
                        pending.append(item)
            elif isinstance(val, ast_cls):
                pending.append(val)
    return tuple(nodes)


_NATIVE_CAPABILITY_FUNCS = (
    (_capability_reflection_names, _capability_reflection_names.__code__),
    (
        _module_has_dynamic_capability_access,
        _module_has_dynamic_capability_access.__code__,
    ),
    (_fast_collect_ast_nodes, _fast_collect_ast_nodes.__code__),
)


def _capability_cache_native() -> bool:
    return (
        ast.parse is _STOCK_AST_PARSE
        and (
            (_capability_reflection_names, _capability_reflection_names.__code__),
            (
                _module_has_dynamic_capability_access,
                _module_has_dynamic_capability_access.__code__,
            ),
            (_fast_collect_ast_nodes, _fast_collect_ast_nodes.__code__),
        )
        == _NATIVE_CAPABILITY_FUNCS
    )


def _provider_capability_cache_path() -> Path | None:
    raw = os.environ.get("FACTORY_SCAN_CACHE_DIR", "").strip()
    if raw in {"0", "false", "off", "none"}:
        return None
    base = Path(raw) if raw else Path.home() / ".cache" / "factoryline" / "scan-v2"
    if not base.is_absolute() or base.is_symlink():
        return None
    return base / "provider-capability-v1.json"


def _ensure_provider_capability_disk_loaded() -> None:
    global _PROVIDER_CAP_DISK_PATH, _PROVIDER_CAP_DISK_LOADED, _PROVIDER_CAP_DISK_DIRTY
    path = _provider_capability_cache_path()
    if _PROVIDER_CAP_DISK_LOADED and path == _PROVIDER_CAP_DISK_PATH:
        return
    _PROVIDER_CAP_DISK_PATH = path
    _PROVIDER_CAP_DISK_LOADED = True
    _PROVIDER_CAP_DISK_DIRTY = False
    if path is None:
        return
    try:
        if path.is_symlink() or not path.is_file():
            return
        if path.stat().st_size > _PROVIDER_CAP_MAX_DISK_BYTES:
            return
        doc = json.loads(path.read_bytes().decode("utf-8"))
        entries = (
            doc.get("entries") if isinstance(doc, dict) and doc.get("v") == 1 else None
        )
        if not isinstance(entries, dict):
            return
        for key, value in entries.items():
            if isinstance(key, str) and type(value) is bool:
                _PROVIDER_CAP_CACHE[key] = value
                if len(_PROVIDER_CAP_CACHE) > _PROVIDER_CAP_MAX_ENTRIES:
                    _PROVIDER_CAP_CACHE.popitem(last=False)
    except (OSError, UnicodeError, ValueError, TypeError):
        return


def _flush_provider_capability_cache() -> None:
    global _PROVIDER_CAP_DISK_DIRTY
    with _PROVIDER_CAP_LOCK:
        if not _PROVIDER_CAP_DISK_DIRTY:
            return
        path = _provider_capability_cache_path()
        if path is None:
            _PROVIDER_CAP_DISK_DIRTY = False
            return
        snapshot = dict(_PROVIDER_CAP_CACHE)
        _PROVIDER_CAP_DISK_DIRTY = False
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        raw = json.dumps({"v": 1, "entries": snapshot}, separators=(",", ":")).encode(
            "utf-8"
        )
        if len(raw) > _PROVIDER_CAP_MAX_DISK_BYTES:
            return
        tmp = path.parent / f".cap-{os.urandom(12).hex()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(tmp, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
            for attempt in range(5):
                try:
                    os.replace(tmp, path)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.01 * (attempt + 1))
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    except OSError:
        return


def _mock_import_capability(node, aliases):
    if isinstance(node, ast.Import):
        return any(a.name.partition(".")[0] == "unittest" for a in node.names)
    mod = node.module
    if mod and mod.partition(".")[0] == "unittest":
        return True
    for alias in node.names:
        name = alias.name
        if name == "*":
            return True
        if mod in _DYNAMIC_CAP_MODS and (
            name in _DYNAMIC_CAP_NAMES
            or (mod, name) in {("importlib", "import_module"), ("sys", "modules")}
        ):
            aliases.add(alias.asname or name)
    return False


def _scan_mock_provider_capability(tree) -> bool:
    names, aliases = set(), set()
    pending = [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Name):
            if node.id in _DYNAMIC_CAP_NAMES:
                return True
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            if node.attr in _DYNAMIC_CAP_ATTRS:
                return True
            pending.append(node.value)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            if _mock_import_capability(node, aliases):
                return True
        else:
            pending.extend(ast.iter_child_nodes(node))
    return not aliases.isdisjoint(names)


def project(relative, raw, text, check, ffi):
    """Derive file-local facts from one parse. Project-specific decisions stay local."""
    if check is None:
        return ffi(text, relative), None
    tree = _STOCK_AST_PARSE(raw)
    capability = _scan_mock_provider_capability(tree)
    hits = ffi(text, relative, tree=tree)
    # Only share a negative result. Nonempty rows require the full contract filter.
    empty = check(relative, tree, text) == []
    return hits, (relative, sha256(raw).hexdigest(), capability, empty)


def _local_facts(relative, digest):
    window = _LOCAL_SENSORS.get()
    if window is None or not _capability_cache_native():
        return None
    with window.lock:
        result = window.ready.get(relative)
    if result is None:
        return None
    pid, version, text_hash, payload = result
    if version != getattr(window, "version", None) or version is None:
        return None
    try:
        document = json.loads(payload)
        if not isinstance(document, dict) or not isinstance(document.get("rows"), list):
            return None
        path, source, capability, empty = document["projection"]
        if (path, source) != (relative, digest):
            return None
        if type(capability) is not bool or type(empty) is not bool:
            return None
    except (KeyError, TypeError, ValueError):
        return None
    window.used.add(pid)
    return capability, empty, text_hash


def projected_implementation(relative, tree, text, check):
    """Only consume projections from the active batch's verified source capture."""
    digest = getattr(tree, "_oracle_source_sha256", None)
    if digest and isinstance(text, str) and (facts := _local_facts(relative, digest)):
        if facts[1] and sha256(text.encode()).digest() == facts[2]:
            return []
    return check(relative, tree, text)


def attach_batch_rows(chunks):
    """Transfer only the corresponding bounded rows, never a syntax tree."""
    window = _LOCAL_SENSORS.get()
    if window is None:
        return chunks
    result = []
    with window.lock:
        for chunk in chunks:
            paths = (item[0].relative_to(chunk[0]).as_posix() for item in chunk[6])
            rows = {p: window.ready[p] for p in paths if p in window.ready}
            data = (rows, window.version)
            result.append((*chunk, data) if rows and len(chunk) == 8 else chunk)
    return result


def run_batch_rows(run, chunk):
    """Expose file-local projections only while their owning batch runs."""
    if len(chunk) != 9:
        return run(chunk)
    rows, version = chunk[-1]
    state = SimpleNamespace(
        ready=rows, version=version, lock=threading.Lock(), used=set()
    )
    token = _LOCAL_SENSORS.set(state)
    try:
        return run(chunk[:-1])
    finally:
        _LOCAL_SENSORS.reset(token)


def _mock_provider_capability(raw, *, source_sha256=None, _flush=True):
    global _PROVIDER_CAP_DISK_DIRTY
    if _capability_cache_native():
        digest = (
            source_sha256 if isinstance(source_sha256, str) else sha256(raw).hexdigest()
        )
        ver = sys.version_info
        key = f"{digest}:{ver[0]}.{ver[1]}.{ver[2]}"
        with _PROVIDER_CAP_LOCK:
            _ensure_provider_capability_disk_loaded()
            cached = _PROVIDER_CAP_CACHE.get(key)
            if cached is not None:
                _PROVIDER_CAP_CACHE.move_to_end(key)
                return cached
        try:
            result = _scan_mock_provider_capability(_STOCK_AST_PARSE(raw))
        except (SyntaxError, ValueError, RecursionError, UnicodeDecodeError):
            result = True
        with _PROVIDER_CAP_LOCK:
            _PROVIDER_CAP_CACHE[key] = result
            _PROVIDER_CAP_CACHE.move_to_end(key)
            if len(_PROVIDER_CAP_CACHE) > _PROVIDER_CAP_MAX_ENTRIES:
                _PROVIDER_CAP_CACHE.popitem(last=False)
            _PROVIDER_CAP_DISK_DIRTY = True
        if _flush:
            _flush_provider_capability_cache()
        return result
    try:
        nodes = _fast_collect_ast_nodes(ast.parse(raw))
    except (SyntaxError, ValueError, RecursionError, UnicodeDecodeError):
        return True
    return _module_has_dynamic_capability_access(nodes) or any(
        isinstance(node, ast.Import)
        and any(
            alias.name == "unittest" or alias.name.startswith("unittest.")
            for alias in node.names
        )
        or isinstance(node, ast.ImportFrom)
        and (
            node.module == "unittest"
            or (node.module or "").startswith("unittest.")
            or any(alias.name == "*" for alias in node.names)
        )
        for node in nodes
    )


def provider_source_inventory(root, source_bytes, manifest, output=None):
    """Retain the scanned Python inventory used by type-intent source proofs."""
    retained = {
        path.relative_to(root).as_posix(): raw for path, raw in source_bytes.items()
    }
    rows = []
    for row in manifest:
        path = row["path"]
        if not path.lower().endswith(".py"):
            continue
        raw = retained.get(path)
        if raw is not None:
            digest = sha256(raw).hexdigest()
            facts = _local_facts(path, digest)
            cap = (
                facts[0]
                if facts
                else _mock_provider_capability(raw, source_sha256=digest, _flush=False)
            )
            rows.append(
                {
                    "path": path,
                    "state": row["state"],
                    "retained": True,
                    "sha256": digest,
                    "mock_provider_capability": cap,
                }
            )
        else:
            rows.append(
                {
                    "path": path,
                    "state": row["state"],
                    "retained": False,
                    "sha256": None,
                    "mock_provider_capability": True,
                }
            )
    _flush_provider_capability_cache()
    if output is not None:
        output.extend(rows)
    return rows


def bind_provider_inventory(contexts, inventory):
    """Bind inventory completeness, capable paths, and a deterministic digest into each context, then return whether the inventory is complete."""
    complete = bool(inventory) and all(
        row.get("state") == "read" and row.get("retained") is True for row in inventory
    )
    capability_paths = sorted(
        row["path"]
        for row in inventory
        if row.get("mock_provider_capability") is not False
    )
    inventory_digest = sha256(
        json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    for context in contexts.values():
        context["provider_source_inventory_complete"] = complete
        context["mock_provider_capability_paths"] = capability_paths
        context["mock_provider_inventory_sha256"] = inventory_digest
    return complete


def provider_cache_fields(context):
    """Return the provider capability paths, inventory digest, and captured source-closure fields from an oracle context."""
    return {
        "mock_provider_capability_paths": context.get("mock_provider_capability_paths"),
        "mock_provider_inventory_sha256": context.get("mock_provider_inventory_sha256"),
        "provider_source_closure": context.get("provider_source_closure", []),
        "provider_owner_local_imports": context.get("provider_owner_local_imports", []),
        "provider_source_closure_complete": bool(
            context.get("provider_source_closure_complete", False)
        ),
        "provider_source_inventory_complete": bool(
            context.get("provider_source_inventory_complete", False)
        ),
    }


CACHE_HELPERS = tuple(
    helper
    for helper in globals().values()
    if getattr(helper, "__module__", None) == __name__
)
