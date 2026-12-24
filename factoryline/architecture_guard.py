"""Pin Code Factory's own size guard while allowing installed CLI usage."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sys
import time
from collections import OrderedDict
from pathlib import Path, PurePosixPath
from threading import Lock
from typing import Any

from .worker_budget import (
    SIZE_COVERAGE_MAX_LINES as SIZE_COVERAGE_MAX_LINES,
    SIZE_COVERAGE_MAX_BYTES as SIZE_COVERAGE_MAX_BYTES,
    large_module_coverage_gaps as large_module_coverage_gaps,
    _ALLOWED_LARGE_BINARY_SUFFIXES as _ALLOWED_LARGE_BINARY_SUFFIXES,
    tracked_file_sizes as tracked_file_sizes,
    find_oversized_tracked_files as find_oversized_tracked_files,
)
from .worker_budget import fast_python_file_stats

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

_SELF_SIZE_GUARD_SHA256 = (
    "9cbb4f09836ca740760f5b6c7e92a544a8206262ffbd27e59f46a00d9a3554dd"
)


def is_code_factory_root(root: Path) -> bool:
    """Identify Code Factory by independent source, package or policy anchors."""
    if (root / "factoryline/architecture_health.py").is_file():
        return True
    try:
        document = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        document = {}
    project = document.get("project")
    if isinstance(project, dict) and project.get("name") == "factoryline-code-factory":
        return True
    try:
        default_policy = json.loads(
            (root / "architecture-policy.json").read_text(encoding="utf-8")
        )
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    return isinstance(default_policy, dict) and file_size_guard_is_pinned(
        default_policy.get("file_size_guard")
    )


def file_size_guard_is_pinned(guard: object) -> bool:
    """Check the exact inventory and the independent discovery limits."""
    if not isinstance(guard, dict) or guard.get("required") is not True:
        return False
    budgets = guard.get("files")
    paths = guard.get("required_paths")
    if (
        not isinstance(budgets, dict)
        or not budgets
        or not isinstance(paths, list)
        or any(not isinstance(path, str) for path in paths)
        or len(set(paths)) != len(paths)
        or set(paths) != set(budgets)
    ):
        return False
    try:
        inventory = sorted(
            (path, budgets[path]["max_lines"], budgets[path]["max_bytes"])
            for path in paths
        )
    except (KeyError, TypeError):
        return False
    digest = hashlib.sha256(
        repr((inventory, SIZE_COVERAGE_MAX_LINES, SIZE_COVERAGE_MAX_BYTES)).encode()
    ).hexdigest()
    return digest == _SELF_SIZE_GUARD_SHA256


def file_size_report(
    root: Path,
    policy: dict,
    *,
    tracked_paths: list[Path],
    finding,
) -> tuple[dict, list[dict]]:
    """Measure pinned files and block invalid or incomplete size inventories."""
    guard = policy.get("file_size_guard")
    guard = guard if isinstance(guard, dict) else {}
    budgets = guard.get("files")
    required_paths = guard.get("required_paths")
    if _file_size_policy_invalid(root, guard, budgets, required_paths):
        return {"enforced": False, "files": {}, "coverage_gaps": []}, [
            finding(
                "E_ARCH_FILE_SIZE_POLICY_INVALID",
                "BLOCKER",
                "Per-file size guard inventory is invalid.",
                "Restore pinned paths and line/byte ceilings.",
                blocking=True,
            )
        ]

    covered_paths = set(required_paths)
    coverage_gaps = large_module_coverage_gaps(root, tracked_paths, covered_paths)
    findings = _coverage_findings(coverage_gaps, finding)
    measurements: dict[str, dict[str, int]] = {}
    for raw_path, entry in budgets.items():
        spec = _size_budget(raw_path, entry)
        if spec is None:
            findings.append(
                finding(
                    "E_ARCH_FILE_SIZE_POLICY_INVALID",
                    "BLOCKER",
                    f"Invalid file size budget entry for {raw_path!r}.",
                    "Use a repository-relative path, positive max_lines and max_bytes, and a review rationale.",
                    blocking=True,
                )
            )
            continue
        measured, error = _measure_size_target(root, raw_path, spec)
        if error:
            findings.append(_target_error_finding(raw_path, error, finding))
            continue
        measurements[raw_path] = measured
        findings.extend(_growth_findings(raw_path, measured, finding))

    return {
        "enforced": True,
        "files": measurements,
        "coverage_thresholds": {
            "max_lines": SIZE_COVERAGE_MAX_LINES,
            "max_bytes": SIZE_COVERAGE_MAX_BYTES,
        },
        "coverage_gaps": coverage_gaps,
    }, findings


def _file_size_policy_invalid(root, guard, budgets, required_paths):
    shape_invalid = (
        guard.get("required") is not True
        or not isinstance(budgets, dict)
        or not budgets
        or not isinstance(required_paths, list)
        or any(not isinstance(path, str) for path in required_paths)
        or len(set(required_paths)) != len(required_paths)
        or set(required_paths) != set(budgets)
    )
    factory_invalid = is_code_factory_root(root) and (
        not file_size_guard_is_pinned(guard) or not default_policy_guard_is_pinned(root)
    )
    return shape_invalid or factory_invalid


def _coverage_findings(gaps, finding):
    return [
        finding(
            "E_ARCH_FILE_SIZE_COVERAGE_GAP",
            "BLOCKER",
            f"Tracked production module exceeds or cannot be checked against the size-guard discovery limits: {gap}.",
            "Add this module to the pinned size guard with explicit line and byte ceilings, or reduce it below both discovery limits.",
            blocking=True,
        )
        for gap in gaps
    ]


def _size_budget(raw_path, entry):
    relative = PurePosixPath(raw_path) if isinstance(raw_path, str) else None
    valid = (
        relative is not None
        and not relative.is_absolute()
        and "\\" not in raw_path
        and bool(relative.parts)
        and all(part not in {".", ".."} for part in relative.parts)
        and relative.as_posix() == raw_path
    )
    lines = entry.get("max_lines") if isinstance(entry, dict) else None
    size = entry.get("max_bytes") if isinstance(entry, dict) else None
    rationale = entry.get("rationale") if isinstance(entry, dict) else None
    if (
        not valid
        or type(lines) is not int
        or lines < 1
        or type(size) is not int
        or size < 1
        or not isinstance(rationale, str)
        or not rationale.strip()
    ):
        return None
    return relative, lines, size


def _measure_size_target(root, raw_path, spec):
    relative, max_lines, max_bytes = spec
    target = root.joinpath(*relative.parts).resolve()
    if not target.is_relative_to(root.resolve()) or not target.is_file():
        return None, "missing"
    try:
        text = target.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None, "unreadable"
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = len(text.splitlines())
    size_bytes = len(normalized.encode("utf-8"))
    return {
        "lines": lines,
        "bytes": size_bytes,
        "max_lines": max_lines,
        "max_bytes": max_bytes,
        "remaining_lines": max_lines - lines,
        "remaining_bytes": max_bytes - size_bytes,
    }, None


def _target_error_finding(raw_path, error, finding):
    missing = error == "missing"
    code = (
        "E_ARCH_FILE_SIZE_TARGET_MISSING"
        if missing
        else "E_ARCH_FILE_SIZE_TARGET_UNREADABLE"
    )
    message = (
        f"Budgeted source file is missing or escapes the repository: {raw_path}."
        if missing
        else f"Budgeted source file could not be measured as UTF-8: {raw_path}."
    )
    remediation = (
        "Restore the source file at its reviewed repository path or update the policy through architecture review."
        if missing
        else "Restore a readable UTF-8 source file before architecture health can pass."
    )
    return finding(code, "BLOCKER", message, remediation, blocking=True)


def _growth_findings(raw_path, measured, finding):
    findings = []
    if measured["lines"] > measured["max_lines"]:
        findings.append(
            finding(
                "E_ARCH_FILE_LINES_GROWTH",
                "BLOCKER",
                f"{raw_path} grew to {measured['lines']} lines; its frozen ceiling is {measured['max_lines']}.",
                "Split or shrink this file before expanding it; do not raise its ceiling without a reviewed architecture decision.",
                blocking=True,
            )
        )
    if measured["bytes"] > measured["max_bytes"]:
        findings.append(
            finding(
                "E_ARCH_FILE_BYTES_GROWTH",
                "BLOCKER",
                f"{raw_path} grew to {measured['bytes']} normalized UTF-8 bytes; its frozen ceiling is {measured['max_bytes']}.",
                "Reduce or split this file before increasing its byte size; do not raise its ceiling without a reviewed architecture decision.",
                blocking=True,
            )
        )
    return findings


def default_policy_guard_is_pinned(root: Path) -> bool:
    """Require the checkout's canonical policy even when an override is used."""
    try:
        policy = json.loads(
            (root / "architecture-policy.json").read_text(encoding="utf-8")
        )
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    return isinstance(policy, dict) and file_size_guard_is_pinned(
        policy.get("file_size_guard")
    )


def _pop_component(stack: list[str], on_stack: set[str], root: str) -> list[str]:
    group = []
    while True:
        member = stack.pop()
        on_stack.remove(member)
        group.append(member)
        if member == root:
            return group


def _tarjan_largest_scc(
    graph: dict[str, set[str]], sizes: dict[str, int] | None = None
) -> int:
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    largest = 1 if graph else 0

    def strongconnect(node: str) -> None:
        nonlocal index, largest
        indices[node] = index
        lowlink[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)
        for nxt in graph.get(node, ()):
            if nxt not in indices:
                strongconnect(nxt)
                lowlink[node] = min(lowlink[node], lowlink[nxt])
            elif nxt in on_stack:
                lowlink[node] = min(lowlink[node], indices[nxt])
        if lowlink[node] == indices[node]:
            group = _pop_component(stack, on_stack, node)
            if sizes is not None:
                sizes.update(dict.fromkeys(group, len(group)))
            largest = max(largest, len(group))

    for v in sorted(graph):
        if v not in indices:
            strongconnect(v)
    return largest


def _package_imports(node: ast.Import | ast.ImportFrom, pkg: str) -> set[str]:
    """Collect dotted import candidates relative to the measured package."""
    root = pkg.partition(".")[0]
    if isinstance(node, ast.Import):
        return {
            a.name[len(root) + 1 :] for a in node.names if a.name.startswith(root + ".")
        }
    base = _import_base(node, pkg)
    if base is None:
        return set()
    names = {f"{base}.{a.name}" if base else a.name for a in node.names}
    if base and node.module:
        names.add(base)
    return names


def _import_base(node: ast.ImportFrom, pkg: str) -> str | None:
    """Package-relative module a ``from`` import reads, or None outside the package."""
    root, _, parent = pkg.partition(".")
    module = node.module or ""
    if node.level:
        parts = parent.split(".") if parent else []
        keep = len(parts) + 1 - node.level
        if keep < 0:
            return None
        return ".".join(parts[:keep] + ([module] if module else []))
    if module == root or module.startswith(root + "."):
        return module[len(root) + 1 :]
    return None


def _resolved_edges(edges, modules, current):
    # An imported name may be a module, an attribute, or a re-export.
    targets = set()
    for edge in edges:
        while edge and edge not in modules:
            edge = edge.rpartition(".")[0]
        if edge and edge != current:
            targets.add(edge)
    return targets


# Keep summaries only. File membership and the cycle graph are always rebuilt.
_IMPORT_CACHE_LIMIT = 512
_IMPORT_CACHE: OrderedDict[tuple[str, bytes], tuple[frozenset[str], int]] = (
    OrderedDict()
)
_IMPORT_LOCK = Lock()
_DISK_CACHE_LOADED = False
_DISK_CACHE_DIRTY = False
_DISK_CACHE_SCHEMA = f"cf.arch-imports.v6.py{sys.version_info[0]}.{sys.version_info[1]}"


def _import_disk_cache_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    cache_dir = Path(base) / "factoryline"
    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(cache_dir, 0o700)
    except OSError:
        pass
    return cache_dir / "arch-import-cache-v1.json"


def _parse_disk_import_entry(
    hex_key: object, pair: object
) -> tuple[tuple[str, bytes], tuple[frozenset[str], int]] | None:
    if not (
        isinstance(hex_key, str)
        and re.fullmatch(r"[^:]+:[0-9a-f]{64}", hex_key)
        and isinstance(pair, list)
        and len(pair) == 2
    ):
        return None
    pkg, digest_hex = hex_key.split(":", 1)
    edges, locals_n = pair
    if type(locals_n) is not int or locals_n < 0:
        return None
    if not isinstance(edges, list) or not all(isinstance(e, str) and e for e in edges):
        return None
    return (pkg, bytes.fromhex(digest_hex)), (frozenset(edges), locals_n)


def _load_import_disk_cache() -> None:
    global _DISK_CACHE_LOADED
    with _IMPORT_LOCK:
        if _DISK_CACHE_LOADED:
            return
        try:
            path = _import_disk_cache_path()
            if not path.is_file() or path.is_symlink() or path.stat().st_size > 16 * 1024 * 1024:
                return
            doc = json.loads(path.read_text(encoding="utf-8"))
            entries = doc.get("entries") if isinstance(doc, dict) and doc.get("schema") == _DISK_CACHE_SCHEMA else None
            if not isinstance(entries, dict):
                return
            for hex_key, pair in entries.items():
                parsed = _parse_disk_import_entry(hex_key, pair)
                if parsed is not None:
                    _IMPORT_CACHE[parsed[0]] = parsed[1]
                if len(_IMPORT_CACHE) >= _IMPORT_CACHE_LIMIT:
                    break
        except (OSError, ValueError, TypeError, RecursionError):
            return
        finally:
            _DISK_CACHE_LOADED = True


def _flush_import_disk_cache() -> None:
    global _DISK_CACHE_DIRTY
    with _IMPORT_LOCK:
        if not _DISK_CACHE_DIRTY:
            return
        snapshot = {
            f"{pkg}:{digest.hex()}": [sorted(edges), locals_n]
            for (pkg, digest), (edges, locals_n) in _IMPORT_CACHE.items()
        }
    target = _import_disk_cache_path()
    payload = json.dumps({"schema": _DISK_CACHE_SCHEMA, "entries": snapshot}, separators=(",", ":"))
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(payload, encoding="utf-8")
        for attempt in range(8):
            try:
                os.replace(tmp, target)
                break
            except OSError as exc:
                if not (isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in (5, 32, 33)) or attempt == 7:
                    raise
                time.sleep(0.01 * (attempt + 1))
        with _IMPORT_LOCK:
            _DISK_CACHE_DIRTY = False
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def _module_imports_and_locals(
    path: Path,
    pkg: str,
    source: bytes | None = None,
    digest: bytes | None = None,
) -> tuple[frozenset[str], int]:
    global _DISK_CACHE_DIRTY
    if digest is not None:
        key = (pkg, digest)
        with _IMPORT_LOCK:
            if key in _IMPORT_CACHE:
                _IMPORT_CACHE.move_to_end(key)
                return _IMPORT_CACHE[key]
    if source is None:
        source = path.read_bytes()
    key = (pkg, hashlib.sha256(source).digest())
    with _IMPORT_LOCK:
        if key in _IMPORT_CACHE:
            _IMPORT_CACHE.move_to_end(key)
            return _IMPORT_CACHE[key]
    # Parse exactly the bytes hashed, outside the lock so independent checks
    # can progress. Never cache a read, decode or parse failure.
    result = _parse_module_imports(source, path, pkg)
    with _IMPORT_LOCK:
        _IMPORT_CACHE[key] = result
        _DISK_CACHE_DIRTY = True
        if len(_IMPORT_CACHE) > _IMPORT_CACHE_LIMIT:
            _IMPORT_CACHE.popitem(last=False)
    return result


def _parse_module_imports(
    source: bytes, path: Path, pkg: str
) -> tuple[frozenset[str], int]:
    try:
        tree = ast.parse(source.decode("utf-8-sig"), filename=str(path))
    except SyntaxError as exc:
        raise ValueError(f"Cannot measure imports in {path.name}: {exc.msg}") from exc
    edges: set[str] = set()
    binds_package = False
    local_count = 0
    body = _import_time_body(tree)
    pending = [(body, False)]
    while pending:
        statements, local = pending.pop()
        for node in statements:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                edges.update(_package_imports(node, pkg))
                binds_package = binds_package or any(
                    _alias_path(node, alias, pkg) is not None for alias in node.names
                )
                local_count += int(local)
                continue
            # Only suites contain import statements. Avoid rewalking expressions
            # and counting an inner function's imports again for each ancestor.
            nested = local or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            for field in ("body", "orelse", "finalbody", "handlers", "cases"):
                suite = getattr(node, field, None)
                if suite:
                    pending.append((suite, nested))
    # Any call that reaches a package wrapper goes through a bound package name.
    if binds_package or b"import_module" in source or b"__import__" in source:
        edges.update(_dynamic_package_imports(body, pkg))
    return frozenset(edges), local_count


def _alias_path(
    node: ast.Import | ast.ImportFrom, alias: ast.alias, pkg: str
) -> str | None:
    """The package path one import alias binds; unaliased ``import pkg.x`` binds ``pkg``."""
    if isinstance(node, ast.ImportFrom):
        base = _import_base(node, pkg)
        if base is None or alias.name == "*":
            return None
        return f"{base}.{alias.name}".lstrip(".")
    top, _, rest = alias.name.partition(".")
    if top != pkg.partition(".")[0]:
        return None
    return rest if alias.asname else ""


def _import_time_body(tree: ast.Module) -> list[ast.stmt]:
    """Top-level statements that run on import; ``__name__ == "__main__"`` code does not."""
    body: list[ast.stmt] = []
    for node in tree.body:
        guard = _main_guard(node)
        body.extend([node] if guard is None else node.orelse if guard else node.body)
    return body


def _main_guard(node: ast.stmt) -> bool | None:
    """True for ``if __name__ == "__main__"``, False for ``!=``, else None."""
    test = getattr(node, "test", None)
    if not (isinstance(node, ast.If) and isinstance(test, ast.Compare)):
        return None
    sides = (test.left, *test.comparators)
    named = any(isinstance(s, ast.Name) and s.id == "__name__" for s in sides)
    main = any(isinstance(s, ast.Constant) and s.value == "__main__" for s in sides)
    if not (named and main and len(test.ops) == 1):
        return None
    return {ast.Eq: True, ast.NotEq: False}.get(type(test.ops[0]))


_MODULE_LITERAL = re.compile(r"\.*[A-Za-z_][\w.]*")
# Markers in a module's parsed edge set, resolved once every wrapper is known.
_WRAPPER_MARK, _CALL_MARK = "@wrapper:", "@call:"
_OTHER, _IMPORTLIB = ("other",), ("importlib",)
_MAX_ALIAS_DEPTH = 8


def _call_arg(node: ast.Call, index: int, keyword: str) -> ast.expr | None:
    if len(node.args) > index:
        return node.args[index]
    return next((k.value for k in node.keywords if k.arg == keyword), None)


def _module_arg(node: ast.Call) -> str | None:
    target = _call_arg(node, 0, "name")
    is_text = isinstance(target, ast.Constant) and isinstance(target.value, str)
    return target.value if is_text else None


class _Scope:
    """Names one scope binds; a name bound anywhere in a scope is local to all of it."""

    def __init__(self, parent=None, function=None, kind="function") -> None:
        self.parent, self.function, self.kind = parent, function, kind
        self.bindings: dict[str, list[tuple]] = {}
        self.declared: dict[str, str] = {}
        self.meanings: dict[tuple[str, int], tuple | None] = {}  # (name, depth)

    def module(self) -> _Scope:
        return self if self.parent is None else self.parent.module()

    def bind(self, name: str, value: tuple) -> None:
        scope = self.module() if self.declared.get(name) == "global" else self
        scope.bindings.setdefault(name, []).append(value)

    def owner(self, name: str) -> _Scope | None:
        """The scope whose binding ``name`` reads here; class bodies hide from inner code."""
        current = self
        while current is not None:
            declared = current.declared.get(name)
            if declared == "global":
                return current.module() if name in current.module().bindings else None
            visible = current is self or current.kind != "class"
            if declared is None and visible and name in current.bindings:
                return current
            current = current.parent
        return None


class _ScopeScan:
    """One pass over a module: bind names per scope and collect every call."""

    def __init__(self, body: list[ast.stmt], pkg: str) -> None:
        self.pkg, self.module = pkg, _Scope(kind="module")
        self.calls: list[tuple[ast.Call, _Scope]] = []
        stack = [(node, self.module) for node in reversed(body)]
        while stack:
            node, scope = stack.pop()
            kind = type(node)
            if kind is ast.Name:
                if type(node.ctx) is not ast.Load:
                    scope.bind(node.id, _OTHER)
                continue
            if kind is ast.Call:
                self.calls.append((node, scope))
            handler = self._HANDLERS.get(kind)
            visits = handler(self, node, scope) if handler else _children(node, scope)
            stack.extend(reversed(visits))

    def _function(self, node, scope):
        args, inner = node.args, _Scope(scope, node)
        if not isinstance(node, ast.Lambda):
            scope.bind(
                node.name, ("def", node.name) if scope.parent is None else _OTHER
            )
        for arg in (
            *args.posonlyargs,
            *args.args,
            *args.kwonlyargs,
            args.vararg,
            args.kwarg,
        ):
            if arg is not None:
                inner.bind(arg.arg, _OTHER)
        outer = [*getattr(node, "decorator_list", ()), *args.defaults]
        outer += [default for default in args.kw_defaults if default is not None]
        body = node.body if isinstance(node.body, list) else [node.body]
        return [(n, scope) for n in outer] + [(n, inner) for n in body]

    def _class(self, node, scope):
        scope.bind(node.name, _OTHER)
        inner = _Scope(scope, kind="class")
        outer = [*node.decorator_list, *node.bases, *(k.value for k in node.keywords)]
        return [(n, scope) for n in outer] + [(n, inner) for n in node.body]

    def _comprehension(self, node, scope):
        inner = _Scope(scope, scope.function, kind="comprehension")
        visits = [(node.generators[0].iter, scope)]
        for index, generator in enumerate(node.generators):
            parts = (generator.iter,) * bool(index) + (generator.target, *generator.ifs)
            visits += [(part, inner) for part in parts]
        parts = (
            (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        )
        return visits + [(part, inner) for part in parts]

    def _import(self, node, scope):
        final = {}  # one statement binds left to right: the last alias wins
        for alias in node.names:
            name = alias.asname or alias.name.partition(".")[0]
            if alias.name == "importlib" or (not alias.asname and name == "importlib"):
                final[name] = _IMPORTLIB
            else:
                final[name] = self._object(node, alias)
        for name, value in final.items():
            scope.bind(name, value)
        return []

    def _import_from(self, node, scope):
        final = {}
        importlib = node.module == "importlib" and not node.level
        for alias in (alias for alias in node.names if alias.name != "*"):
            name = alias.asname or alias.name
            if importlib and alias.name == "import_module":
                final[name] = ("importer", "import_module")
            else:
                final[name] = self._object(node, alias)
        for name, value in final.items():
            scope.bind(name, value)
        return []

    def _object(self, node, alias):
        path = _alias_path(node, alias, self.pkg)
        return _OTHER if path is None else ("object", path)

    def _assign(self, node, scope):
        value = getattr(node, "value", None)
        keep = value is not None and not isinstance(node, ast.AugAssign)
        visits = []
        for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
            if isinstance(target, ast.Name):
                scope.bind(target.id, ("expr", value, scope) if keep else _OTHER)
            else:
                visits.append(target)
        visits += [getattr(node, "annotation", None), value]
        return [(n, scope) for n in visits if n is not None]

    def _named_expr(self, node, scope):
        while scope.kind == "comprehension":  # := binds around a comprehension
            scope = scope.parent
        scope.bind(node.target.id, ("expr", node.value, scope))
        return [(node.value, scope)]

    def _declare(self, node, scope):
        kind = "global" if isinstance(node, ast.Global) else "nonlocal"
        scope.declared.update(dict.fromkeys(node.names, kind))
        return []

    def _bound_name(self, node, scope):  # except handlers and match captures
        name = getattr(node, "name", None) or getattr(node, "rest", None)
        if name:
            scope.bind(name, _OTHER)
        return _children(node, scope)

    _HANDLERS = {
        **dict.fromkeys((ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda), _function),
        **dict.fromkeys(
            (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp), _comprehension
        ),
        **dict.fromkeys((ast.Assign, ast.AnnAssign, ast.AugAssign), _assign),
        **dict.fromkeys((ast.Global, ast.Nonlocal), _declare),
        **dict.fromkeys(
            (ast.ExceptHandler, ast.MatchAs, ast.MatchStar, ast.MatchMapping),
            _bound_name,
        ),
        ast.ClassDef: _class,
        ast.Import: _import,
        ast.ImportFrom: _import_from,
        ast.NamedExpr: _named_expr,
    }


# Constants and operators hold no call or binding, and these fields hold no node.
_LEAF_BASES = (ast.expr_context, ast.operator, ast.boolop, ast.cmpop, ast.unaryop)
_LEAF_TYPES = frozenset(
    {ast.Constant}.union(*(b.__subclasses__() for b in _LEAF_BASES))
)
_SCALARS = {"ctx", "op", "id", "attr", "arg", "kind", "type_comment", "conversion"}
_CHILD_FIELDS: dict[type, tuple[str, ...]] = {}


def _children(node: ast.AST, scope: _Scope) -> list[tuple[ast.AST, _Scope]]:
    kind = type(node)
    if kind not in _CHILD_FIELDS:
        _CHILD_FIELDS[kind] = tuple(f for f in kind._fields if f not in _SCALARS)
    visits = []
    for field in _CHILD_FIELDS[kind]:
        value = getattr(node, field, None)
        for item in value if type(value) is list else (value,):
            if isinstance(item, ast.AST) and type(item) not in _LEAF_TYPES:
                visits.append((item, scope))
    return visits


def _meaning(expr: ast.expr | None, scope: _Scope, depth: int = 0) -> tuple | None:
    """What an expression names: an importer, importlib, a package object or a def."""
    if depth > _MAX_ALIAS_DEPTH:
        return None
    if isinstance(expr, ast.Name):
        owner = scope.owner(expr.id)
        if owner is None:
            return ("importer", "__import__") if expr.id == "__import__" else None
        # A name's meaning depends only on its bindings and remaining depth, so
        # each is resolved once per depth; the depth bound stops alias cycles.
        key = (expr.id, depth)
        if key not in owner.meanings:
            meanings = {
                _meaning(v[1], v[2], depth + 1)
                if v[0] == "expr"
                else (v, None)[v == _OTHER]
                for v in owner.bindings[expr.id]
            }
            owner.meanings[key] = meanings.pop() if len(meanings) == 1 else None
        return owner.meanings[key]
    if isinstance(expr, ast.Attribute):  # ``pkg.mod.fn`` resolves link by link
        base = _meaning(expr.value, scope, depth + 1)
        if base == _IMPORTLIB and expr.attr == "import_module":
            return ("importer", "import_module")
        if base and base[0] == "object":
            return ("object", f"{base[1]}.{expr.attr}".lstrip("."))
    return None


def _relative_literal(module: str, anchor: ast.AST | None, pkg: str) -> str:
    """Resolve ``import_module(".x", package)`` only when ``package`` is this package."""
    here = (isinstance(anchor, ast.Name) and anchor.id == "__package__") or (
        isinstance(anchor, ast.Constant) and anchor.value == pkg
    )
    level, parts = len(module) - len(module.lstrip(".")), pkg.split(".")[1:]
    keep = len(parts) + 1 - level
    if not (here and level and keep >= 0):
        return ""
    return ".".join([*parts[:keep], module[level:]]).strip(".")


def _call_edge(node: ast.Call, scope: _Scope, pkg: str) -> str:
    """The edge or marker one call adds, or ""."""
    meaning, module = _meaning(node.func, scope), _module_arg(node)
    if meaning is None or (module is None and meaning[0] != "importer"):
        return ""
    if meaning[0] != "importer":
        origin = f".{meaning[1]}" if meaning[0] == "def" else meaning[1]
        return (
            f"{_CALL_MARK}{origin}|{module}"
            if _MODULE_LITERAL.fullmatch(module)
            else ""
        )
    if module is None:
        return _wrapper_mark(scope)
    root = pkg.partition(".")[0] + "."
    if module.startswith(root):
        return module[len(root) :]
    if meaning[1] != "import_module":
        return ""
    return _relative_literal(module, _call_arg(node, 1, "package"), pkg)


def _wrapper_mark(scope: _Scope) -> str:
    """Mark a module-level function whose body imports a module its caller names."""
    function = scope.function
    while scope.parent is not None and scope.parent.function is function:
        scope = scope.parent
    top = scope.parent is not None and scope.parent.parent is None
    named = isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
    return _WRAPPER_MARK + function.name if named and top else ""


def _dynamic_package_imports(body: list[ast.stmt], pkg: str) -> set[str]:
    """Literal dynamic imports as edges, so no cycle hides behind ``import_module``."""
    scan = _ScopeScan(body, pkg)
    return {_call_edge(node, scope, pkg) for node, scope in scan.calls} - {""}


def _qualified(module: str, function: str) -> str:
    """A function's package path; the root initializer's are package attributes."""
    return f"{module}.{function}".removeprefix("__init__.")


def _graph_with_wrapper_calls(
    parsed: dict[str, frozenset[str]], modules: dict[str, Path], root_pkg: str
) -> dict[str, set[str]]:
    """Resolve edges, counting literal calls bound to a package import wrapper's def."""
    wrappers = {
        _qualified(name, edge.removeprefix(_WRAPPER_MARK))
        for name, edges in parsed.items()
        for edge in edges
        if edge.startswith(_WRAPPER_MARK)
    }
    graph: dict[str, set[str]] = {}
    for name, edges in parsed.items():
        plain = {edge for edge in edges if not edge.startswith("@")}
        for edge in (e for e in edges if e.startswith(_CALL_MARK)):
            origin, _, module = edge.removeprefix(_CALL_MARK).partition("|")
            local = origin.startswith(".")
            if (_qualified(name, origin[1:]) if local else origin) in wrappers:
                plain.add(module.removeprefix(root_pkg + ".").lstrip("."))
        graph[name] = _resolved_edges(plain, modules, name)
    return graph


# Inclusive upper bounds. The weakest dimension sets the module grade.
_MODULARITY_LIMITS = {
    "lines": (1000, 2000, 4000, 6000),
    "cycle_size": (1, 5, 25, 40),
    "fan_out": (10, 20, 35, 60),
}


def _dimension_grades(row):
    return {
        key: "ABCDF"[sum(row[key] > limit for limit in limits)]
        for key, limits in _MODULARITY_LIMITS.items()
    }


def _score_modules(rows, graph, sizes):
    inbound = dict.fromkeys(rows, 0)
    for targets in graph.values():
        for name in targets:
            inbound[name] += 1
    counts = dict.fromkeys("ABCDF", 0)
    for name, row in rows.items():
        row.update(
            cycle_size=sizes[name], fan_in=inbound[name], fan_out=len(graph[name])
        )
        row["dimensions"] = _dimension_grades(row)
        row["grade"] = max(row["dimensions"].values())
        counts[row["grade"]] += 1
        row["drivers"] = [k for k, grade in row["dimensions"].items() if grade != "A"]
    return {
        "schema": "factory.modularity.v1",
        "scope": "Recursive Python modules including package initializers and function-local imports",
        "grade": max((row["grade"] for row in rows.values()), default="INCOMPLETE"),
        "counts": counts,
        "limits": {
            key: dict(zip("ABCD", bounds, strict=True))
            for key, bounds in _MODULARITY_LIMITS.items()
        },
        "modules": rows,
    }


def measure_import_coupling(
    package_root: Path, *, report: dict | None = None
) -> dict[str, int]:
    """Measure intra-package cycle size and function-local import count."""

    _load_import_disk_cache()
    root = Path(package_root).resolve()
    root_pkg = root.name if root.name.isidentifier() else (re.sub(r"\W+", "_", root.name).strip("_") or "_pkg")
    modules = {
        ".".join(p.relative_to(root).with_suffix("").parts).removesuffix(".__init__"): p
        for p in sorted(root.rglob("*.py"))
        if p.is_file() and not p.is_symlink()
    }
    fast_stats = fast_python_file_stats(modules.values())
    parsed: dict[str, frozenset[str]] = {}
    local_imports = 0
    rows = {}
    sizes: dict[str, int] = {}
    for name, path in modules.items():
        # Identical source bytes can resolve a relative import to different siblings.
        package = ".".join((root_pkg, *path.parent.relative_to(root).parts))
        cached_stat = fast_stats.get(str(path))
        if cached_stat is not None:
            line_count, hex_digest = cached_stat
            edges, locals_n = _module_imports_and_locals(
                path, package, digest=bytes.fromhex(hex_digest)
            )
        else:
            raw = path.read_bytes()
            edges, locals_n = _module_imports_and_locals(path, package, raw)
            line_count = raw.count(b"\n") + int(bool(raw) and not raw.endswith(b"\n"))
        if report is not None:
            rows[name] = {"lines": line_count, "local_imports": locals_n}
        parsed[name] = edges
        local_imports += locals_n
    _flush_import_disk_cache()
    graph = _graph_with_wrapper_calls(parsed, modules, root_pkg)
    largest = _tarjan_largest_scc(graph, sizes if report is not None else None)
    if report is not None:
        report.update(_score_modules(rows, graph, sizes))
    return {
        "module_count": len(modules),
        "largest_import_cycle": largest,
        "function_local_imports": local_imports,
    }


def module_regressions(baseline: Path, current: dict) -> list[str]:
    """Compare like-for-like dimensions. A gain elsewhere cannot buy a downgrade."""
    previous: dict[str, Any] = {}
    measure_import_coupling(baseline, report=previous)
    if not previous["modules"] or not current["modules"]:
        raise ValueError("Module comparison requires both package snapshots.")
    drops = []
    for name, after in current["modules"].items():
        before = previous["modules"].get(name)
        if before is None:
            if after["grade"] in ("D", "F"):
                drops.append(f"{name} introduced at grade {after['grade']}")
            continue
        for key, old in before["dimensions"].items():
            new = after["dimensions"][key]
            if new > old:
                drops.append(
                    f"{name}.{key} {old} -> {new} ({before[key]} -> {after[key]})"
                )
    old, new = (
        sum(r["local_imports"] for r in s["modules"].values())
        for s in (previous, current)
    )
    if new > old:
        drops.append(f"function-local imports grew {old} -> {new}")
    return drops
