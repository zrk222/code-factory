"""Pin Code Factory's own size guard while allowing installed CLI usage."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import OrderedDict
from pathlib import Path, PurePosixPath
from threading import Lock
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

SIZE_COVERAGE_MAX_LINES = 6_000
SIZE_COVERAGE_MAX_BYTES = 240_000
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


def large_module_coverage_gaps(
    root: Path, tracked_paths: list[Path], covered_paths: set[str]
) -> list[dict[str, int | str]]:
    """Find tracked production modules above discovery limits but outside the pin."""
    root = root.resolve()
    gaps: list[dict[str, int | str]] = []
    for path in tracked_paths:
        candidate, relative, error = _coverage_path(root, path)
        if error:
            gaps.append({"path": relative, "error": error})
            continue
        if not _uncovered_module(relative, covered_paths):
            continue
        gap = _module_size_gap(root, candidate, relative)
        if gap:
            gaps.append(gap)
    return gaps


def _coverage_path(root: Path, path: Path) -> tuple[Path | None, str, str | None]:
    try:
        candidate = path if path.is_absolute() else root / path
        return candidate, candidate.relative_to(root).as_posix(), None
    except (OSError, ValueError):
        outside = "factoryline" in path.parts and path.suffix == ".py"
        return None, path.as_posix(), "outside_root" if outside else None


def _uncovered_module(relative: str, covered_paths: set[str]) -> bool:
    return (
        relative.startswith("factoryline/")
        and relative.endswith(".py")
        and relative not in covered_paths
    )


def _module_size_gap(root: Path, candidate: Path, relative: str) -> dict | None:
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        text = resolved.read_bytes().decode("utf-8")
        lines = len(text.splitlines())
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        size_bytes = len(normalized.encode("utf-8"))
    except (OSError, UnicodeDecodeError, RuntimeError, ValueError):
        return {"path": relative, "error": "unreadable"}
    if lines > SIZE_COVERAGE_MAX_LINES or size_bytes > SIZE_COVERAGE_MAX_BYTES:
        return {"path": relative, "lines": lines, "bytes": size_bytes}
    return None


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


_ALLOWED_LARGE_BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".mp4", ".vsix", ".zip", ".whl"}
)


def tracked_file_sizes(paths: list[Path]) -> dict[Path, int]:
    """Stat each path once; paths that cannot be statted are left out."""
    sizes: dict[Path, int] = {}
    for path in paths:
        try:
            sizes[path] = path.stat().st_size
        except OSError:
            continue
    return sizes


def find_oversized_tracked_files(
    root: Path,
    tracked_paths: list[Path] | None = None,
    *,
    max_bytes: int = 5_000_000,
    sizes: dict[Path, int] | None = None,
) -> list[dict[str, Any]]:
    """Flag tracked text/JSON/code blobs above ``max_bytes`` (catches scratch dumps)."""
    resolved = Path(root).resolve()
    candidates = (
        tracked_paths
        if tracked_paths is not None
        else [p for p in resolved.rglob("*") if p.is_file() and ".git" not in p.parts]
    )
    oversized: list[dict[str, Any]] = []
    for path in candidates:
        if path.suffix.lower() in _ALLOWED_LARGE_BINARY_SUFFIXES:
            continue
        if sizes is not None:
            size = sizes.get(path)
        else:
            try:
                size = path.stat().st_size
            except OSError:
                continue
        if size is None:
            continue
        if size > max_bytes:
            oversized.append(
                {
                    "path": path.relative_to(resolved).as_posix()
                    if path.is_relative_to(resolved)
                    else path.as_posix(),
                    "bytes": size,
                    "max_bytes": max_bytes,
                }
            )
    return sorted(oversized, key=lambda row: row["bytes"], reverse=True)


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
_DISK_CACHE_SCHEMA = f"cf.arch-imports.v4.py{sys.version_info[0]}.{sys.version_info[1]}"


def _import_disk_cache_path() -> Path:
    return Path(tempfile.gettempdir()) / "factoryline-arch-import-cache-v1.json"


def _parse_disk_import_entry(
    hex_key: object, pair: object
) -> tuple[tuple[str, bytes], tuple[frozenset[str], int]] | None:
    if not (
        isinstance(hex_key, str)
        and ":" in hex_key
        and isinstance(pair, list)
        and len(pair) == 2
    ):
        return None
    pkg, digest_hex = hex_key.split(":", 1)
    edges, locals_n = pair
    if not (isinstance(edges, list) and isinstance(locals_n, int)):
        return None
    try:
        return (pkg, bytes.fromhex(digest_hex)), (frozenset(map(str, edges)), locals_n)
    except ValueError:
        return None


def _load_import_disk_cache() -> None:
    global _DISK_CACHE_LOADED
    with _IMPORT_LOCK:
        if _DISK_CACHE_LOADED:
            return
        _DISK_CACHE_LOADED = True
    path = _import_disk_cache_path()
    if not path.is_file() or path.is_symlink():
        return
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        entries = (
            doc.get("entries")
            if isinstance(doc, dict) and doc.get("schema") == _DISK_CACHE_SCHEMA
            else None
        )
    except (OSError, ValueError, TypeError):
        return
    if not isinstance(entries, dict):
        return
    with _IMPORT_LOCK:
        for hex_key, pair in entries.items():
            parsed = _parse_disk_import_entry(hex_key, pair)
            if parsed is not None:
                _IMPORT_CACHE[parsed[0]] = parsed[1]
            if len(_IMPORT_CACHE) >= _IMPORT_CACHE_LIMIT:
                break


def _flush_import_disk_cache() -> None:
    global _DISK_CACHE_DIRTY
    with _IMPORT_LOCK:
        if not _DISK_CACHE_DIRTY:
            return
        _DISK_CACHE_DIRTY = False
        snapshot = {
            f"{pkg}:{digest.hex()}": [sorted(edges), locals_n]
            for (pkg, digest), (edges, locals_n) in _IMPORT_CACHE.items()
        }
    target = _import_disk_cache_path()
    payload = json.dumps(
        {"schema": _DISK_CACHE_SCHEMA, "entries": snapshot}, separators=(",", ":")
    )
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, target)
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
    bound: dict[str, str] = {}
    local_count = 0
    body = _import_time_body(tree)
    pending = [(body, False)]
    while pending:
        statements, local = pending.pop()
        for node in statements:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                edges.update(_package_imports(node, pkg))
                bound.update(_package_bindings(node, pkg))
                local_count += int(local)
                continue
            # Only suites contain import statements. Avoid rewalking expressions
            # and counting an inner function's imports again for each ancestor.
            nested = local or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            for field in ("body", "orelse", "finalbody", "handlers", "cases"):
                suite = getattr(node, field, None)
                if suite:
                    pending.append((suite, nested))
    if b"import_module" in source or b"__import__" in source:
        edges.update(_dynamic_package_imports(body, pkg))
    else:
        edges.update(_MAYBE_MARK + origin for origin in _literal_callees(source, bound))
    return frozenset(edges), local_count


def _package_bindings(node: ast.Import | ast.ImportFrom, pkg: str) -> dict[str, str]:
    """Local names an import binds to package objects, with their package paths."""
    if isinstance(node, ast.Import):
        root = pkg.partition(".")[0] + "."
        return {
            a.asname: a.name[len(root) :]
            for a in node.names
            if a.asname and a.name.startswith(root)
        }
    base = _import_base(node, pkg)
    if base is None:
        return {}
    return {
        a.asname or a.name: f"{base}.{a.name}" if base else a.name for a in node.names
    }


_CALLEE = rb"(?<![\w.])([A-Za-z_]\w*)(?:\.([A-Za-z_]\w*))?"
_LITERAL_CALL = re.compile(_CALLEE + rb"[\s\\]*\((?:[\s\\(]|#[^\n]*)*[rRuU]?['\"]")
_ALIAS = re.compile(rb"=[\s\\]*" + _CALLEE + rb"[ \t]*(?:[\n;#),]|$)")
_ANY_CALL = re.compile(_CALLEE + rb"[\s\\]*\(")
_NAME_KEYWORD = re.compile(rb"\bname\s*=\s*[rRuU]?['\"]")


def _literal_callees(source: bytes, bound: dict[str, str]) -> set[str]:
    """Package paths a module without an importer may call with a literal.

    A superset found from the text: such a module adds an edge only through
    a call (or alias) of an imported wrapper, which the graph rescans exactly.
    """
    if not bound:
        return set()
    patterns = [_LITERAL_CALL, _ALIAS]
    if _NAME_KEYWORD.search(source):
        patterns.append(_ANY_CALL)
    found = set()
    for pattern in patterns:
        for head, attr in pattern.findall(source):
            path = bound.get(head.decode())
            if path:
                found.add(f"{path}.{attr.decode()}" if attr else path)
    return found


def _import_time_body(tree: ast.Module) -> list[ast.stmt]:
    """Top-level statements that run on import.

    Code that runs only when ``__name__ == "__main__"`` belongs to the program
    entry point, never to an import, so it adds no coupling. The other branch
    of that test (``else`` of ``==``, body of ``!=``) runs on import.
    """
    body: list[ast.stmt] = []
    for node in tree.body:
        guard = _main_guard(node)
        if guard is None:
            body.append(node)
        else:
            body.extend(node.orelse if guard else node.body)
    return body


def _main_guard(node: ast.stmt) -> bool | None:
    """True for ``__name__ == "__main__"``, False for ``!=``, else None."""
    test = getattr(node, "test", None)
    if not (
        isinstance(node, ast.If)
        and isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], (ast.Eq, ast.NotEq))
    ):
        return None
    sides = (test.left, test.comparators[0])
    named = any(isinstance(s, ast.Name) and s.id == "__name__" for s in sides)
    main = any(isinstance(s, ast.Constant) and s.value == "__main__" for s in sides)
    return isinstance(test.ops[0], ast.Eq) if named and main else None


_MODULE_LITERAL = re.compile(r"\.*[A-Za-z_][\w.]*")
# Markers kept in a module's parsed edge set. measure_import_coupling resolves
# them once every module's import wrappers are known; "@" starts no module name.
_WRAPPER_MARK = "@wrapper:"
_CALL_MARK = "@call:"
_MAYBE_MARK = "@maybe:"
_OTHER = ("other",)
_IMPORTLIB = ("importlib",)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_MAX_ALIAS_DEPTH = 8


def _call_arg(node: ast.Call, index: int, keyword: str) -> ast.expr | None:
    if len(node.args) > index:
        return node.args[index]
    return next((k.value for k in node.keywords if k.arg == keyword), None)


def _module_arg(node: ast.Call) -> str | None:
    target = _call_arg(node, 0, "name")
    if isinstance(target, ast.Constant) and isinstance(target.value, str):
        return target.value
    return None


class _Scope:
    """Names one Python scope binds; a name bound anywhere in it is local to it."""

    __slots__ = (
        "bindings",
        "comprehension",
        "declared",
        "function",
        "is_class",
        "parent",
    )

    def __init__(
        self, parent=None, function=None, is_class=False, comprehension=False
    ) -> None:
        self.parent = parent
        self.function = function
        self.is_class = is_class
        self.comprehension = comprehension
        self.bindings: dict[str, list[tuple]] = {}
        self.declared: dict[str, str] = {}

    def bind(self, name: str, value: tuple) -> None:
        scope = _module_scope(self) if self.declared.get(name) == "global" else self
        scope.bindings.setdefault(name, []).append(value)

    def owner(self, name: str) -> _Scope | None:
        """The scope whose binding ``name`` reads here, following Python's rules."""
        current, first = self, True
        while current is not None:
            if current.is_class and not first:
                current = current.parent
                continue
            declared = current.declared.get(name)
            if declared == "global":
                return _module_scope(current).owner(name)
            if declared is None and name in current.bindings:
                return current
            current, first = current.parent, False
        return None


def _module_scope(scope: _Scope) -> _Scope:
    while scope.parent is not None:
        scope = scope.parent
    return scope


class _ScopeScan:
    """One pass over a module: bind names per scope and collect every call."""

    def __init__(self, body: list[ast.stmt], pkg: str) -> None:
        self.pkg = pkg
        self.module = _Scope()
        self.calls: list[tuple[ast.Call, _Scope]] = []
        handlers = self._HANDLERS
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
            handler = handlers.get(kind)
            visits = handler(self, node, scope) if handler else _children(node, scope)
            stack.extend(reversed(visits))

    def _pattern(self, node, scope):
        name = getattr(node, "rest", None) or getattr(node, "name", None)
        if name:
            scope.bind(name, _OTHER)
        return _children(node, scope)

    def _function(self, node, scope):
        outer = [*getattr(node, "decorator_list", []), *node.args.defaults]
        outer += [d for d in node.args.kw_defaults if d is not None]
        inner = _Scope(scope, function=node)
        if not isinstance(node, ast.Lambda):
            scope.bind(
                node.name, ("def", node.name) if scope.parent is None else _OTHER
            )
        args = node.args
        for arg in [
            *args.posonlyargs,
            *args.args,
            *args.kwonlyargs,
            args.vararg,
            args.kwarg,
        ]:
            if arg is not None:
                inner.bind(arg.arg, _OTHER)
        body = node.body if isinstance(node.body, list) else [node.body]
        return [(n, scope) for n in outer] + [(n, inner) for n in body]

    def _class(self, node, scope):
        scope.bind(node.name, _OTHER)
        inner = _Scope(scope, is_class=True)
        outer = [*node.decorator_list, *node.bases, *(k.value for k in node.keywords)]
        return [(n, scope) for n in outer] + [(n, inner) for n in node.body]

    def _comprehension(self, node, scope):
        inner = _Scope(scope, function=scope.function, comprehension=True)
        first, *rest = node.generators
        visits = [
            (first.iter, scope),
            (first.target, inner),
            *((i, inner) for i in first.ifs),
        ]
        for generator in rest:
            visits += [(generator.iter, inner), (generator.target, inner)]
            visits += [(i, inner) for i in generator.ifs]
        parts = (
            (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        )
        return visits + [(part, inner) for part in parts]

    def _import(self, node, scope):
        root = self.pkg.partition(".")[0]
        for alias in node.names:
            if alias.asname is None:
                head = alias.name.partition(".")[0]
                scope.bind(head, _IMPORTLIB if head == "importlib" else _OTHER)
            elif alias.name == "importlib":
                scope.bind(alias.asname, _IMPORTLIB)
            elif alias.name.startswith(root + "."):
                scope.bind(alias.asname, ("object", alias.name[len(root) + 1 :]))
            else:
                scope.bind(alias.asname, _OTHER)
        return []

    def _import_from(self, node, scope):
        base = _import_base(node, self.pkg)
        for alias in node.names:
            name = alias.asname or alias.name
            if node.module == "importlib" and not node.level:
                kind = "import_module" if alias.name == "import_module" else None
                scope.bind(name, ("importer", kind) if kind else _OTHER)
            elif base is not None and alias.name != "*":
                scope.bind(
                    name, ("object", f"{base}.{alias.name}" if base else alias.name)
                )
            elif alias.name != "*":
                scope.bind(name, _OTHER)
        return []

    def _assign(self, node, scope):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = getattr(node, "value", None)
        visits = []
        for target in targets:
            if isinstance(target, ast.Name):
                bound = value is not None and not isinstance(node, ast.AugAssign)
                scope.bind(target.id, ("expr", value, scope) if bound else _OTHER)
            else:
                visits.append((target, scope))
        extra = [getattr(node, "annotation", None), value]
        return visits + [(n, scope) for n in extra if n is not None]

    def _named_expr(self, node, scope):
        # An assignment expression binds in the scope around any comprehension.
        while scope.comprehension:
            scope = scope.parent
        scope.bind(node.target.id, ("expr", node.value, scope))
        return [(node.value, scope)]

    def _declare(self, node, scope):
        kind = "global" if isinstance(node, ast.Global) else "nonlocal"
        for name in node.names:
            scope.declared[name] = kind
        return []

    def _except(self, node, scope):
        if node.name:
            scope.bind(node.name, _OTHER)
        return _children(node, scope)

    _HANDLERS = {
        ast.FunctionDef: _function,
        ast.AsyncFunctionDef: _function,
        ast.Lambda: _function,
        ast.ClassDef: _class,
        ast.Import: _import,
        ast.ImportFrom: _import_from,
        ast.Assign: _assign,
        ast.AnnAssign: _assign,
        ast.AugAssign: _assign,
        ast.NamedExpr: _named_expr,
        ast.Global: _declare,
        ast.Nonlocal: _declare,
        ast.ExceptHandler: _except,
        **dict.fromkeys(_COMPREHENSIONS, _comprehension),
        **dict.fromkeys((ast.MatchAs, ast.MatchStar, ast.MatchMapping), _pattern),
    }


# Nodes that hold no call and bind no name, and fields that hold no node:
# skipping them roughly halves the walk.
_LEAF_TYPES = frozenset(
    {ast.Constant}.union(
        *(
            base.__subclasses__()
            for base in (
                ast.expr_context,
                ast.operator,
                ast.boolop,
                ast.cmpop,
                ast.unaryop,
            )
        )
    )
)
_SCALAR_FIELDS = frozenset(
    {"ctx", "op", "id", "attr", "arg", "kind", "type_comment", "conversion", "is_async"}
)
_CHILD_FIELDS: dict[type, tuple[str, ...]] = {}


def _children(node: ast.AST, scope: _Scope) -> list[tuple[ast.AST, _Scope]]:
    kind = type(node)
    fields = _CHILD_FIELDS.get(kind)
    if fields is None:
        fields = _CHILD_FIELDS[kind] = tuple(
            f for f in kind._fields if f not in _SCALAR_FIELDS
        )
    visits = []
    for field in fields:
        value = getattr(node, field, None)
        if type(value) is list:
            for item in value:
                if isinstance(item, ast.AST) and type(item) not in _LEAF_TYPES:
                    visits.append((item, scope))
        elif isinstance(value, ast.AST) and type(value) not in _LEAF_TYPES:
            visits.append((value, scope))
    return visits


def _meaning(expr: ast.expr | None, scope: _Scope, depth: int = 0) -> tuple | None:
    """What an expression refers to: an importer, importlib, a package object or a def."""
    if depth > _MAX_ALIAS_DEPTH:
        return None
    if isinstance(expr, ast.Name):
        owner = scope.owner(expr.id)
        if owner is None:
            return ("importer", "__import__") if expr.id == "__import__" else None
        meanings = {_value_meaning(v, depth) for v in owner.bindings[expr.id]}
        return meanings.pop() if len(meanings) == 1 else None
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        base = _meaning(expr.value, scope, depth + 1)
        if base == _IMPORTLIB and expr.attr == "import_module":
            return ("importer", "import_module")
        if base and base[0] == "object":
            return ("object", f"{base[1]}.{expr.attr}")
    return None


def _value_meaning(value: tuple, depth: int) -> tuple | None:
    if value[0] == "expr":
        return _meaning(value[1], value[2], depth + 1)
    return None if value == _OTHER else value


def _relative_literal(module: str, anchor: ast.AST | None, pkg: str) -> str | None:
    """Resolve ``import_module(".x", package)`` when ``package`` is this package."""
    this_package = (isinstance(anchor, ast.Name) and anchor.id == "__package__") or (
        isinstance(anchor, ast.Constant) and anchor.value == pkg
    )
    if not (module.startswith(".") and this_package):
        return None
    parent = pkg.partition(".")[2]
    level = len(module) - len(module.lstrip("."))
    parts = parent.split(".") if parent else []
    keep = len(parts) + 1 - level
    if keep < 0:
        return None
    return ".".join([*parts[:keep], module[level:]]).strip(".")


def _literal_edge(kind: str, module: str, node: ast.Call, pkg: str) -> str:
    root = pkg.partition(".")[0]
    if module.startswith(root + "."):
        return module[len(root) + 1 :]
    if kind != "import_module":
        return ""
    return _relative_literal(module, _call_arg(node, 1, "package"), pkg) or ""


def _call_edge(node: ast.Call, scope: _Scope, pkg: str) -> str:
    """The edge or marker one call contributes, or "" for none."""
    meaning = _meaning(node.func, scope)
    if meaning is None:
        return ""
    module = _module_arg(node)
    if meaning[0] == "importer":
        if module is not None:
            return _literal_edge(meaning[1], module, node, pkg)
        return _wrapper_mark(scope)
    if module is None or not _MODULE_LITERAL.fullmatch(module):
        return ""
    origin = f".{meaning[1]}" if meaning[0] == "def" else meaning[1]
    return f"{_CALL_MARK}{origin}|{module}"


def _wrapper_mark(scope: _Scope) -> str:
    """Mark the module-level function whose body imports a caller-named module."""
    function = scope.function
    if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return ""
    while scope.parent is not None and scope.parent.function is function:
        scope = scope.parent
    defined_at = scope.parent
    return (
        _WRAPPER_MARK + function.name
        if defined_at and defined_at.parent is None
        else ""
    )


def _dynamic_package_imports(body: list[ast.stmt], pkg: str) -> set[str]:
    """Count literal dynamic imports as edges, as their statements would be.

    A dynamic import still creates the dependency. Leaving it out would let a
    cycle hide behind ``import_module("pkg.x")`` or a helper that wraps it.
    Names resolve lexically, so a parameter or a rebinding shadows an importer.
    """
    scan = _ScopeScan(body, pkg)
    edges = {_call_edge(node, scope, pkg) for node, scope in scan.calls}
    edges.discard("")
    return edges


def _graph_with_wrapper_calls(
    parsed: dict[str, frozenset[str]], modules: dict[str, Path], root: Path
) -> dict[str, set[str]]:
    """Resolve parsed edges, counting a literal call to a package import wrapper.

    A call counts only when its name is bound to that wrapper's own definition,
    so an unrelated function with the same name imports nothing. A module with
    no importer of its own is scanned only if it may call a known wrapper.
    """
    wrappers = {
        f"{name}.{edge.removeprefix(_WRAPPER_MARK)}"
        for name, edges in parsed.items()
        for edge in edges
        if edge.startswith(_WRAPPER_MARK)
    }
    graph: dict[str, set[str]] = {}
    for name, edges in parsed.items():
        if any(edge.removeprefix(_MAYBE_MARK) in wrappers for edge in edges):
            edges = edges | _rescan(modules[name], root)
        plain = {edge for edge in edges if not edge.startswith("@")}
        for edge in edges:
            origin, _, module = edge.removeprefix(_CALL_MARK).partition("|")
            origin = name + origin if origin.startswith(".") else origin
            if edge.startswith(_CALL_MARK) and origin in wrappers:
                plain.add(module.removeprefix(root.name + ".").lstrip("."))
        graph[name] = _resolved_edges(plain, modules, name)
    return graph


def _rescan(path: Path, root: Path) -> set[str]:
    package = ".".join((root.name, *path.parent.relative_to(root).parts))
    tree = ast.parse(path.read_bytes().decode("utf-8-sig"), filename=str(path))
    return _dynamic_package_imports(_import_time_body(tree), package)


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
    from .worker_budget import fast_python_file_stats

    _load_import_disk_cache()
    root = Path(package_root).resolve()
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
        package = ".".join((root.name, *path.parent.relative_to(root).parts))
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
    graph = _graph_with_wrapper_calls(parsed, modules, root)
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
    return drops
