"""Pin Code Factory's own size guard while allowing installed CLI usage."""

from __future__ import annotations

import ast
import hashlib
import json
import os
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
    root, _, parent = pkg.partition(".")
    if isinstance(node, ast.Import):
        return {
            a.name[len(root) + 1 :] for a in node.names if a.name.startswith(root + ".")
        }
    module = node.module or ""
    if node.level:
        parts = parent.split(".") if parent else []
        keep = len(parts) + 1 - node.level
        if keep < 0:
            return set()
        base = ".".join(parts[:keep] + ([module] if module else []))
    elif module == root or module.startswith(root + "."):
        base = module[len(root) + 1 :]
    else:
        return set()
    names = {f"{base}.{a.name}" if base else a.name for a in node.names}
    if base and module:
        names.add(base)
    return names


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
_DISK_CACHE_SCHEMA = f"cf.arch-imports.v3.py{sys.version_info[0]}.{sys.version_info[1]}"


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
    local_count = 0
    pending = [(tree.body, False)]
    while pending:
        statements, local = pending.pop()
        for node in statements:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                edges.update(_package_imports(node, pkg))
                local_count += int(local)
                continue
            # Only suites contain import statements. Avoid rewalking expressions
            # and counting an inner function's imports again for each ancestor.
            nested = local or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            for field in ("body", "orelse", "finalbody", "handlers", "cases"):
                suite = getattr(node, field, None)
                if suite:
                    pending.append((suite, nested))
    return frozenset(edges), local_count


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
    graph: dict[str, set[str]] = {}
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
        graph[name] = _resolved_edges(edges, modules, name)
        local_imports += locals_n
    _flush_import_disk_cache()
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
