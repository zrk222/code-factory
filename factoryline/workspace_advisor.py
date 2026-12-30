"""Bounded, local-only workspace shape and remote-preflight advice.

This module deliberately observes filesystem facts only.  It does not query an
IDE, alter heap settings, invalidate caches, toggle inspections, connect to a
remote host, or infer that a workspace is slow.  Those boundaries make the
result safe to invoke from an IDE action or a read-only MCP tool.
"""

from __future__ import annotations

import tokenize
import re
import io
import ast
from hashlib import sha256
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
import platform as platform_module
from typing import Any, Mapping
from collections import Counter
import stat
from .protocol import POLYGLOT_SUFFIXES
from .runtime_audit_common import _linked_entry
from . import compat_sha as _sha
from . import CodedError, fast_ast_nodes
from .proof_reuse import (
    safe_edit_shapes,
    _context_digests as _context_digests,
    stale_contexts,
)


WORKSPACE_ADVISOR_SCHEMA = "factory.workspace_advisor.v1"
WORKSPACE_ADVISOR_MARKER = "WORKSPACE_ADVISOR_LOCAL_READ_ONLY"
MAX_FILES = 20_000
MAX_LARGE_FILES = 20
MAX_TOP_LEVEL_DIRECTORIES = 20
_SKIP_DIRECTORY_NAMES = {".git"}
_GENERATED_DIRECTORY_NAMES = set(".next .nuxt build coverage dist out target".split())
_DEPENDENCY_DIRECTORY_NAMES = set(".gradle .m2 .venv node_modules vendor venv".split())
_IDE_DIRECTORY_NAMES = {".idea", ".fleet"}
_MANIFESTS = {
    "pyproject.toml": "python",
    "package.json": "node",
    "build.gradle": "gradle",
    "build.gradle.kts": "gradle",
    "settings.gradle": "gradle",
    "settings.gradle.kts": "gradle",
    "pom.xml": "maven",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "*.sln": "dotnet",
}


def _manifest_paths(root: Path) -> list[str]:
    names = set(
        (
            "build.gradle build.gradle.kts cargo.lock cargo.toml "
            "composer.json composer.lock gemfile.lock go.mod go.sum "
            "package-lock.json package.json pipfile.lock pnpm-lock.yaml "
            "poetry.lock pom.xml pyproject.toml requirements.lock uv.lock "
            "yarn.lock"
        ).split()
    )
    ignored = {".git", ".factory", ".venv", "venv", "node_modules", "dist", "build"}
    found: list[str] = []
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in ignored and not (Path(directory) / name).is_symlink()
        )
        for name in sorted(filenames):
            key = name.lower()
            if key in names or (
                key.startswith("requirements") and key.endswith(".txt")
            ):
                path = Path(directory) / name
                if not path.is_symlink():
                    found.append(path.relative_to(root).as_posix())
    return sorted(found)


class WorkspaceAdvisorError(CodedError):
    """A stable refusal from the local workspace advisor."""


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _path_classification(raw_path: str, system: str, environ: Mapping[str, str]) -> str:
    """Classify only the path/runtime relationship, never probe a remote host."""
    normalized = raw_path.replace("/", "\\").lower()
    if normalized.startswith("\\\\wsl$\\") or normalized.startswith(
        "\\\\wsl.localhost\\"
    ):
        return "wsl_unc"
    if normalized.startswith("\\\\"):
        return "windows_unc"
    if system.lower() == "linux" and (
        "WSL_DISTRO_NAME" in environ
        or "microsoft" in environ.get("WSL_INTEROP", "").lower()
    ):
        return "linux_wsl"
    if system.lower() == "windows":
        return "windows_local"
    if system.lower() in {"linux", "darwin"}:
        return "local_posix"
    return "unknown"


def _top_level(relative: Path) -> str:
    return relative.parts[0] if relative.parts else "."


def _category_for_top_level(name: str) -> str:
    lowered = name.lower()
    if lowered in _GENERATED_DIRECTORY_NAMES:
        return "generated"
    if lowered in _DEPENDENCY_DIRECTORY_NAMES:
        return "dependencies"
    if lowered in _IDE_DIRECTORY_NAMES:
        return "ide_metadata"
    return "project"


def _manifest_signals(root: Path) -> list[str]:
    signals: set[str] = set()
    for name, ecosystem in _MANIFESTS.items():
        if name.startswith("*."):
            if any(root.glob(name)):
                signals.add(ecosystem)
        elif (root / name).is_file():
            signals.add(ecosystem)
    return sorted(signals)


def _recommendations(
    *,
    file_count: int,
    scan_limited: bool,
    managed_directory_summary: list[dict[str, object]],
    path_classification: str,
) -> list[dict[str, object]]:
    recommendations: list[dict[str, object]] = []
    generated = [
        item
        for item in managed_directory_summary
        if item["category"] == "generated" and int(item["bytes"]) > 0
    ]
    dependencies = [
        item
        for item in managed_directory_summary
        if item["category"] == "dependencies" and int(item["bytes"]) > 0
    ]
    if generated:
        recommendations.append(
            {
                "id": "review_generated_directories",
                "priority": "high",
                "state": "review",
                "evidence": [item["path"] for item in generated],
                "action": "Review these generated output directories in the IDE's project-exclusion settings before changing anything.",
                "boundary": "FactoryLine will not alter indexing, inspections, project files, or IDE settings.",
            }
        )
    if dependencies:
        recommendations.append(
            {
                "id": "review_dependency_directory_visibility",
                "priority": "medium",
                "state": "review",
                "evidence": [item["path"] for item in dependencies],
                "action": "Confirm dependency directories are managed by the project model and are not duplicated as ordinary source roots.",
                "boundary": "FactoryLine does not disable plugins or change dependency/index settings.",
            }
        )
    if file_count >= 5_000 or scan_limited:
        recommendations.append(
            {
                "id": "evaluate_shared_indexes",
                "priority": "medium",
                "state": "evaluate",
                "evidence": [
                    f"files_scanned={file_count}",
                    f"scan_limited={str(scan_limited).lower()}",
                ],
                "action": "For a team workspace, evaluate JetBrains Shared Indexes with the JetBrains-supported setup for your IDE and build system.",
                "boundary": "This is a manual evaluation path; FactoryLine does not generate, download, or configure shared indexes.",
            }
        )
    if path_classification in {"wsl_unc", "linux_wsl", "windows_unc"}:
        recommendations.append(
            {
                "id": "remote_path_preflight",
                "priority": "high" if path_classification == "wsl_unc" else "medium",
                "state": "review",
                "evidence": [f"workspace_path_classification={path_classification}"],
                "action": "Verify that the IDE, runtime, build tools, and container/WSL path mappings use the same workspace boundary before a remote run.",
                "boundary": "FactoryLine does not connect to WSL, Gateway, Docker, SSH, or remote development hosts.",
            }
        )
    if not recommendations:
        recommendations.append(
            {
                "id": "no_high_signal_advice",
                "priority": "info",
                "state": "observed",
                "evidence": [
                    "No generated/dependency directory or remote-path heuristic crossed the advisor threshold."
                ],
                "action": "Use the measured workspace shape as a starting point if you investigate an IDE performance report.",
                "boundary": "This result is not an IDE freeze, heap, GC, or indexing diagnosis.",
            }
        )
    return recommendations


@dataclass
class _ScanState:
    scanned_files: int = 0
    scanned_bytes: int = 0
    unreadable_entries: int = 0
    skipped_symlinks: int = 0
    top_level: dict[str, dict[str, object]] = field(default_factory=dict)
    managed_directories: dict[str, dict[str, object]] = field(default_factory=dict)
    large_files: list[tuple[int, str]] = field(default_factory=list)


def _safe_directories(
    current: Path, directory_names: list[str], state: _ScanState
) -> list[str]:
    safe_directories: list[str] = []
    for directory_name in sorted(directory_names):
        if directory_name in _SKIP_DIRECTORY_NAMES:
            continue
        try:
            is_symlink = (current / directory_name).is_symlink()
        except OSError:
            state.unreadable_entries += 1
            continue
        if is_symlink:
            state.skipped_symlinks += 1
            continue
        safe_directories.append(directory_name)
    return safe_directories


def _update_directory_summary(
    summary: dict[str, dict[str, object]],
    path: str,
    category: str,
    size: int,
) -> None:
    item = summary.setdefault(
        path, {"path": path, "category": category, "files": 0, "bytes": 0}
    )
    item["files"] = int(item["files"]) + 1
    item["bytes"] = int(item["bytes"]) + size


def _managed_ancestor(relative: Path) -> tuple[str, str] | None:
    for index, segment in enumerate(relative.parts[:-1]):
        category = _category_for_top_level(segment)
        if category in {"generated", "dependencies", "ide_metadata"}:
            return Path(*relative.parts[: index + 1]).as_posix(), category
    return None


def _observe_file(candidate: Path, workspace: Path, state: _ScanState) -> None:
    try:
        if candidate.is_symlink():
            state.skipped_symlinks += 1
            return
        stat = candidate.stat()
        if not candidate.is_file():
            return
    except OSError:
        state.unreadable_entries += 1
        return
    relative = candidate.relative_to(workspace)
    top_level = _top_level(relative)
    _update_directory_summary(
        state.top_level,
        top_level,
        _category_for_top_level(top_level),
        stat.st_size,
    )
    managed = _managed_ancestor(relative)
    if managed is not None:
        _update_directory_summary(state.managed_directories, *managed, stat.st_size)
    state.scanned_files += 1
    state.scanned_bytes += stat.st_size
    state.large_files.append((stat.st_size, relative.as_posix()))


def _scan_workspace(workspace: Path, max_files: int) -> tuple[_ScanState, bool]:
    state = _ScanState()
    for current_root, directory_names, file_names in os.walk(
        workspace,
        topdown=True,
        followlinks=False,
        onerror=lambda _error: None,
    ):
        directory_names[:] = _safe_directories(
            Path(current_root), directory_names, state
        )
        for file_name in sorted(file_names):
            if state.scanned_files >= max_files:
                return state, True
            _observe_file(Path(current_root) / file_name, workspace, state)
    return state, state.scanned_files >= max_files


def inspect_workspace(
    root: Path | str,
    *,
    platform_name: str | None = None,
    environ: Mapping[str, str] | None = None,
    max_files: int = MAX_FILES,
) -> dict[str, object]:
    """Return deterministic, bounded local facts without writing to the workspace."""
    if max_files < 1:
        raise WorkspaceAdvisorError(
            "WORKSPACE_ADVISOR_LIMIT_INVALID", "max_files must be positive"
        )
    workspace = Path(root).resolve()
    if not workspace.is_dir():
        raise WorkspaceAdvisorError(
            "WORKSPACE_ROOT_INVALID", "workspace root must be an existing directory"
        )
    runtime_platform = platform_name or platform_module.system()
    environment = dict(environ) if environ is not None else dict(os.environ)
    path_classification = _path_classification(
        str(workspace), runtime_platform, environment
    )
    state, scan_limited = _scan_workspace(workspace, max_files)
    directories = sorted(
        state.top_level.values(),
        key=lambda item: (-int(item["bytes"]), str(item["path"])),
    )[:MAX_TOP_LEVEL_DIRECTORIES]
    managed_summary = sorted(
        state.managed_directories.values(),
        key=lambda item: (-int(item["bytes"]), str(item["path"])),
    )[:MAX_TOP_LEVEL_DIRECTORIES]
    large_files = sorted(state.large_files, key=lambda item: (-item[0], item[1]))[
        :MAX_LARGE_FILES
    ]
    payload: dict[str, object] = {
        "schema": WORKSPACE_ADVISOR_SCHEMA,
        "marker": WORKSPACE_ADVISOR_MARKER,
        "markers": [
            WORKSPACE_ADVISOR_MARKER,
            "WORKSPACE_ADVISOR_SCHEMA_BOUND",
            "WORKSPACE_ADVISOR_NO_WRITE_DEFAULT",
            "WORKSPACE_ADVISOR_SCAN_BOUNDED",
            "WORKSPACE_ADVISOR_FACTS_MEASURED",
            "WORKSPACE_ADVISOR_REVIEW_PATHS",
            "WORKSPACE_ADVISOR_ZERO_AUTHORITY",
            "WORKSPACE_ADVISOR_NO_IDE_MUTATION",
            "WORKSPACE_ADVISOR_NO_REMOTE_CONNECTION",
            "WORKSPACE_ADVISOR_NOT_PERFORMANCE_DIAGNOSIS",
        ],
        "authority": {
            "execution": False,
            "ide_settings": False,
            "cache_mutation": False,
            "indexing_mutation": False,
            "remote_connection": False,
            "credential": False,
            "publication": False,
            "deployment": False,
        },
        "workspace": {
            "name": workspace.name,
            "platform": runtime_platform.lower(),
            "path_classification": path_classification,
            "ecosystems": _manifest_signals(workspace),
        },
        "scan": {
            "max_files": max_files,
            "files_scanned": state.scanned_files,
            "bytes_scanned": state.scanned_bytes,
            "scan_limited": scan_limited,
            "unreadable_entries": state.unreadable_entries,
            "skipped_symlinks": state.skipped_symlinks,
            "git_directory_skipped": True,
        },
        "directory_summary": directories,
        "managed_directory_summary": managed_summary,
        "large_files": [{"path": path, "bytes": size} for size, path in large_files],
        "limitations": [
            "Filesystem shape is measured; CPU, heap, garbage collection, IDE freeze, and indexing timing are not measured.",
            "Remote/WSL state is classified from the local path and runtime only; no remote connection is attempted.",
            "Recommendations are manual review paths, not automatic remediation.",
        ],
    }
    payload["recommendations"] = _recommendations(
        file_count=state.scanned_files,
        scan_limited=scan_limited,
        managed_directory_summary=managed_summary,
        path_classification=path_classification,
    )
    digest_source = dict(payload)
    payload["advice_sha256"] = sha256(
        _canonical(digest_source).encode("utf-8")
    ).hexdigest()
    return payload


def _require_child(root: Path, candidate: Path | str) -> Path:
    resolved = Path(candidate).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise WorkspaceAdvisorError(
            "WORKSPACE_ADVISOR_OUTPUT_OUTSIDE_ROOT",
            "artifact directory must stay inside the workspace root",
        ) from exc
    return resolved


def _markdown(report: Mapping[str, object]) -> str:
    workspace = report["workspace"]
    scan = report["scan"]
    lines = [
        "# FactoryLine Workspace Load Advisor",
        "",
        "Measured local workspace shape and remote/WSL preflight. This is not an IDE performance diagnosis and changes no IDE settings.",
        "",
        "## Observed workspace",
        "",
        f"- Name: `{workspace['name']}`",
        f"- Path classification: `{workspace['path_classification']}`",
        f"- Files scanned: `{scan['files_scanned']}`",
        f"- Bytes scanned: `{scan['bytes_scanned']}`",
        f"- Scan limited: `{scan['scan_limited']}`",
        "",
        "## Manual review paths",
        "",
    ]
    for item in report["recommendations"]:
        lines.extend(
            [
                f"### {item['id']}",
                "",
                f"{item['action']}",
                "",
                f"Boundary: {item['boundary']}",
                "",
            ]
        )
    lines.extend(["## Boundaries", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def _mermaid(report: Mapping[str, object]) -> str:
    workspace = report["workspace"]
    lines = [
        "flowchart LR",
        f'  workspace["{workspace["name"]}: {workspace["path_classification"]}"]',
    ]
    for index, item in enumerate(report["recommendations"], start=1):
        node = f"review{index}"
        lines.append(f'  {node}["{item["id"]}: {item["state"]}"]')
        lines.append(f"  workspace --> {node}")
    lines.append('  boundary["Manual review only; no IDE or remote mutation"]')
    for index, _item in enumerate(report["recommendations"], start=1):
        lines.append(f"  review{index} --> boundary")
    return "\n".join(lines) + "\n"


def write_workspace_advisor_artifacts(
    report: Mapping[str, object],
    root: Path | str,
    out_dir: Path | str,
) -> dict[str, str]:
    """Write explicit local artifacts only after the caller chooses an output directory."""
    workspace = Path(root).resolve()
    if report.get("schema") != WORKSPACE_ADVISOR_SCHEMA:
        raise WorkspaceAdvisorError(
            "WORKSPACE_ADVISOR_REPORT_INVALID", "report has an unexpected schema"
        )
    target = _require_child(workspace, out_dir)
    target.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": target / "workspace-advisor.json",
        "markdown": target / "workspace-advisor.md",
        "mermaid": target / "workspace-advisor.mmd",
    }
    paths["json"].write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    paths["markdown"].write_text(_markdown(report), encoding="utf-8")
    paths["mermaid"].write_text(_mermaid(report), encoding="utf-8")
    return {
        name: path.relative_to(workspace).as_posix() for name, path in paths.items()
    }


_INVENTORY_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".factory",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        "__pycache__",
    }
)


def _inventory_policy_entry(path, relative):
    try:
        info = path.lstat()
    except OSError as exc:
        return {"path": relative, "reason_code": _inventory_failure(exc)}
    if _linked_entry(info):
        return {"path": relative, "reason_code": "linked"}
    if not stat.S_ISREG(info.st_mode):
        return {"path": relative, "reason_code": "nonregular"}
    return {"path": relative, "bytes": info.st_size}


def _inventory_failure(exc):
    if isinstance(exc, PermissionError):
        return "permission"
    return "missing" if isinstance(exc, FileNotFoundError) else "read_error"


def _inventory_dirs(base, workspace, dirs, policy):
    selected = []
    for name in sorted(dirs):
        path = base / name
        code = "excluded" if name in _INVENTORY_IGNORED_DIRS else None
        if not code:
            try:
                if not _linked_entry(path.lstat()):
                    selected.append(name)
                    continue
                code = "linked"
            except OSError as exc:
                code = _inventory_failure(exc)
        if policy is not None and name not in {".factory", ".git"}:
            policy.append(
                {
                    "path": path.relative_to(workspace).as_posix(),
                    "reason_code": code,
                    "directory": True,
                }
            )
    return selected


def _workspace_inventory(
    workspace: Path, *, limit: int = 10_000, policy=None, supporting_inputs=()
) -> dict[str, Any]:
    """Collect only relative file metadata for an immediate, safe assessment."""
    rows: list[dict[str, Any]] = []
    truncated = False

    def inaccessible(exc):
        if policy is not None:
            rel = Path(exc.filename or workspace).relative_to(workspace).as_posix()
            policy.append(
                {"path": rel, "reason_code": _inventory_failure(exc), "directory": True}
            )

    for directory, dirnames, filenames in os.walk(
        workspace, followlinks=False, onerror=inaccessible
    ):
        base = Path(directory)
        dirnames[:] = _inventory_dirs(base, workspace, dirnames, policy)
        for name in sorted(filenames):
            if base == workspace and name == ".git":
                continue
            path = base / name
            relative = path.relative_to(workspace).as_posix()
            if relative in supporting_inputs:
                continue
            entry = _inventory_policy_entry(path, relative)
            if policy is not None:
                policy.append(entry)
            rows.append({"path": entry["path"], "bytes": entry.get("bytes", 0)})
            if len(rows) >= limit:
                truncated = True
                break
        if truncated:
            break
    suffixes = {"python": (".py",), **POLYGLOT_SUFFIXES, "docs": (".md", ".rst")}
    totals = Counter(
        "." + row["path"].rpartition(".")[2].lower()
        for row in rows
        if "." in row["path"]
    )
    counts = {
        lang: sum(totals[ext] for ext in group) for lang, group in suffixes.items()
    }
    return {
        "state": "ASSESSED" if rows else "INCOMPLETE",
        "files_discovered": len(rows),
        "files_truncated": truncated,
        "file_types": counts,
        "inventory_sha256": _sha(rows),
        "scope": "relative file names and byte sizes only; source contents were not read",
    }


def _comment_append(data, old, new):
    """Prove the old source is intact and no executable or type syntax changed."""
    size = old["bytes"]
    if not data or not 0 < len(data) - size <= 4096 or len(data) > 262144:
        return False
    prefix = data[:size]
    if (
        not prefix.endswith(b"\n")
        or sha256(prefix).hexdigest() != old["sha256"]
        or sha256(data).hexdigest() != new["sha256"]
        or not re.fullmatch(
            rb"(?:[ \t]*(?:#[ \t]+[a-zA-Z0-9 _-]+)?\r?\n)+", data[size:]
        )
    ):
        return False

    def syntax(source):
        return ast.dump(ast.parse(source, type_comments=True), include_attributes=True)

    try:
        return syntax(prefix) == syntax(data)
    except (SyntaxError, ValueError, RecursionError, LookupError):
        return False


def _unretained_source(root, relative):
    """Use the scanner's bounded reader when the workspace exceeds retention."""
    from .review_audits import _security_source_bytes

    try:
        return _security_source_bytes(root, relative)
    except (OSError, ValueError):
        return None


def _only_comment_appends(previous, prescan):
    if not prescan:
        return False
    root, _, (contents, current, _, safe), _ = prescan
    if not safe or len(previous) != len(current):
        return False
    changed = False
    for old, new in zip(previous, current, strict=True):
        if old["path"] != new["path"]:
            return False
        if old != new:
            path = new["path"]
            data = (
                contents.get(root / path)
                if contents
                else _unretained_source(root, path)
            )
            if not _comment_append(data, old, new):
                return False
            changed = True
    return changed


def _comment_projection(before, after, data, prior, *, comment_only=True):
    """AST identity preserves SQL facts only while raw driver signals also match."""
    from .intent_quality import _DB_SIGNALS

    region = data[before["bytes"] :] if comment_only else data
    if any(signal in region for signal in _DB_SIGNALS):
        return None
    graph = dict(prior)
    if graph.pop("graph_digest") != _sha(graph):
        return None
    manifest = [dict(row) for row in graph["source_manifest"]]
    for row in manifest:
        if row["path"] == before["path"]:
            if row["sha256"] != before["sha256"] or row["size"] != before["bytes"]:
                return None
            row.update(sha256=after["sha256"], size=after["bytes"])
    graph["source_manifest"] = manifest
    graph["graph_digest"] = _sha(graph)
    return graph


def _parse_utf8_tree(data):
    try:
        data.decode("utf-8")
        return ast.parse(data)
    except (SyntaxError, ValueError, RecursionError, LookupError):
        return None


def _inert_single_edit(saved, inputs, shapes):
    """Validate a single clean-file comment append or unshadowed print-literal edit."""
    root, _, (contents, sources, _, safe), _ = inputs
    if not safe or len(saved["sources"]) != len(sources):
        return None
    edits = [(a, b) for a, b in zip(saved["sources"], sources, strict=True) if a != b]
    if len(edits) != 1:
        return None
    old, new = edits[0]
    rel = new["path"]
    if old["path"] != rel or any(f["path"] == rel for f in saved["findings"]):
        return None
    data = contents.get(root / rel) if contents else _unretained_source(root, rel)
    if data is None or sha256(data).hexdigest() != new["sha256"]:
        return None
    comment_only = _comment_append(data, old, new)
    if (tree := _parse_utf8_tree(data)) is None:
        return None
    path = root / rel
    new_shapes = _return_shapes(root, {path: data}, {path: tree}) if shapes else {}
    prior = (shapes or {}).get(rel)
    # A single-file refresh cannot establish that other files leave print intact.
    if comment_only and rel in new_shapes:
        if not (
            isinstance(prior, (list, tuple))
            and len(prior) == len(new_shapes[rel])
            and type(prior[1]) is str
            and re.fullmatch("[0-9a-f]{64}", prior[1])
        ):
            new_shapes[rel] = (new_shapes[rel][0], None, *new_shapes[rel][2:])
    elif not comment_only and _shape_match_kind(prior, new_shapes.get(rel)) != "prt":
        return None
    return root, sources, old, new, rel, data, tree, comment_only, new_shapes


def _comment_observations(saved, inputs, shapes=None):
    """Reuse observations only for one proven inert append or print literal edit."""
    if not inputs or "selected_defect_policy" in saved:
        return None
    if saved.get("finding_conservation", {}).get("state") != "PASS":
        return None
    if (matched := _inert_single_edit(saved, inputs, shapes)) is None:
        return None
    root, sources, old, new, relative, data, tree, comment_only, new_shapes = matched
    from . import review_audits as audit
    from .audit_action_refs import _finish_security_scan_seal, _security_scan_hash

    path = root / relative
    source_text = data.decode("utf-8")
    tree._oracle_source_sha256 = new["sha256"]
    tree._oracle_source_lines = source_text.splitlines()
    if audit._security_scan_tree(root, path, tree, source_text=source_text):
        return None
    if not comment_only and audit.contracts.implementation_findings(
        relative, tree, data, {}
    ):
        return None
    if shapes and relative in shapes:
        shapes.pop(relative)
        shapes.update(new_shapes)
    db = _comment_projection(
        old, new, data, saved["database_context"], comment_only=comment_only
    )
    if db is None:
        return None
    report = dict(saved, sources=sources, database_context=db)
    if old["sha256"] in json.dumps(report):
        return None
    report["source_manifest_sha256"] = _security_scan_hash(
        {k: report[k] for k in ("sources", "oracle_context", "database_context")},
        ensure_ascii=False,
    )
    result = _finish_security_scan_seal(audit, report, {}, [], [])
    return result if result["finding_conservation"]["state"] == "PASS" else None


def _return_shapes(root, retained, snapshots):
    """Bind every byte except proven-inert return digits or plain print literals."""
    return safe_edit_shapes(root, retained, snapshots, reader=_unretained_source)


def _index_import_names(names, relative, reverse, pending):
    for name in names:
        for part in (name or "").split("."):
            if part in {"*", "importlib", "__import__", "runpy"}:
                pending.append(relative)
            elif part:
                reverse.setdefault(part.casefold(), set()).add(relative)


def _return_dependencies(tree, relative, reverse, pending, decorated):
    """Index possible module references and invalidate ambiguous imports."""
    for node in fast_ast_nodes(tree):
        if getattr(node, "decorator_list", None):
            decorated.add(relative)
        if isinstance(node, ast.ImportFrom) and node.level:
            # A relative import can resolve through any enclosing package initializer.
            pending.append(relative)
        elif isinstance(node, (ast.alias, ast.ImportFrom)):
            name = node.name if isinstance(node, ast.alias) else node.module
            _index_import_names((name,), relative, reverse, pending)
        elif isinstance(node, ast.Attribute):
            reverse.setdefault(node.attr.casefold(), set()).add(relative)
            if node.attr in {"__import__", "import_module", "modules", "load_module"}:
                pending.append(relative)
        elif isinstance(node, ast.Name) and node.id in {
            "__import__",
            "exec",
            "eval",
            "getattr",
            "globals",
            "locals",
            "vars",
        }:
            pending.append(relative)


def _shape_match_kind(old_shape, new_shape):
    """Match the same schema and only reuse complete fingerprints."""
    if type(old_shape) is str:
        return "ret" if old_shape and old_shape == new_shape else None
    if not all(isinstance(s, (list, tuple)) for s in (old_shape, new_shape)):
        return None
    if len(old_shape) != len(new_shape) or len(old_shape) not in (2, 3):
        return None
    for i, kind in ((1, "prt"), (0, "ret"), (2, "body")):
        if i < len(old_shape) and old_shape[i] == new_shape[i]:
            pattern = "[0-9a-f]{32}" if i == 2 else "[0-9a-f]{64}"
            if type(old_shape[i]) is str and re.fullmatch(pattern, old_shape[i]):
                return kind
    return None


def _return_peers(
    previous, shapes, prescan, sources, snapshots, old_ctx=None, new_ctx=None
):
    """Propagate changes to code and context through the same reverse import graph."""
    if not previous or not shapes or not prescan:
        return set()
    root, _, (_, current, _, safe), _ = prescan
    edits = [b["path"] for a, b in zip(sources, current, strict=True) if a != b]
    if not safe or len(edits) != 1:
        return set()
    changed = edits[0]
    kind = _shape_match_kind(previous.get(changed), shapes.get(changed))
    if not kind or any(snapshots.get(root / row["path"]) is None for row in current):
        return set()
    reverse, peers, pending, decorated = {}, set(), list(edits), set()
    for path, tree in snapshots.items():
        relative = path.relative_to(root).as_posix()
        peers.add(relative)
        _return_dependencies(tree, relative, reverse, pending, decorated)
    pending.extend(decorated)
    if kind == "body" or old_ctx is not None or new_ctx is not None:
        pending.extend(stale_contexts(peers, old_ctx, new_ctx))
    while pending:
        relative = pending.pop()
        if relative in peers:
            peers.remove(relative)
            path = Path(relative)
            key = path.parent.name if path.name == "__init__.py" else path.stem
            pending.extend(reverse.pop(key.casefold(), ()))
    return peers


def _local_python_reuse(saved, reused, matches_test, prescan, previous, old_ctx=None):
    """Reuse clean rows when project syntax is unchanged or the row stands alone."""
    flagged = {row["path"] for row in saved["findings"]}
    clean = {row["path"]: row for row in saved["sources"] if row["path"] not in flagged}
    equivalent = _only_comment_appends(saved["sources"], prescan)
    blocked = (ast.Import, ast.ImportFrom, ast.ClassDef, ast.Attribute, ast.Call)
    sources = saved["sources"]
    guarded = old_ctx is not None or any(
        isinstance(s, (list, tuple)) and len(s) == 3 for s in (previous or {}).values()
    )
    peers = set()

    def prepare(shapes, snapshots, new_ctx=None):
        nonlocal peers
        if not equivalent:
            args = previous, shapes, prescan, sources, snapshots
            peers = _return_peers(*args, old_ctx, new_ctx)
        return lookup

    def lookup(relative, data, tree, patterns):
        binding = clean.get(relative)
        if (
            not binding
            or getattr(tree, "_oracle_source_sha256", None) != binding["sha256"]
            or Path(relative).name == "conftest.py"
            or matches_test(relative, patterns["python_files"])
        ):
            return None
        # Outside the proven independent set, preserve the standalone rule.
        if relative not in peers:
            if guarded and not equivalent:
                return None
            if any(
                getattr(n, "decorator_list", None)
                or (not equivalent and isinstance(n, blocked))
                for n in ast.walk(tree)
            ):
                return None
        if data is None and prescan and not prescan[2][0]:
            data = _unretained_source(prescan[0], relative)
        if data is None or sha256(data).hexdigest() != binding["sha256"]:
            return None
        reused.append(relative)
        return binding, [], "audited"

    return prepare


def _find_enclosing_symbol(
    node: ast.AST, line: int, prefix: str
) -> tuple[int, int, str] | None:
    best: tuple[int, int, str] | None = None
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = getattr(child, "lineno", 0)
        end = getattr(child, "end_lineno", None) or start
        if not (start <= line <= end):
            continue
        full = f"{prefix}.{child.name}" if prefix else child.name
        candidate = (end - start, start, full)
        nested = _find_enclosing_symbol(child, line, full)
        winner = (
            nested if nested is not None and nested[0] <= candidate[0] else candidate
        )
        if best is None or winner[0] <= best[0]:
            best = winner
    return best


def _enclosing_python_symbol(
    source: str,
    line: int,
    tree_cache: dict[str, ast.AST | None] | None = None,
    path: str = "",
) -> str:
    """Return dotted enclosing class/function name covering 1-indexed ``line``."""
    if not source or line <= 0:
        return "<module>"
    tree: ast.AST | None
    if tree_cache is not None and path in tree_cache:
        tree = tree_cache[path]
    else:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            tree = None
        if tree_cache is not None:
            tree_cache[path] = tree
    if tree is None:
        return "<module>"
    best = _find_enclosing_symbol(tree, line, "")
    return best[2] if best is not None else "<module>"


def _normalized_code_span(
    source: str, line: int, end_line: int, *, is_python: bool
) -> str:
    """Extract lines ``line..end_line`` with comments and layout whitespace removed."""
    lines = source.splitlines()
    if not lines or line <= 0:
        return ""
    start_idx = max(0, min(line - 1, len(lines) - 1))
    end_idx = max(start_idx, min(max(end_line, line) - 1, len(lines) - 1))
    snippet = "\n".join(lines[start_idx : end_idx + 1])
    if is_python:
        ignored = {
            tokenize.COMMENT,
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENCODING,
            tokenize.ENDMARKER,
        }
        try:
            tokens = [
                tok.string
                for tok in tokenize.generate_tokens(io.StringIO(snippet).readline)
                if tok.type not in ignored and tok.string
            ]
            if tokens:
                return " ".join(tokens)
        except (tokenize.TokenError, IndentationError):
            pass
    cleaned = re.sub(r"(?:#|//).*$", "", snippet, flags=re.M)
    return " ".join(cleaned.split())
