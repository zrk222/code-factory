"""Bounded receipt indexing, retention planning, and audit trace verification."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import os
import json
import re
from pathlib import Path, PurePosixPath
from collections import OrderedDict
from functools import partial
from itertools import chain
from threading import RLock
from typing import Any, Iterable

from .factory_core.contracts import (
    _audit_mutants as _audit_mutants,
    auto_audit_status as auto_audit_status,
)
from . import canonical_json_bytes as _canonical
from . import sha256_hex as _digest
import ast


SCHEMA = "factory.receipt-index.v1"
DEFAULT_HOT_DAYS = 30
DEFAULT_MAX_FILES = 2000
_INDEX_RELATIVE = Path(".factory") / "ops" / "receipt-index.json"
_PATH_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_PATH_CACHE_LOCK = RLock()
_PATH_CACHE_ROOTS = 16

TRACE_SCHEMA = "factory.audit-trace.v1"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_LANE_STATES = frozenset({"PASS", "FAIL", "NOT_RUN", "INCOMPLETE", "UNBOUND"})
_MAX_PATHS = 20
_MAX_STEP_PATHS = 20
_MAX_STEPS = 40
_TRACE_INPUT = re.compile(r"^sha256:[0-9a-f]{64}$")
_TRACE_TOKEN = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")


ASSEMBLY_FLAGS = ("--root", ".", "--summary-json", "--handoff-id")


def assembly_input_id(root: Path, feature: object) -> str | None:
    """Bind IDE arguments to this checkout and spec without disclosing either."""
    if not isinstance(feature, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", feature
    ):
        raise ValueError("Expected an explicit Assembly feature ID")
    spec = root / "specs" / f"{feature}.md"
    try:
        if spec.resolve() != spec or not spec.is_file():
            return None
        digest = hashlib.sha256(os.fsencode(os.path.normcase(spec)) + b"\0")
        with spec.open("rb") as source:
            for chunk in iter(lambda: source.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, RuntimeError):
        return None


def _assembly_retry_args(args):
    return (
        isinstance(args, tuple)
        and len(args) >= 7
        and args[0] == "continue"
        and args[2:6] == ASSEMBLY_FLAGS
        and args[7:] in ((), ("--dry-run",))
    )


def assembly_scope(target):
    """Link valid feature retries without using a previous spec as authorization."""
    if not isinstance(target, tuple) or len(target) != 2:
        return None
    root, args = target
    if not _assembly_retry_args(args):
        return None
    try:
        if args[6] and assembly_input_id(Path(root), args[1]) == args[6]:
            key = b"\0".join(map(os.fsencode, (root, *args[:2], *args[7:])))
            return hashlib.sha256(key).hexdigest()
    except ValueError:
        pass
    return None


def _mutation_identity(activation, proof):
    subject = activation["subject"]
    mutation = subject["mutation"]
    fields = ("test", "function", "mutation")
    if not any(
        row.get("receipt_sha256") == proof["receipt_sha256"]
        and row.get("outcome")
        == ("caught" if proof["marker"] == "E2E_PROOF_PASS" else "hollow")
        and all(row.get(key) == subject[key] for key in fields)
        for row in activation["tried"]
        if isinstance(row, dict)
    ):
        raise ValueError("First Proof trial does not match the selected result")
    if (
        type(mutation["line"]) is not int
        or mutation["line"] < 1
        or mutation["original"] == mutation["broken"]
        or not all(
            isinstance(s, str) and s
            for s in (
                subject["test"],
                subject["function"],
                mutation["original"],
                mutation["broken"],
            )
        )
    ):
        raise ValueError("A real test, function and mutation are required")
    return _digest(_canonical({key: subject[key] for key in fields})), mutation[
        "original"
    ]


def _mutation_operator(original):
    try:
        node = ast.parse(original).body[0]
    except (SyntaxError, ValueError, IndexError, RecursionError):
        return "other"
    expr = node.value if isinstance(node, ast.Expr) else node
    return {
        ast.Compare: "comparison",
        ast.BoolOp: "boolean",
        ast.Return: "return_value",
    }.get(type(expr), "other")


def _selected_mutation(activation, proof):
    try:
        trial, original = _mutation_identity(activation, proof)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("Incomplete First Proof trial") from exc
    verdict = "CAUGHT" if proof["marker"] == "E2E_PROOF_PASS" else "SURVIVED"
    return (trial, proof["receipt_sha256"], verdict), original


def _mutation_badge(caught, total, pin):
    # Truncate instead of rounding a near miss up to 100%.
    label = f"{caught}/{total} · {100 * caught // total}%"
    colour = "#087354" if caught == total else "#92400e"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="316" height="24" role="img" aria-label="Selected breaks caught {label}">
<title>Selected breaks caught {label} · SHA-256 {pin}</title>
<rect width="316" height="24" rx="5" fill="#17243b"/><rect x="170" width="146" height="24" rx="5" fill="{colour}"/>
<g font-family="Verdana,sans-serif" font-size="12" fill="white" text-anchor="middle"><text x="85" y="16">Selected breaks caught</text><text x="243" y="16">{label}</text></g></svg>""".encode()


def _register_public_set(root, out, pin, raw, summary):
    from tempfile import TemporaryDirectory
    from .repo_coordination import workspace_path_without_links

    folder = workspace_path_without_links(root, Path(out) / pin, missing=True)
    page = (
        Path(__file__).with_name("mutation_registry.html").read_text(encoding="utf-8")
    )
    sdk = Path(__file__).with_name("mutation_proof.mjs").read_text(encoding="utf-8")
    page = (
        page.replace("__PROOF_SDK__", sdk)
        .replace("__PROOF_PIN__", pin)
        .replace("__PROOF_BYTES__", raw.decode("ascii"))
        .encode("utf-8")
    )
    files = {
        "index.html": page,
        "receipt.json": raw,
        "badge.svg": _mutation_badge(**summary, pin=pin),
    }
    if folder.exists():
        for name, data in files.items():
            existing = workspace_path_without_links(root, folder / name)
            if (
                not existing.is_file()
                or existing.stat().st_size != len(data)
                or existing.read_bytes() != data
            ):
                raise ValueError(
                    "Existing registry files differ. Use a fresh output directory."
                )
    else:
        folder.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=folder.parent) as temp:
            for name, data in files.items():
                (Path(temp) / name).write_bytes(data)
            Path(temp).rename(folder)
    return {name: str(folder / name) for name in files}


def export_mutations(root, sources, out, *, read_pair, learn=False):
    """Export only selected, fully linked trials. Never silently drop a failed input."""
    from .proof_delta_telemetry import (
        build_learning_summary,
        emit_mutations,
        verify_mutations,
    )

    if not 1 <= len(sources) <= 1000:
        raise ValueError("Select 1 to 1000 proof pairs")
    entries, operators = [], {}
    for source in sources:
        entry, original = _selected_mutation(*read_pair(root, source))
        entries.append(entry)
        if learn:
            operators[entry[0]] = _mutation_operator(original)
    raw = emit_mutations(entries)
    pin = _digest(raw)
    summary = verify_mutations(raw, pin)
    result = {
        **summary,
        "sha256": pin,
        "scope": "selected_first_proof_pairs",
        "release_approval": False,
    }
    if learn:
        result["learning"] = build_learning_summary(
            entries, consent=True, operator_types=operators
        )
    result["paths"] = _register_public_set(root, out, pin, raw, summary)
    return result


def _sha_bytes(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 64), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _payload_digest(payload: dict[str, Any]) -> str:
    body = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def _directory_snapshot(
    root: Path,
    *,
    max_directories: int = 20000,
    under_prefixes: tuple[str, ...] | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Capture directory mtimes so cached receipt paths detect additions and removals."""
    workspace = Path(root).resolve()
    rows: list[dict[str, Any]] = []
    truncated = False
    relatives = under_prefixes or ("receipts", ".factory", "traces")
    for relative in relatives:
        base = workspace / relative
        directories = _watched_directories(workspace, base)
        for directory in directories:
            if directory.is_symlink():
                continue
            try:
                stat = directory.stat()
                name = directory.relative_to(workspace).as_posix()
            except OSError:
                continue
            rows.append({"path": name, "mtime_ns": int(stat.st_mtime_ns)})
            if len(rows) >= max_directories:
                truncated = True
                break
        if truncated:
            break
    rows.sort(key=lambda item: item["path"])
    return rows, truncated


def _watched_directories(workspace: Path, base: Path):
    if base.is_dir():
        return chain((base,), (item for item in base.rglob("*") if item.is_dir()))
    parent = base.parent
    while parent != workspace and not parent.is_dir():
        parent = parent.parent
    return (parent,)


def _candidate_file(path: Path, workspace: Path, exclusions: set[str], suffixes):
    if path.is_symlink() or not path.is_file():
        return False
    if path.suffix.lower() not in {".json", ".jsonl"}:
        return False
    if suffixes is not None and path.suffix.lower() not in suffixes:
        return False
    if path.name == "receipt-index.json":
        return False
    return path.relative_to(workspace).as_posix() not in exclusions


def _candidate_paths(
    root: Path,
    *,
    max_scan_files: int,
    exclude_paths: set[str] | None = None,
    under_prefixes: tuple[str, ...] | None = None,
    suffixes: set[str] | None = None,
) -> tuple[list[Path], bool]:
    workspace = Path(root).resolve()
    exclusions = exclude_paths or set()
    paths: list[Path] = []
    truncated = False
    directories = (
        [workspace / relative for relative in under_prefixes]
        if under_prefixes is not None
        else [workspace / "receipts", workspace / ".factory", workspace / "traces"]
    )
    for directory in directories:
        if directory.is_symlink():
            continue
        if directory.is_dir():
            for path in directory.rglob("*"):
                if _candidate_file(path, workspace, exclusions, suffixes):
                    paths.append(path)
                    if len(paths) >= max_scan_files:
                        truncated = True
                        return sorted(set(paths)), truncated
    return sorted(set(paths)), truncated


def _validate_index_limits(hot_days, max_files, max_scan_files):
    if isinstance(hot_days, bool) or not isinstance(hot_days, int) or hot_days < 0:
        raise ValueError("hot_days must be a non-negative integer")
    return _validate_path_limits(max_files, max_scan_files)


def _index_entries(workspace, paths, cutoff):
    entries: list[dict[str, Any]] = []
    duplicate_groups: dict[str, list[str]] = {}
    for path in paths:
        try:
            stat = path.stat()
            digest = _sha_bytes(path)
        except OSError:
            continue
        relative = path.relative_to(workspace).as_posix()
        modified = datetime.fromtimestamp(stat.st_mtime, timezone.utc)
        entries.append(
            {
                "path": relative,
                "bytes": int(stat.st_size),
                "mtime_ns": int(stat.st_mtime_ns),
                "sha256": digest,
                "modified_at": modified.isoformat(),
                "temperature": "hot" if modified >= cutoff else "cold",
            }
        )
        duplicate_groups.setdefault(digest, []).append(relative)
    entries.sort(
        key=lambda item: (
            item["temperature"] == "hot",
            item["modified_at"],
            item["path"],
        ),
        reverse=True,
    )
    duplicates = {
        key: value for key, value in duplicate_groups.items() if len(value) > 1
    }
    return entries, duplicates


def build_receipt_index(
    root: Path,
    *,
    hot_days: int = DEFAULT_HOT_DAYS,
    max_files: int = DEFAULT_MAX_FILES,
    max_scan_files: int | None = None,
    _exclude_paths: set[str] | None = None,
) -> dict[str, Any]:
    """Build an index and retention plan without deleting or moving evidence."""
    max_scan_files = _validate_index_limits(hot_days, max_files, max_scan_files)
    workspace = Path(root).resolve()
    cutoff = datetime.now(timezone.utc) - timedelta(days=hot_days)
    candidate_paths, scan_truncated = _candidate_paths(
        workspace,
        max_scan_files=max_scan_files,
        exclude_paths=_exclude_paths,
    )
    entries, duplicate_groups = _index_entries(workspace, candidate_paths, cutoff)
    over_limit = max(0, len(entries) - max_files)
    directories, directory_scan_truncated = _directory_snapshot(workspace)
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root_bound": True,
        "policy": {
            "hot_days": hot_days,
            "max_files": max_files,
            "max_scan_files": max_scan_files,
            "action": "plan_only",
        },
        "counts": {
            "files": len(entries),
            "hot": sum(item["temperature"] == "hot" for item in entries),
            "cold": sum(item["temperature"] == "cold" for item in entries),
            "over_limit": over_limit,
            "duplicate_groups": len(duplicate_groups),
            "scan_truncated": scan_truncated,
            "directory_scan_truncated": directory_scan_truncated,
        },
        "duplicates": duplicate_groups,
        "retention_plan": {
            "archive_candidates": [item["path"] for item in entries[max_files:]],
            "dedupe_candidates": [paths[1:] for paths in duplicate_groups.values()],
            "mutation": False,
        },
        "entries": entries,
        "directory_snapshot": directories,
        "claim_boundary": "Index and retention plan only; evidence is never deleted or moved by this operation.",
    }


def write_receipt_index(
    root: Path,
    out: Path | None = None,
    *,
    hot_days: int = DEFAULT_HOT_DAYS,
    max_files: int = DEFAULT_MAX_FILES,
    max_scan_files: int | None = None,
) -> dict[str, Any]:
    """Write a deterministic, plan-only receipt index and return its hash-bound payload."""
    destination = (
        Path(out) if out is not None else Path(root).resolve() / _INDEX_RELATIVE
    )
    destination = (
        destination if destination.is_absolute() else Path(root).resolve() / destination
    )
    workspace = Path(root).resolve()
    destination = destination.resolve()
    try:
        destination.relative_to(workspace)
    except ValueError as exc:
        raise ValueError(
            "receipt index output must remain inside the workspace"
        ) from exc
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Create the directory entry before capturing directory mtimes; subsequent
    # in-place updates keep the snapshot valid while the index itself is excluded.
    if not destination.exists():
        destination.write_text("", encoding="utf-8")
    result = build_receipt_index(
        workspace,
        hot_days=hot_days,
        max_files=max_files,
        max_scan_files=max_scan_files,
        _exclude_paths={destination.relative_to(workspace).as_posix()},
    )
    result["index_sha256"] = _payload_digest(result)
    destination.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {**result, "path": destination.relative_to(Path(root).resolve()).as_posix()}


def _snapshot_matches(
    root: Path, payload: dict[str, Any], *, validate_file_metadata: bool = True
) -> bool:
    """Check indexed paths and directory state; optionally validate every file stat."""
    counts = payload.get("counts")
    entries = payload.get("entries")
    directories = payload.get("directory_snapshot")
    if (
        not isinstance(counts, dict)
        or counts.get("scan_truncated") is True
        or counts.get("directory_scan_truncated") is True
        or not isinstance(entries, list)
        or not isinstance(directories, list)
    ):
        return False
    workspace = Path(root).resolve()
    return all(_directory_row_matches(workspace, row) for row in directories) and all(
        _file_row_matches(workspace, row, validate_file_metadata) for row in entries
    )


def _safe_relative(raw):
    if not isinstance(raw, str):
        return None
    path = Path(raw)
    if path.is_absolute() or ".." in path.parts:
        return None
    return path


def _directory_row_matches(workspace, row):
    if not isinstance(row, dict) or set(row) != {"path", "mtime_ns"}:
        return False
    path = _safe_relative(row.get("path"))
    if path is None:
        return False
    candidate = workspace / path
    try:
        candidate.relative_to(workspace)
        return (
            candidate.is_dir() and int(candidate.stat().st_mtime_ns) == row["mtime_ns"]
        )
    except (OSError, TypeError, ValueError):
        return False


def _file_row_matches(workspace, row, validate_file_metadata):
    if not isinstance(row, dict):
        return False
    path = _safe_relative(row.get("path"))
    if path is None or path.name == "receipt-index.json":
        return False
    if not validate_file_metadata:
        return True
    candidate = (workspace / path).resolve()
    try:
        candidate.relative_to(workspace)
        stat = candidate.stat()
    except (OSError, ValueError):
        return False
    return (
        candidate.is_file()
        and int(stat.st_size) == row.get("bytes")
        and int(stat.st_mtime_ns) == row.get("mtime_ns")
    )


def _indexed_payload(
    root: Path, *, validate_file_metadata: bool = True
) -> dict[str, Any] | None:
    path = Path(root).resolve() / _INDEX_RELATIVE
    try:
        if path.stat().st_size > 8 * 1024 * 1024:
            return None
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(value, dict) or value.get("schema") != SCHEMA:
        return None
    supplied = value.get("index_sha256")
    core = {key: item for key, item in value.items() if key != "index_sha256"}
    if not isinstance(supplied, str) or supplied != _payload_digest(core):
        return None
    return (
        value
        if _snapshot_matches(
            Path(root), value, validate_file_metadata=validate_file_metadata
        )
        else None
    )


def _validate_path_limits(max_files: int, max_scan_files: int | None) -> int:
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
        raise ValueError("max_files must be a positive integer")
    scan_limit = (
        max(max_files * 4, max_files) if max_scan_files is None else max_scan_files
    )
    if (
        isinstance(scan_limit, bool)
        or not isinstance(scan_limit, int)
        or scan_limit < max_files
    ):
        raise ValueError("max_scan_files must be an integer at least max_files")
    return scan_limit


def _normalize_suffix_filter(suffixes: set[str] | None) -> set[str] | None:
    if suffixes is None:
        return None
    valid = isinstance(suffixes, set) and all(
        isinstance(item, str) and item.startswith(".") and len(item) <= 16
        for item in suffixes
    )
    if not valid:
        raise ValueError("suffixes must be a set of dotted extensions")
    return {item.lower() for item in suffixes}


def _normalize_prefix_filter(workspace: Path, under) -> tuple[str, ...] | None:
    if under is None:
        return None
    raw_prefixes = [under] if isinstance(under, (Path, str)) else list(under)
    normalized = []
    for raw in raw_prefixes:
        raw_path = Path(raw)
        if raw_path.is_absolute() or ".." in raw_path.parts:
            raise ValueError("under must contain safe workspace-relative directories")
        prefix = (workspace / raw_path).resolve()
        try:
            prefix.relative_to(workspace)
        except ValueError as exc:
            raise ValueError("under must remain inside the workspace") from exc
        normalized.append(prefix.relative_to(workspace).as_posix().rstrip("/"))
    if not normalized:
        raise ValueError("under must not be empty")
    return tuple(normalized)


def _select_entries(entries, max_files, suffixes, prefixes):
    output = []
    for item in entries:
        relative = item.get("path")
        if not isinstance(relative, str):
            continue
        if suffixes is not None and Path(relative).suffix.lower() not in suffixes:
            continue
        if prefixes is not None and not any(
            relative.startswith(prefix + "/") for prefix in prefixes
        ):
            continue
        output.append(item)
    return output[:max_files]


def _cache_key(workspace, suffixes, prefixes):
    return "|".join(
        (
            str(workspace),
            ",".join(sorted(suffixes or set())),
            ",".join(prefixes or ()),
        )
    )


def _stat_entries(workspace, candidates):
    entries = []
    for candidate in candidates:
        try:
            stat = candidate.stat()
        except OSError:
            continue
        entries.append(
            {
                "path": candidate.relative_to(workspace).as_posix(),
                "bytes": int(stat.st_size),
                "mtime_ns": int(stat.st_mtime_ns),
            }
        )
    entries.sort(key=lambda item: (item["mtime_ns"], item["path"]), reverse=True)
    return entries


def _cache_receipt_paths(key, workspace, validate_file_metadata, select):
    with _PATH_CACHE_LOCK:
        cached = _PATH_CACHE.get(key)
        if cached is None or not _snapshot_matches(
            workspace, cached, validate_file_metadata=validate_file_metadata
        ):
            return None
        _PATH_CACHE.move_to_end(key)
        return [workspace / item["path"] for item in select(cached["entries"])]


def _store_path_snapshot(key, snapshot):
    if (
        snapshot["counts"]["scan_truncated"]
        or snapshot["counts"]["directory_scan_truncated"]
    ):
        return
    _PATH_CACHE[key] = snapshot
    _PATH_CACHE.move_to_end(key)
    while len(_PATH_CACHE) > _PATH_CACHE_ROOTS:
        _PATH_CACHE.popitem(last=False)


def _scan_receipt_paths(workspace, max_scan_files, suffixes, prefixes, key):
    with _PATH_CACHE_LOCK:
        candidates, truncated = _candidate_paths(
            workspace,
            max_scan_files=max_scan_files,
            under_prefixes=prefixes,
            suffixes=suffixes,
        )
        entries = _stat_entries(workspace, candidates)
        directories, directory_truncated = _directory_snapshot(
            workspace, under_prefixes=prefixes
        )
        snapshot = {
            "counts": {
                "scan_truncated": truncated,
                "directory_scan_truncated": directory_truncated,
            },
            "entries": entries,
            "directory_snapshot": directories,
        }
        _store_path_snapshot(key, snapshot)
        return entries


def indexed_receipt_paths(
    root: Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_scan_files: int | None = None,
    suffixes: set[str] | None = None,
    under: Path | str | Iterable[Path | str] | None = None,
    validate_file_metadata: bool = True,
) -> list[Path]:
    """Return newest local receipt paths, reusing a validated index or stat cache.

    A stale or incomplete index is never trusted. The fallback scan is bounded;
    this helper does not write an index or alter evidence.

    ``validate_file_metadata=False`` is for full inventory consumers that read
    and content-hash every returned file and do not use index mtime ordering.
    It still validates path safety and directory membership, which detects
    additions/removals without statting every file.
    """
    workspace = Path(root).resolve()
    max_scan_files = _validate_path_limits(max_files, max_scan_files)
    normalized_suffixes = _normalize_suffix_filter(suffixes)
    relative_prefixes = _normalize_prefix_filter(workspace, under)
    if not isinstance(validate_file_metadata, bool):
        raise ValueError("validate_file_metadata must be a boolean")
    select = partial(
        _select_entries,
        max_files=max_files,
        suffixes=normalized_suffixes,
        prefixes=relative_prefixes,
    )
    indexed = _indexed_payload(workspace, validate_file_metadata=validate_file_metadata)
    if indexed is not None:
        return [workspace / item["path"] for item in select(indexed["entries"])]
    key = _cache_key(workspace, normalized_suffixes, relative_prefixes)
    cached = _cache_receipt_paths(key, workspace, validate_file_metadata, select)
    if cached is not None:
        return cached
    entries = _scan_receipt_paths(
        workspace, max_scan_files, normalized_suffixes, relative_prefixes, key
    )
    return [workspace / item["path"] for item in select(entries)]


def _candidate_errors(candidate: object) -> list[str]:
    if (
        not isinstance(candidate, dict)
        or set(candidate) != {"commit", "branch", "dirty", "worktree_status_sha256"}
        or not isinstance(candidate.get("commit"), str)
        or not re.fullmatch(r"[0-9a-f]{40,64}", candidate.get("commit", ""))
        or (
            candidate.get("branch") is not None
            and not isinstance(candidate.get("branch"), str)
        )
        or type(candidate.get("dirty")) is not bool
        or not isinstance(candidate.get("worktree_status_sha256"), str)
        or not _SHA256.fullmatch(candidate.get("worktree_status_sha256", ""))
    ):
        return ["candidate identity has an invalid commit, branch, or worktree binding"]
    return []


def _source_hash_errors(source_hashes: object) -> tuple[list[str], dict[str, str]]:
    valid = (
        isinstance(source_hashes, dict)
        and 1 <= len(source_hashes) <= _MAX_PATHS
        and all(
            isinstance(path, str)
            and len(path) <= 512
            and not PurePosixPath(path).is_absolute()
            and ".." not in PurePosixPath(path).parts
            and PurePosixPath(path).as_posix() == path
            and isinstance(digest, str)
            and _SHA256.fullmatch(digest)
            for path, digest in source_hashes.items()
        )
    )
    return (
        ([], source_hashes)
        if valid
        else (["changed-file paths or hashes are invalid"], {})
    )


def _lane_errors(lanes: object) -> list[str]:
    valid = (
        isinstance(lanes, dict)
        and 1 <= len(lanes) <= 40
        and all(
            isinstance(name, str)
            and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name)
            and isinstance(state, str)
            and state in _LANE_STATES
            for name, state in lanes.items()
        )
    )
    return [] if valid else ["lane names or states are invalid"]


def _projection_errors(core: dict[str, Any]) -> list[str]:
    errors = []
    graph = core.get("graph_impact")
    if not isinstance(graph, dict) or graph.get("state") not in {
        "BOUND",
        "INCOMPLETE",
        "UNBOUND",
    }:
        errors.append("graph impact state is invalid")
    elif graph.get("state") == "BOUND" and not _valid_digest(graph.get("sha256")):
        errors.append("bound graph impact lacks a valid digest")
    runtime = core.get("runtime_coverage")
    runtime_states = {
        "BOUND_UNAUTHENTICATED",
        "NOT_RUN",
        "INCOMPLETE",
        "FAIL",
        "UNBOUND",
    }
    if not isinstance(runtime, dict) or runtime.get("state") not in runtime_states:
        errors.append("runtime coverage state is invalid")
    elif runtime.get("state") == "BOUND_UNAUTHENTICATED" and not all(
        _valid_digest(runtime.get(key)) for key in ("report_sha256", "receipt_sha256")
    ):
        errors.append("bound runtime coverage lacks a report or receipt digest")
    return errors


def _valid_digest(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256.fullmatch(value))


def _verify_step_chain(
    steps: object, source_hashes: dict[str, str]
) -> tuple[list[str], str]:
    if not isinstance(steps, list) or not 1 <= len(steps) <= _MAX_STEPS:
        return ["trace step count is outside the supported range"], "0" * 64
    previous = "0" * 64
    seen: set[str] = set()
    for step in steps:
        error = _step_chain_error(step, source_hashes, seen, previous)
        if error:
            return [error], previous
        previous = step["step_sha256"]
    return [], previous


def _step_chain_error(
    step: object, source_hashes: dict[str, str], seen: set[str], previous: str
) -> str | None:
    fields = {
        "step_id",
        "input",
        "guard",
        "decision",
        "state",
        "sources",
        "previous_sha256",
        "step_sha256",
    }
    if not isinstance(step, dict):
        return "trace step is not an object"
    if set(step) != fields:
        return "trace step has missing or unknown fields"
    if not _valid_step_fields(step, source_hashes, seen):
        return "trace step fields or changed-file source bindings are invalid"
    step_core = {key: item for key, item in step.items() if key != "step_sha256"}
    if step.get("previous_sha256") != previous or step.get("step_sha256") != _digest(
        _canonical(step_core)
    ):
        return "trace step hash chain is invalid"
    return None


def _valid_step_fields(
    step: dict[str, Any], source_hashes: dict[str, str], seen: set[str]
) -> bool:
    step_id, sources = step.get("step_id"), step.get("sources")
    valid_id = (
        isinstance(step_id, str)
        and bool(step_id)
        and len(step_id) <= 80
        and step_id not in seen
    )
    valid_tokens = (
        isinstance(step.get("input"), str)
        and bool(_TRACE_INPUT.fullmatch(step.get("input", "")))
        and all(
            isinstance(step.get(key), str)
            and bool(_TRACE_TOKEN.fullmatch(step.get(key, "")))
            for key in ("guard", "decision")
        )
    )
    valid_state = (
        isinstance(step.get("state"), str) and step.get("state") in _LANE_STATES
    )
    valid_sources = (
        isinstance(sources, dict)
        and 1 <= len(sources) <= _MAX_STEP_PATHS
        and all(source_hashes.get(path) == digest for path, digest in sources.items())
    )
    if valid_id:
        seen.add(step_id)
    return valid_id and valid_tokens and valid_state and valid_sources


def _envelope_errors(value: dict[str, Any], core: dict[str, Any]) -> list[str]:
    errors = []
    expected_id = f"audit:{_digest(_canonical(core))}"
    if value.get("trace_id") != expected_id:
        errors.append("trace identifier does not bind the trace body")
    expected_hash = _digest(_canonical({**core, "trace_id": expected_id}))
    if value.get("trace_sha256") != expected_hash:
        errors.append("trace envelope digest does not match")
    if not isinstance(value.get("trace_id"), str) or not re.fullmatch(
        r"audit:[0-9a-f]{64}", value.get("trace_id", "")
    ):
        errors.append("trace identifier has an invalid format")
    if not _valid_digest(value.get("trace_sha256")):
        errors.append("trace envelope digest has an invalid format")
    return errors


def _authority_errors(core: dict[str, Any]) -> list[str]:
    authority = {
        "execution": False,
        "approval": False,
        "merge": False,
        "publication": False,
        "deployment": False,
        "signing": False,
        "credential": False,
        "network": False,
    }
    errors = []
    if core.get("authority") != authority:
        errors.append("trace authority boundary is missing or was changed")
    if core.get("authentication") != "UNSIGNED_INTEGRITY_ONLY":
        errors.append("trace must state that integrity is unsigned and unauthenticated")
    return errors


def verify_audit_trace(value: object) -> dict[str, Any]:
    """Check trace shape, source digest chain and trace identifier integrity."""
    if not isinstance(value, dict) or value.get("schema") != TRACE_SCHEMA:
        return {"valid": False, "errors": ["unsupported or missing audit trace schema"]}
    errors: list[str] = []
    try:
        core = {
            key: item
            for key, item in value.items()
            if key not in {"trace_id", "trace_sha256"}
        }
        if set(core) != {
            "schema",
            "marker",
            "candidate",
            "changed_files",
            "graph_impact",
            "runtime_coverage",
            "lanes",
            "steps",
            "chain_head",
            "authority",
            "authentication",
        }:
            errors.append("trace body has missing or unknown top-level fields")
        if core.get("marker") != "FACTORYLINE_AUDIT_TRACE_V1":
            errors.append("trace marker is missing or unsupported")
        errors.extend(_candidate_errors(core.get("candidate")))
        source_errors, source_hashes = _source_hash_errors(core.get("changed_files"))
        errors.extend(source_errors)
        errors.extend(_lane_errors(core.get("lanes")))
        errors.extend(_projection_errors(core))
        step_errors, previous = _verify_step_chain(core.get("steps"), source_hashes)
        errors.extend(step_errors)
        if core.get("chain_head") != previous:
            errors.append("trace chain head does not match the final step")
        errors.extend(_envelope_errors(value, core))
        errors.extend(_authority_errors(core))
    except (TypeError, ValueError, RecursionError):
        errors.append("trace contains values that cannot be canonically encoded")
    return {"valid": not errors, "errors": errors}
