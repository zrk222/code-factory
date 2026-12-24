"""Local repository boundaries and read-only, pinned-head coordination plans."""

from __future__ import annotations


from contextlib import contextmanager, suppress
import dis
import hashlib
import hmac
import json
import os
import re
import subprocess
import tempfile
import ast
import builtins
from collections import OrderedDict
import functools
from pathlib import Path, PurePath, PurePosixPath
import stat
import threading
import types
from typing import Any, Callable
from . import canonical_json_bytes as _canonical  # noqa: F401 - module encoder contract
from . import canonical_sha as _sha
from . import CodedError
from . import ascii_compat_sha, canonical_ascii_json_compat_bytes, compat_sha
from functools import partial
from threading import Timer
import time


MANIFEST_SCHEMA = "factory.repo-coordination-manifest.v1"
PLAN_SCHEMA = "factory.repo-coordination-plan.v1"
_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,95}$")
_SHA = re.compile(r"^[0-9a-f]{40,64}$")
AUTHORITY = {
    "execution": False,
    "approval": False,
    "repair": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class RepoCoordinationError(CodedError):
    pass


class CheckDeadline(ValueError):
    """The time budget ran out before a verdict; nothing was judged."""


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise CheckDeadline(
            "Time budget exhausted. Narrow the change or run the PR check."
        )
    return remaining


def install_local_ignore(marker: Path, contents: bytes) -> None:
    """Publish complete bytes without replacing a file or opening a link target."""
    if os.path.lexists(marker):
        return
    fd, path = tempfile.mkstemp(dir=marker.parent, prefix=".ignore-", suffix=".tmp")
    pending = Path(path)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(contents)
        if os.name == "nt":
            pending.rename(marker)
        else:
            os.link(pending, marker)
    except FileExistsError:
        pass
    finally:
        pending.unlink(missing_ok=True)


def _check_git(root, deadline, *args):
    try:
        result = subprocess.run(
            ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", *args],
            cwd=root,
            capture_output=True,
            timeout=_remaining(deadline),
            check=True,
        )
    except subprocess.SubprocessError as exc:
        if b"not a git repository" in (getattr(exc, "stderr", None) or b""):
            raise ValueError(
                "This folder is not a Git repository. Run this inside your project, or run git init first."
            ) from exc
        raise ValueError(
            "Check the Git root, base revision and remaining time budget."
        ) from exc
    return result.stdout


class _BatchCommandUnavailable(Exception):
    """Git before 2.36 rejects --batch-command before replying."""


@contextmanager
def _blob_reader(root, deadline, mode):
    """Bound even a blocked pipe read on Windows. Never fetch missing objects."""

    _remaining(deadline)
    args = [
        "git",
        "--no-replace-objects",
        "-c",
        "core.fsmonitor=false",
        "cat-file",
        *(["--buffer"] if mode == "--batch-command" else []),
        mode,
    ]
    with subprocess.Popen(
        args,
        cwd=root,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        timer = None
        try:
            timer = Timer(_remaining(deadline), proc.kill)
            timer.daemon = True
            timer.start()
            yield proc
            proc.stdin.close()
            if proc.stdout.read(1) or proc.wait(timeout=_remaining(deadline)):
                raise ValueError("Cannot revalidate staged Git blobs. Retry the check.")
            _remaining(deadline)
        except subprocess.TimeoutExpired as exc:
            raise CheckDeadline(
                "Git blob validation exceeded the check budget."
            ) from exc
        finally:
            if timer:
                timer.cancel()
            if proc.poll() is None:
                proc.kill()
            _remaining(deadline)


def _send_blob_requests(proc, commands, first):
    try:
        proc.stdin.write(commands)
        proc.stdin.flush()
        header = proc.stdout.readline(128)
    except OSError as exc:
        # Git can exit before the first write (EPIPE, or EINVAL on Windows).
        # Close once so Popen.__exit__ cannot flush the rejected batch again.
        with suppress(OSError):
            proc.stdin.close()
        if first and proc.wait() == 129:
            raise _BatchCommandUnavailable from exc
        raise
    # An option rejection can also arrive as EOF after a successful write.
    if first and not header and proc.wait() == 129:
        raise _BatchCommandUnavailable
    return header


def _blob_responses(proc, sizes, action, deadline):
    # Buffered Git reads up to each flush before it writes any data. Bound
    # pending requests and drain the corresponding replies before the next group.
    modern = proc.args[-1] == "--batch-command"
    width = 64 if modern else 1
    keys = tuple(sizes)
    for start in range(0, len(keys), width):
        _remaining(deadline)
        group = keys[start : start + width]
        request = (
            "".join(f"{action} {oid}\n" for oid in group) + "flush\n"
            if modern
            else group[0] + "\n"
        )
        first = modern and action == "info" and start == 0
        header = _send_blob_requests(proc, request.encode("ascii"), first)
        yield group[0], header
        for oid in group[1:]:
            yield oid, proc.stdout.readline(128)


def _blob_metadata(proc, rows, deadline):
    sizes = dict.fromkeys(oid for _, oid in rows)
    if not all(re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", oid) for oid in sizes):
        raise ValueError("Invalid staged Git blob identity.")
    for oid, header in _blob_responses(proc, sizes, "info", deadline):
        match = re.fullmatch(rb"([a-f0-9]+) blob (0|[1-9]\d*)\n", header)
        if not match or match[1] != oid.encode("ascii"):
            raise ValueError("A staged Git blob is missing. Retry the check.")
        sizes[oid] = int(match[2])
    return sizes


def _blob_sizes(proc, rows, deadline, file_limit, total_limit):
    sizes = _blob_metadata(proc, rows, deadline)
    if any(size > file_limit for size in sizes.values()) or (
        sum(sizes[oid] for _, oid in rows) > total_limit
    ):
        raise ValueError(
            "Staged Git blobs exceeded the capture budget. Retry the check."
        )
    return sizes


def _blob_hash(stream, size, deadline):
    digest = hashlib.sha256()
    while size:
        _remaining(deadline)
        chunk = stream.read(min(128 * 1024, size))
        if not chunk:
            raise ValueError("Truncated Git blob. Retry the check.")
        digest.update(chunk)
        size -= len(chunk)
    if stream.read(1) != b"\n":
        raise ValueError("Invalid Git blob terminator. Retry the check.")
    return digest.hexdigest()


def _blob_digests(proc, sizes, deadline):
    hashes = {}
    for oid, header in _blob_responses(proc, sizes, "contents", deadline):
        size = sizes[oid]
        if header != f"{oid} blob {size}\n".encode("ascii"):
            raise ValueError("Staged Git blob metadata changed. Retry the check.")
        hashes[oid] = _blob_hash(proc.stdout, size, deadline)
    return hashes


def _staged_blob_digests(root, deadline, rows, file_limit, total_limit):
    """Preflight the entire inventory before streaming each unique blob once."""
    args = rows, deadline, file_limit, total_limit
    try:
        with _blob_reader(root, deadline, "--batch-command") as proc:
            sizes = _blob_sizes(proc, *args)
            return _blob_digests(proc, sizes, deadline)
    except _BatchCommandUnavailable:
        with _blob_reader(root, deadline, "--batch-check") as proc:
            sizes = _blob_sizes(proc, *args)
        with _blob_reader(root, deadline, "--batch") as proc:
            return _blob_digests(proc, sizes, deadline)


def _review_git_state(root, deadline):
    """Discover private markers and the pre-diff HEAD in one Git process."""
    raw = _check_git(
        root,
        deadline,
        "rev-parse",
        "--git-path",
        "index",
        "--git-path",
        "HEAD",
        "--git-common-dir",
        "--show-prefix",
        "--revs-only",
        "HEAD",
        "--symbolic-full-name",
        "HEAD",
    )
    index, head, common, prefix, *rest = map(os.fsdecode, raw.splitlines())
    if prefix:
        raise ValueError("Review requires the Git root.")
    # An unborn HEAD prints no revision; keep watching for the first commit.
    oid, *refs = rest or [""]
    if not re.fullmatch("[a-f0-9]{40}(?:[a-f0-9]{24})?", oid):
        oid = None
    shared = root / common
    paths = [
        root / index,
        root / head,
        shared / "packed-refs",
        shared / "reftable/tables.list",
    ]
    # A linked worktree has a private HEAD but shares its branch with the main checkout.
    if len(refs) == 1 and refs[0].startswith("refs/heads/"):
        if (
            any(part in ("", ".", "..") for part in refs[0].split("/"))
            or "\\" in refs[0]
            or ":" in refs[0]
        ):
            raise ValueError("Invalid branch reference.")
        paths.append(shared / refs[0])
    return tuple(paths), oid


def _review_marker(path):
    try:
        info = path.lstat()
    except OSError as exc:
        return ("missing", exc.errno)
    return info.st_mtime_ns, info.st_ctime_ns, info.st_size, info.st_ino


def _review_bytes(shared, path, limit):
    """Only read bounded, regular Git metadata below the discovered common dir."""
    workspace_path_without_links(shared, path)
    if not path.is_file() or path.stat().st_size > limit:
        raise ValueError("Unsupported review input")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Review input grew")
    return data


def _ordinary_review_files(root, index, head, shared):
    private = index.parent
    if index.name != "index" or head != private / "HEAD":
        return False
    if private == shared:
        return shared == root / ".git"
    if private.parent != shared / "worktrees":
        return False
    # A linked checkout can be retargeted without touching its old index.
    gitfile = _review_bytes(root, root / ".git", 4096).strip()
    return (
        gitfile == b"gitdir: " + os.fsencode(private.as_posix())
        and _review_bytes(shared, private / "commondir", 4096).strip() == b"../.."
    )


def _staged_review_pin(root, paths):
    """A display-only shortcut for a regular index and a direct, loose branch."""
    if len(paths) != 5:
        return None
    index, head, packed, tables, ref = paths
    shared = packed.parent
    try:
        if shared.name != ".git" or is_workspace_link(shared) or tables.exists():
            return None
        if not _ordinary_review_files(root, index, head, shared):
            return None
        pointer = _review_bytes(shared, head, 4096).strip()
        if pointer != b"ref: " + os.fsencode(ref.relative_to(shared).as_posix()):
            return None
        oid = _review_bytes(shared, ref, 128).strip()
        if not re.fullmatch(rb"[0-9a-f]{40}(?:[0-9a-f]{24})?", oid):
            return None
        data = _review_bytes(shared, index, 4 << 20)
        if not data.startswith(b"DIRC") or b"link\x00" in data:
            return None
        extra = (
            root / ".git",
            shared / "config",
            index.parent / "commondir",
            index.parent / "config.worktree",
        )
        return (
            hashlib.sha256(data).digest(),
            hashlib.sha256(pointer + b"\0" + oid).digest(),
            tuple(map(_review_marker, extra)),
        )
    except (OSError, ValueError):
        return None


def _check_dirty(git, since):
    # Never exempt tracked edits, even under CF-owned output directories.
    tracked = (
        ["diff", "--no-ext-diff", "--no-textconv", "HEAD"] if since else ["diff-files"]
    )
    if git(*tracked, "--name-only", "-z"):
        return True
    return git(
        "ls-files",
        "--others",
        "--exclude-standard",
        "-z",
        "--",
        ".",
        ":(exclude).factory/ops/lifecycle/**",
        ":(exclude).factory/janitor/receipts/*.json",
        ":(exclude).factory/adoption/events/**",
        ":(exclude).factory/adoption/first-proof/**",
        ":(exclude).factory/cache/security-sensors.v1.json",
    )


_RAW_DIFF_OPTIONS = (
    "--no-ext-diff",
    "--no-textconv",
    "--no-renames",
    "--raw",
    "--no-abbrev",
    "-z",
)


_INDEX_DIFF = ("diff", "--cached", *_RAW_DIFF_OPTIONS)


def _commit_diff(base, head):
    return ("diff", *_RAW_DIFF_OPTIONS, base, head, "--")


def _index_changes(raw, *, skipped=None):
    """One Git read for path, mode and blob identity, including unborn HEAD."""
    fields = raw.split(b"\0")
    names, rows = [], []
    for meta, path in zip(fields[:-1:2], fields[1::2], strict=True):
        _, mode, _, oid, status = meta.split()
        if status == b"U":
            raise ValueError(
                "Resolve Git index conflicts before scanning staged changes"
            )
        names.append(path.decode("utf8"))
        if mode in (b"100644", b"100755"):
            rows.append((names[-1], oid.decode("ascii")))
        elif skipped is not None:
            reason = {
                b"000000": "deleted",
                b"120000": "linked",
                b"160000": "submodule",
            }.get(mode, "nonregular")
            skipped.append({"path": names[-1], "reason_code": reason})
    return sorted(names), sorted(rows)


def _staged_work_units(root, deadline, paths, rows):
    """Estimate work from index metadata, without reading the worktree or blob contents."""
    count = max(1, len(paths))
    if count >= 9:
        return count
    python = [(p, oid) for p, oid in rows if p.endswith(".py")]
    if not python:
        return count
    with _blob_reader(root, deadline, "--batch-check") as proc:
        sizes = _blob_metadata(proc, python, deadline)
    total = sum(sizes[oid] for _, oid in python)
    return max(count, 1 + (total - 1) // (128 * 1024))


def _snapshot_data(head, base, raw, staged_rows=None):
    names, rows = _index_changes(raw)
    if staged_rows is not None:
        staged_rows.extend(rows)
    digest = hashlib.sha256(raw).hexdigest()
    return dict(head=head, base=base, change_sha256=digest, paths=names)


def _staged_snapshot(root, deadline, head, staged_rows=None):
    """Reuse an already checked worktree HEAD when a mission brackets the read."""
    return _snapshot_data(
        head, head, _check_git(root, deadline, *_INDEX_DIFF), staged_rows
    )


def _check_snapshot(root, deadline, since, trust, staged_rows=None):
    git = partial(_check_git, root, deadline)
    raw = None
    if not since and not trust:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=2) as pool:
            rev_fut = pool.submit(
                git, "rev-parse", "--show-prefix", "--revs-only", "HEAD"
            )
            diff_fut = pool.submit(git, *_INDEX_DIFF)
            rev_out = rev_fut.result()
            raw = diff_fut.result()
    else:
        rev_out = git("rev-parse", "--show-prefix", "--revs-only", "HEAD")
    prefix, _, head_bytes = rev_out.partition(b"\n")
    if prefix.strip():
        raise ValueError("Use --root with the Git repository root.")
    head = head_bytes.decode().strip()
    if raw is not None:
        return _snapshot_data(head, head, raw, staged_rows)
    base = (
        git("rev-parse", "--verify", "--end-of-options", since + "^{commit}")
        .decode()
        .strip()
        if since
        else head
    )
    if since:
        try:
            git("merge-base", "--is-ancestor", base, head)
        except ValueError as exc:
            raise ValueError(
                "Use a trusted ancestor of HEAD as --since BASE. Check the Git history and time budget."
            ) from exc
    if _check_dirty(git, since) or not head:
        raise ValueError(
            "Proof needs a clean worktree matching the snapshot and a committed base."
        )
    if not since:
        return _staged_snapshot(root, deadline, head, staged_rows)
    return _snapshot_data(head, base, git(*_commit_diff(base, head)))


def _check_digest(payload, field):
    if payload.get(field) != compat_sha(
        {k: v for k, v in payload.items() if k != field}
    ):
        raise ValueError(
            "Lane receipt digest mismatch. Rerun the check on unchanged files."
        )


def run_workspace_git(root: Path, *arguments: str, **options: Any) -> bytes:
    """Run a bounded Git command without replacement objects."""
    result = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root), *arguments],
        capture_output=True,
        timeout=30,
        **options,
    )
    if result.returncode:
        raise ValueError(f"Janitor Git operation failed: {arguments[0]}")
    return result.stdout


def is_workspace_link(path: Path) -> bool:
    """Detect symbolic links and Windows reparse points before traversal."""
    stat = path.lstat()
    return path.is_symlink() or bool(getattr(stat, "st_file_attributes", 0) & 0x400)


def workspace_path_without_links(
    root: Path, path: Path, *, missing: bool = False
) -> Path:
    """Check workspace containment without following links or junctions."""
    current = path if path.is_absolute() else root / path
    relative = current.relative_to(root)
    if ".." in relative.parts:
        raise ValueError("Janitor path escapes its workspace")
    cursor = root
    for part in relative.parts:
        cursor = cursor / part
        try:
            if is_workspace_link(cursor):
                raise ValueError("Janitor cannot follow symbolic links or junctions")
        except FileNotFoundError:
            if not missing:
                raise
    return current


def git_environment_without_overrides() -> dict[str, str]:
    """Copy the process environment without Git overrides."""
    return {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith("GIT_")
    }


def _path(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_SCHEMA", f"{label} must be a workspace-relative path"
        )
    path = Path(value.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts:
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_PATH", f"{label} escapes the workspace"
        )
    return path.as_posix().rstrip("/") or "."


def _inside(root: Path, relative: str) -> Path:
    target = (root / relative).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_PATH", "path escapes the workspace"
        ) from exc
    if not target.is_dir():
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_PATH", f"repository is unavailable: {relative}"
        )
    return target


def _git(root: Path, *args: str) -> str:
    run = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if run.returncode:
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_GIT", run.stderr.strip() or "git inspection failed"
        )
    return run.stdout.strip()


def _manifest_relative_path(root: Path, source: Path) -> str:
    try:
        return (
            source.resolve().relative_to(root).as_posix()
            if source.is_absolute()
            else _path(str(source), "manifest")
        )
    except ValueError as exc:
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_PATH", "manifest escapes the workspace"
        ) from exc


def _load_manifest_json(root: Path, relative: str) -> object:
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
        return json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_SCHEMA",
            "manifest must be readable UTF-8 JSON below the workspace",
        ) from exc


def _manifest_object(value: object) -> dict[str, Any]:
    if (
        not isinstance(value, dict)
        or set(value) != {"schema", "id", "repositories"}
        or value.get("schema") != MANIFEST_SCHEMA
    ):
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_SCHEMA",
            f"manifest must use exact {MANIFEST_SCHEMA} fields",
        )
    return value


def _manifest_id(value: dict[str, Any]) -> str:
    if not isinstance(value["id"], str) or not _ID.fullmatch(value["id"]):
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_SCHEMA", "id must be a safe identifier"
        )
    return value["id"]


def _manifest_rows(value: dict[str, Any]) -> list[object]:
    rows = value["repositories"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 32:
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_SCHEMA", "repositories must contain 1-32 entries"
        )
    return rows


def _manifest_row_shape(row: object, index: int) -> dict[str, Any]:
    if not isinstance(row, dict) or set(row) != {
        "id",
        "path",
        "expected_head_sha",
        "depends_on",
    }:
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_SCHEMA",
            f"repositories[{index}] fields must be exact",
        )
    return row


def _repository_id(row: dict[str, Any], ids: set[str]) -> str:
    identifier = row["id"]
    if (
        not isinstance(identifier, str)
        or not _ID.fullmatch(identifier)
        or identifier in ids
    ):
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_SCHEMA", "repository ids must be safe and unique"
        )
    return identifier


def _expected_repository_head(row: dict[str, Any]) -> str:
    expected = row["expected_head_sha"]
    if not isinstance(expected, str) or not _SHA.fullmatch(expected):
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_SCHEMA",
            "expected_head_sha must be a 40-64 lowercase Git hash",
        )
    return expected


def _repository_dependencies(row: dict[str, Any]) -> list[str]:
    dependencies = row["depends_on"]
    if (
        not isinstance(dependencies, list)
        or len(dependencies) > 31
        or any(
            not isinstance(item, str) or not _ID.fullmatch(item)
            for item in dependencies
        )
        or len(set(dependencies)) != len(dependencies)
    ):
        raise RepoCoordinationError(
            "E_REPO_COORDINATION_SCHEMA", "depends_on must contain unique safe ids"
        )
    return sorted(dependencies)


def _manifest_repository(row: object, index: int, ids: set[str]) -> dict[str, Any]:
    values = _manifest_row_shape(row, index)
    identifier = _repository_id(values, ids)
    ids.add(identifier)
    expected = _expected_repository_head(values)
    dependencies = _repository_dependencies(values)
    return {
        "id": identifier,
        "path": _path(values["path"], "repository.path"),
        "expected_head_sha": expected,
        "depends_on": dependencies,
    }


def _validate_manifest_dependencies(
    repositories: list[dict[str, Any]], ids: set[str]
) -> None:
    for row in repositories:
        if row["id"] in row["depends_on"] or any(
            dependency not in ids for dependency in row["depends_on"]
        ):
            raise RepoCoordinationError(
                "E_REPO_COORDINATION_SCHEMA",
                "dependencies must name a different declared repository",
            )


def _manifest(root: Path, source: Path) -> dict[str, Any]:
    relative = _manifest_relative_path(root, source)
    value = _load_manifest_json(root, relative)
    values = _manifest_object(value)
    identifier = _manifest_id(values)
    rows = _manifest_rows(values)
    result = []
    ids = set()
    for index, row in enumerate(rows):
        result.append(_manifest_repository(row, index, ids))
    _validate_manifest_dependencies(result, ids)
    return {
        "id": identifier,
        "path": relative,
        "repositories": sorted(result, key=lambda item: item["id"]),
    }


def coordinate_repositories(root: Path, manifest_path: Path) -> dict[str, Any]:
    """Derive a pinned, topologically ordered local repository review sequence."""
    workspace = Path(root).resolve()
    manifest = _manifest(workspace, manifest_path)
    pending = {row["id"]: row for row in manifest["repositories"]}
    ordered: list[dict[str, Any]] = []
    findings = []
    while pending:
        ready = [
            row
            for row in pending.values()
            if all(dependency not in pending for dependency in row["depends_on"])
        ]
        if not ready:
            findings.append(
                {
                    "code": "REPO_COORDINATION_CYCLE",
                    "severity": "blocking",
                    "message": "Repository dependencies contain a cycle; no sequential plan is safe.",
                }
            )
            break
        for row in sorted(ready, key=lambda item: item["id"]):
            repo = _inside(workspace, row["path"])
            if _git(repo, "rev-parse", "--is-inside-work-tree") != "true":
                raise RepoCoordinationError(
                    "E_REPO_COORDINATION_GIT", f"{row['id']} is not a Git worktree"
                )
            actual = _git(repo, "rev-parse", "HEAD")
            status = "ready" if actual == row["expected_head_sha"] else "blocked"
            if status == "blocked":
                findings.append(
                    {
                        "code": "REPO_COORDINATION_HEAD_DRIFT",
                        "severity": "blocking",
                        "repository": row["id"],
                        "expected_head_sha": row["expected_head_sha"],
                        "observed_head_sha": actual,
                        "message": "Pinned repository head differs; refresh human-reviewed coordination before sequential work.",
                    }
                )
            ordered.append(
                {
                    "sequence": len(ordered) + 1,
                    **row,
                    "observed_head_sha": actual,
                    "status": status,
                }
            )
            del pending[row["id"]]
    blockers = [item for item in findings if item["severity"] == "blocking"]
    core = {
        "schema": PLAN_SCHEMA,
        "marker": "REPO_COORDINATION_READY"
        if not blockers
        else "REPO_COORDINATION_BLOCKED",
        "manifest": {
            "id": manifest["id"],
            "path": manifest["path"],
            "sha256": _sha(manifest),
        },
        "sequence": ordered,
        "findings": findings,
        "authority": dict(AUTHORITY),
        "claim_boundary": "Read-only local Git inspection. The plan never checks out, pulls, pushes, merges, rebases, creates worktrees, starts agents, or changes a repository.",
    }
    return {**core, "plan_sha256": _sha(core)}


def repo_coordination_template() -> dict[str, Any]:
    """Return a secret-free manifest template for multi-repository dependency review."""
    return {
        "schema": "factory.repo-coordination-template.v1",
        "manifest_schema": MANIFEST_SCHEMA,
        "authority": dict(AUTHORITY),
        "claim_boundary": "Template only. It creates no cross-repository action or connection.",
        "manifest": {
            "schema": MANIFEST_SCHEMA,
            "id": "replace-with-coordination-id",
            "repositories": [
                {
                    "id": "foundation",
                    "path": "repos/foundation",
                    "expected_head_sha": "replace-with-40-or-64-char-lowercase-git-hash",
                    "depends_on": [],
                },
                {
                    "id": "application",
                    "path": "repos/application",
                    "expected_head_sha": "replace-with-40-or-64-char-lowercase-git-hash",
                    "depends_on": ["foundation"],
                },
            ],
        },
    }


def _janitor_head(root: Path) -> str | None:
    try:
        return run_workspace_git(root, "rev-parse", "--verify", "HEAD").decode().strip()
    except ValueError:
        return None


def _janitor_selected(
    root: Path, *, staged: bool, base: str | None
) -> list[tuple[str, str]]:
    head = _janitor_head(root)
    if head is None and not staged:
        raise ValueError("Janitor guard needs a commit, or --staged")
    if staged:
        inventory = run_workspace_git(root, "ls-files", "--stage", "-z")
        selected = run_workspace_git(
            root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"
        )
    else:
        inventory = run_workspace_git(root, "ls-tree", "-r", "-z", head)
        selected = _janitor_changed(root, base, head) if base else None
    names = set(selected.split(b"\0")) if selected is not None else None
    entries = (_janitor_blob(item, staged) for item in inventory.split(b"\0") if item)
    return sorted(
        item
        for item in entries
        if item and (names is None or item[0].encode("utf-8") in names)
    )


def _janitor_changed(root: Path, base: str, head: str) -> bytes:
    return run_workspace_git(
        root, "diff", "--name-only", "--diff-filter=ACMR", "-z", base, head, "--"
    )


def _janitor_blob(entry: bytes, staged: bool) -> tuple[str, str] | None:
    prefix, path = entry.split(b"\t", 1)
    fields = prefix.decode("ascii").split()
    if fields[0] not in {"100644", "100755"} or (staged and fields[2] != "0"):
        return None
    return path.decode("utf-8"), fields[1 if staged else 2]


_STATIC_SCAN_DISK_MAX_ENTRIES = 64
_STATIC_SCAN_DISK_MAX_BYTES = 1024
_SCAN_SHARD_NAME = re.compile(r"python-[0-9a-f]{24}")


def _make_scan_shard(shard: Path) -> None:
    """Create one workspace's cache folder and keep only the newest folders."""
    if shard.is_dir():
        return
    shard.mkdir(mode=0o700, parents=True, exist_ok=True)
    shards = [p for p in shard.parent.iterdir() if _SCAN_SHARD_NAME.fullmatch(p.name)]
    shards.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    for old in shards[_STATIC_SCAN_DISK_MAX_ENTRIES:]:
        with suppress(OSError):
            if old != shard and not is_workspace_link(old):
                for item in old.glob("observations*"):
                    item.unlink()
                old.rmdir()


def _static_scan_cache_dir() -> Path | None:
    raw = os.environ.get("FACTORY_SCAN_CACHE_DIR", "").strip()
    if raw in {"0", "false", "off", "none"}:
        return None
    base = Path(raw) if raw else Path.home() / ".cache" / "factoryline" / "scan-v2"
    return None if not base.is_absolute() or base.is_symlink() else base


def _read_scan_cache(disk_cache_key):
    if (cache_dir := _static_scan_cache_dir()) is None:
        return None
    entry_path = cache_dir / f"cf-scan-{disk_cache_key}.json"
    try:
        if (
            entry_path.is_symlink()
            or not entry_path.is_file()
            or entry_path.stat().st_size > _STATIC_SCAN_DISK_MAX_BYTES
        ):
            return None
        with entry_path.open("rb") as handle:
            raw = handle.read(_STATIC_SCAN_DISK_MAX_BYTES + 1)
        if len(raw) > _STATIC_SCAN_DISK_MAX_BYTES:
            return None
        doc = json.loads(raw.decode("utf-8"))
        if (
            not isinstance(doc, dict)
            or doc.get("schema") != "cf.static-scan-cache-entry.v1"
            or doc.get("key") != disk_cache_key
            or not isinstance(doc.get("payload"), dict)
        ):
            return None
        payload = doc["payload"]
        valid = doc.get("payload_sha256") == ascii_compat_sha(payload)
        return payload if valid else None
    except (OSError, UnicodeError, ValueError, TypeError, RuntimeError):
        return None


def _scan_cache_files(cache_dir):
    return (
        p
        for p in cache_dir.glob("cf-scan-*.json")
        if re.fullmatch(r"cf-scan-[a-f0-9]{64}\.json", p.name)
        and not p.is_symlink()
        and p.is_file()
    )


def _static_scan_disk_prune(cache_dir: Path) -> None:
    entries = list(_scan_cache_files(cache_dir))
    if len(entries) <= _STATIC_SCAN_DISK_MAX_ENTRIES:
        return
    entries.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    for old in entries[_STATIC_SCAN_DISK_MAX_ENTRIES:]:
        old.unlink(missing_ok=True)


def _write_scan_cache(disk_cache_key, encoded_payload, payload_copy):
    cache_dir = _static_scan_cache_dir()
    if cache_dir is None:
        return
    try:
        cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        entry = {
            "schema": "cf.static-scan-cache-entry.v1",
            "key": disk_cache_key,
            "payload_sha256": hashlib.sha256(encoded_payload).hexdigest(),
            "payload": payload_copy,
        }
        raw = canonical_ascii_json_compat_bytes(entry)
        if len(raw) > _STATIC_SCAN_DISK_MAX_BYTES:
            return
        dest = cache_dir / f"cf-scan-{disk_cache_key}.json"
        # Windows mkstemp can retry a sandbox denial for minutes.
        tmp_name = cache_dir / f".scan-{os.urandom(16).hex()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(tmp_name, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
            os.replace(tmp_name, dest)
        except BaseException:
            tmp_name.unlink(missing_ok=True)
            raise
        _static_scan_disk_prune(cache_dir)
    except OSError:
        return


# --- Cross-process tamper-evident project context cache ---

_NAMESPACES: dict[str, tuple[str, str, str, int, int]] = {
    # namespace: (subdir, file_prefix, schema, max_bytes, max_entries)
    "oracle": (
        "oracle-v1",
        "cf-oracle-",
        "cf.oracle-context-cache-entry.v1",
        8 * 1024 * 1024,
        64,
    ),
    "db": (
        "db-v1",
        "cf-db-",
        "cf.db-context-cache-entry.v1",
        4 * 1024 * 1024,
        64,
    ),
}

_PCC_LOCK = threading.Lock()
_PCC_DISK_DISABLED = False
_PCC_STATS = {"disk_hits": 0, "disk_misses": 0, "disk_stores": 0, "tamper_rejects": 0}
_PCC_SHA64 = re.compile(r"^[0-9a-f]{64}$")
_INITIAL_SINGLETON_IDS: dict[tuple[str, Any], int] = {}
_STOCK_PARSE = ast.parse
_STOCK_PARSE_CODE = getattr(ast.parse, "__code__", None)
_UNTRUSTED_MODULE_PREFIXES = (
    "tests",
    "test_",
    "__main__",
    "unittest.mock",
    "pytest",
    "_pytest",
)


def _is_trusted_module(mod: str | None) -> bool:
    if not mod:
        return True
    return not mod.startswith(_UNTRUSTED_MODULE_PREFIXES)


def mark_ephemeral_key(logical_key: str) -> str:
    """Carry disk exclusion on the key itself, even after memory cache eviction."""
    return "memory-only:" + logical_key


def _persistent_key(logical_key: str) -> bool:
    return (
        isinstance(logical_key, str)
        and bool(logical_key)
        and not logical_key.startswith("memory-only:")
    )


def _canon_sort_key(item: Any) -> str:
    return json.dumps(item, sort_keys=True, separators=(",", ":"))


def _code_fingerprint(
    code: types.CodeType, depth: int, memo: dict[int, tuple[Any, bool]]
) -> list[Any]:
    consts = [_value_fingerprint(c, depth + 1, memo)[0] for c in code.co_consts]
    return [
        "code",
        code.co_name,
        code.co_filename,
        code.co_firstlineno,
        code.co_argcount,
        code.co_kwonlyargcount,
        list(code.co_varnames),
        list(code.co_freevars),
        list(code.co_cellvars),
        list(code.co_names),
        hashlib.sha256(code.co_code).hexdigest(),
        consts,
    ]


def _append_only_cells(code: types.CodeType) -> set[str]:
    """Identify write-only observation lists without overlooking any reads."""
    ops = list(dis.get_instructions(code))
    observed = set()
    read = set()
    for op, following in zip(ops, ops[1:]):
        if op.argval in code.co_freevars and op.opname in (
            "LOAD_DEREF",
            "LOAD_CLOSURE",
        ):
            if (
                following.opname in ("LOAD_METHOD", "LOAD_ATTR")
                and following.argval == "append"
            ):
                observed.add(op.argval)
            else:
                read.add(op.argval)
    return observed - read


def _closure_fingerprint(
    closure: tuple[Any, ...] | None,
    depth: int,
    memo: dict[int, tuple[Any, bool]],
    tag: str,
    code: types.CodeType,
) -> tuple[list[Any], bool]:
    if not closure:
        return [], True
    items: list[Any] = []
    eligible = True
    observers = _append_only_cells(code)
    for idx, cell in enumerate(closure):
        try:
            if code.co_freevars[idx] in observers and type(cell.cell_contents) is list:
                items.append(["append_only", id(cell.cell_contents)])
                eligible = False
                continue
            fp, ok = _value_fingerprint(
                cell.cell_contents, depth + 1, memo, slot=(f"{tag}:cell", idx)
            )
        except ValueError:
            fp, ok = ["empty_cell"], True
        items.append(fp)
        eligible = eligible and ok
    return items, eligible


def _function_fingerprint(
    fn: types.FunctionType, depth: int, memo: dict[int, tuple[Any, bool]]
) -> tuple[list[Any], bool]:
    mod = fn.__module__ or ""
    eligible = _is_trusted_module(mod)
    tag = f"{mod}.{fn.__qualname__}"
    defs = [
        _value_fingerprint(d, depth + 1, memo, slot=(f"{tag}:def", i))
        for i, d in enumerate(fn.__defaults__ or ())
    ]
    kwdefs = [
        (k, _value_fingerprint(v, depth + 1, memo, slot=(f"{tag}:kwdef", k)))
        for k, v in sorted((fn.__kwdefaults__ or {}).items())
    ]
    cells, ok_c = _closure_fingerprint(
        fn.__closure__, depth + 1, memo, tag, fn.__code__
    )
    ok_d = all(ok for _, ok in defs)
    ok_k = all(ok for _, (_, ok) in kwdefs)
    return (
        [
            "fn",
            mod,
            fn.__qualname__,
            _code_fingerprint(fn.__code__, depth + 1, memo),
            [fp for fp, _ in defs],
            [[k, fp] for k, (fp, _) in kwdefs],
            cells,
        ],
        eligible and ok_d and ok_k and ok_c,
    )


def _container_fingerprint(
    value: Any, depth: int, memo: dict[int, tuple[Any, bool]]
) -> tuple[list[Any] | None, bool]:
    if isinstance(value, (tuple, list)):
        parts = [_value_fingerprint(x, depth + 1, memo) for x in value]
        return ["seq", type(value).__name__, [p[0] for p in parts]], all(
            p[1] for p in parts
        )
    if isinstance(value, (set, frozenset)):
        parts = [_value_fingerprint(x, depth + 1, memo) for x in value]
        ordered = sorted((p[0] for p in parts), key=_canon_sort_key)
        return ["set", type(value).__name__, ordered], all(p[1] for p in parts)
    if isinstance(value, (dict, types.MappingProxyType)):
        if value is builtins.__dict__:
            return ["builtins_dict", len(value)], True
        rows = [
            (
                _value_fingerprint(k, depth + 1, memo),
                _value_fingerprint(v, depth + 1, memo),
            )
            for k, v in value.items()
        ]
        pairs = sorted(([kp[0], vp[0]] for kp, vp in rows), key=_canon_sort_key)
        ok = all(kp[1] and vp[1] for kp, vp in rows)
        return ["map", type(value).__name__, pairs], ok
    return None, True


def _callable_or_type_fingerprint(
    value: Any, depth: int, memo: dict[int, tuple[Any, bool]]
) -> tuple[list[Any] | None, bool]:
    if isinstance(value, types.FunctionType):
        return _function_fingerprint(value, depth, memo)
    if isinstance(value, types.CodeType):
        return _code_fingerprint(value, depth, memo), True
    if isinstance(value, types.MethodType):
        fp_f, ok_f = _value_fingerprint(value.__func__, depth + 1, memo)
        fp_s, ok_s = _value_fingerprint(value.__self__, depth + 1, memo)
        return ["method", fp_f, fp_s], ok_f and ok_s
    if isinstance(value, functools.partial):
        fp_f, ok_f = _value_fingerprint(value.func, depth + 1, memo)
        fp_a, ok_a = _value_fingerprint(value.args, depth + 1, memo)
        fp_k, ok_k = _value_fingerprint(value.keywords, depth + 1, memo)
        return ["partial", fp_f, fp_a, fp_k], ok_f and ok_a and ok_k
    if hasattr(value, "__wrapped__") and type(value).__name__ == "_lru_cache_wrapper":
        fp_w, ok_w = _value_fingerprint(value.__wrapped__, depth + 1, memo)
        return ["lru_cache", fp_w], ok_w
    if isinstance(
        value,
        (
            types.BuiltinFunctionType,
            types.BuiltinMethodType,
            types.MethodDescriptorType,
            types.WrapperDescriptorType,
            types.GetSetDescriptorType,
        ),
    ):
        return [
            "builtin",
            type(value).__name__,
            getattr(value, "__module__", None),
            getattr(value, "__qualname__", getattr(value, "__name__", repr(value))),
        ], True
    if isinstance(value, type):
        mod = getattr(value, "__module__", "") or ""
        return ["type", mod, value.__qualname__], _is_trusted_module(mod)
    if (
        isinstance(value, (types.GenericAlias, types.UnionType))
        or type(value).__module__ == "typing"
    ):
        return ["generic", repr(value)], True
    return None, True


def _singleton_fingerprint(slot: tuple[str, Any], value: Any) -> tuple[list[Any], bool]:
    vtype = type(value)
    if not _is_trusted_module(vtype.__module__):
        return ["ephemeral", vtype.__module__, vtype.__qualname__, id(value)], False
    with _PCC_LOCK:
        first = _INITIAL_SINGLETON_IDS.setdefault(slot, id(value))
    if id(value) == first:
        return [
            "singleton",
            slot[0],
            str(slot[1]),
            vtype.__module__,
            vtype.__qualname__,
        ], True
    return ["rebound_singleton", slot[0], str(slot[1]), id(value)], False


def _primitive_fingerprint(value: Any) -> list[Any] | None:
    if value is None or isinstance(value, (bool, int, str)):
        return ["lit", type(value).__name__, value]
    if isinstance(value, float):
        return ["float", repr(value)]
    if isinstance(value, bytes):
        return ["bytes", hashlib.sha256(value).hexdigest()]
    if isinstance(value, PurePath):
        return ["path", type(value).__name__, value.as_posix()]
    if isinstance(value, re.Pattern):
        return ["re", value.pattern, value.flags]
    if isinstance(value, types.ModuleType):
        return ["mod", value.__name__, getattr(value, "__file__", None)]
    return None


def _value_fingerprint(
    value: Any,
    depth: int = 0,
    memo: dict[int, tuple[Any, bool]] | None = None,
    slot: tuple[str, Any] | None = None,
) -> tuple[Any, bool]:
    prim = _primitive_fingerprint(value)
    if prim is not None:
        return prim, True
    if depth >= 5:
        return ["depth_cap", type(value).__qualname__], True
    vid = id(value)
    if memo is not None and slot is None and vid in memo:
        return memo[vid]
    active_memo = memo if memo is not None else {}
    res, ok = _callable_or_type_fingerprint(value, depth, active_memo)
    if res is None:
        res, ok = _container_fingerprint(value, depth, active_memo)
    if res is None:
        if slot is not None:
            return _singleton_fingerprint(slot, value)
        return [
            "ephemeral",
            type(value).__module__,
            type(value).__qualname__,
            vid,
        ], False
    if memo is not None and slot is None:
        memo[vid] = (res, ok)
    return res, ok


def _owner_attr_fingerprint(
    owner_name: str, name: str, value: Any, memo: dict[int, tuple[Any, bool]]
) -> tuple[Any, bool]:
    if name == "__builtins__":
        if value is builtins.__dict__:
            return ["builtins_dict"], True
        fp, _ = _value_fingerprint(value, 1, memo)
        return ["custom_builtins", fp], False
    if name in ("__loader__", "__spec__"):
        return [
            "import_meta",
            type(value).__qualname__,
            getattr(value, "name", None),
            getattr(value, "origin", getattr(value, "path", None)),
        ], True
    if (
        type(value) is object
        or isinstance(value, OrderedDict)
        or type(value).__name__ in ("RLock", "lock", "Lock")
    ):
        return _singleton_fingerprint((owner_name, name), value)
    return _value_fingerprint(value, 0, memo, slot=(owner_name, name))


def stable_oracle_bindings_fingerprint(
    helpers: tuple[Any, ...], owners: tuple[Any, ...]
) -> tuple[str, str, bool]:
    """Compute cross-process deterministic digests that still catch monkeypatches."""
    memo: dict[int, tuple[Any, bool]] = {}
    eligible = True
    helper_fps: list[Any] = []
    # The same helpers occur in many contracts. Encode each object once per call,
    # retaining order and multiplicity without caching mutable state across calls.
    positions: dict[int, int] = {}
    for idx, helper in enumerate(helpers):
        first = positions.setdefault(id(helper), idx)
        if first != idx:
            helper_fps.append(first)
            continue
        fp, ok = _value_fingerprint(helper, 0, memo, slot=("helper", idx))
        helper_fps.append(fp)
        eligible = eligible and ok
    binding_fps: list[Any] = []
    for owner in owners:
        for name, value in sorted(vars(owner).items()):
            fp, ok = _owner_attr_fingerprint(owner.__name__, name, value, memo)
            binding_fps.append([owner.__name__, name, fp])
            eligible = eligible and ok
    h_sha = hashlib.sha256(
        json.dumps(helper_fps, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    b_sha = hashlib.sha256(
        json.dumps(binding_fps, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return h_sha, b_sha, eligible


def _distinct_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("Duplicate field in cache entry")
    return row


def _is_link_or_reparse(path: Path) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    return bool(
        stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0) & 0x400)
    )


_ENGINE_DIGEST_CACHE: str | None = None


def _engine_digest() -> str:
    global _ENGINE_DIGEST_CACHE
    if _ENGINE_DIGEST_CACHE is not None:
        return _ENGINE_DIGEST_CACHE
    pkg_dir = Path(__file__).resolve().parent
    digest = hashlib.sha256(b"cf.project-context-engine.v1\0")
    for source in sorted(pkg_dir.rglob("*.py")):
        digest.update(source.relative_to(pkg_dir).as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(source.read_bytes()).digest())
    _ENGINE_DIGEST_CACHE = digest.hexdigest()
    return _ENGINE_DIGEST_CACHE


def _disk_key(namespace: str, logical_key: str) -> str:
    raw = f"{namespace}\0{_engine_digest()}\0{logical_key}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _namespace_dir(namespace: str, *, create: bool = False) -> Path | None:
    if namespace not in _NAMESPACES:
        return None
    with _PCC_LOCK:
        if _PCC_DISK_DISABLED:
            return None
    base = _static_scan_cache_dir()
    if base is None or _is_link_or_reparse(base):
        return None
    subdir = base / _NAMESPACES[namespace][0]
    if create:
        try:
            base.mkdir(mode=0o700, parents=True, exist_ok=True)
            if _is_link_or_reparse(base):
                return None
            subdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError:
            return None
    if not subdir.is_dir() or _is_link_or_reparse(subdir):
        return None
    return subdir


def _prune_namespace(subdir: Path, prefix: str, max_entries: int) -> None:
    pattern = re.compile(rf"^{re.escape(prefix)}[0-9a-f]{{64}}\.json$")
    try:
        entries = [
            p
            for p in subdir.iterdir()
            if pattern.fullmatch(p.name) and not _is_link_or_reparse(p) and p.is_file()
        ]
    except OSError:
        return
    if len(entries) <= max_entries:
        return
    entries.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
    for old in entries[max_entries:]:
        try:
            old.unlink(missing_ok=True)
        except OSError:
            pass


def project_context_cache_clear(*, disable_disk: bool = False) -> None:
    """Reset cache statistics and optionally disable disk reads/writes for isolation."""
    global _PCC_DISK_DISABLED
    with _PCC_LOCK:
        _PCC_DISK_DISABLED = bool(disable_disk)
        for key in _PCC_STATS:
            _PCC_STATS[key] = 0


def project_context_cache_stats() -> dict[str, Any]:
    """Return bounded disk cache counts and hit/miss/tamper counters."""
    counts: dict[str, int] = {}
    base = _static_scan_cache_dir()
    for ns, (sub, prefix, _schema, _max_b, _max_e) in _NAMESPACES.items():
        n = 0
        if base is not None and not _is_link_or_reparse(base):
            folder = base / sub
            if folder.is_dir() and not _is_link_or_reparse(folder):
                pat = re.compile(rf"^{re.escape(prefix)}[0-9a-f]{{64}}\.json$")
                try:
                    n = sum(
                        1
                        for p in folder.iterdir()
                        if pat.fullmatch(p.name)
                        and not _is_link_or_reparse(p)
                        and p.is_file()
                    )
                except OSError:
                    n = 0
        counts[f"{ns}_disk_entries"] = n
    with _PCC_LOCK:
        snap = dict(_PCC_STATS)
        disabled = _PCC_DISK_DISABLED
    return {
        **counts,
        **snap,
        "disk_disabled": disabled,
        "engine_sha256_prefix": _engine_digest()[:12],
    }


def _read_regular_bounded(entry: Path, max_bytes: int) -> bytes:
    last_err: OSError | None = None
    for attempt in range(4):
        try:
            if _is_link_or_reparse(entry):
                raise ValueError("symlink cache entry")
            info = entry.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
                raise ValueError("invalid size or type")
            with entry.open("rb") as stream:
                raw = stream.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError("oversized entry")
            return raw
        except PermissionError as exc:
            last_err = exc
            if attempt < 3:
                time.sleep(0.002 * (attempt + 1))
                continue
            raise
    assert last_err is not None
    raise last_err


def _atomic_replace(tmp_path: Path, dest: Path) -> None:
    for attempt in range(4):
        try:
            os.replace(tmp_path, dest)
            return
        except PermissionError:
            if attempt < 3:
                time.sleep(0.002 * (attempt + 1))
                continue
            raise


def _scan_auth_key(workspace):
    """Never trust a key in the checkout or in the configurable cache directory."""
    home = Path.home().resolve() / ".factoryline"
    if home.resolve() != home or home.is_relative_to(workspace):
        return None
    home.mkdir(mode=0o700, exist_ok=True, parents=True)
    path = home / "python-scan-v1.key"
    try:
        with os.fdopen(
            os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                0o600,
            ),
            "wb",
        ) as f:
            f.write(os.urandom(32))
    except FileExistsError:
        pass
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or path.resolve() != path:
        return None
    if os.name != "nt" and (meta.st_uid != os.getuid() or meta.st_mode & 0o077):
        return None
    key = path.read_bytes() if meta.st_size == 32 else b""
    return key if len(key) == 32 else None


def _context_auth_tag(dkey: str, encoded: bytes) -> str:
    """Authenticate both the request identity and result outside the shared cache."""
    key = _scan_auth_key(Path.cwd().resolve())
    if key is None:
        raise ValueError("No trusted context cache key")
    message = b"factory.project-context.v2\0" + dkey.encode("ascii") + encoded
    return hmac.digest(key, message, "sha256").hex()


def _verified_context_payload(doc, schema, dkey, logical_key):
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != schema
        or doc.get("key") != dkey
        or doc.get("logical_key") != logical_key
        or not isinstance(doc.get("payload"), dict)
        or not _PCC_SHA64.fullmatch(str(doc.get("payload_sha256", "")))
    ):
        raise ValueError("invalid envelope")
    payload = doc["payload"]
    encoded = canonical_ascii_json_compat_bytes(payload)
    if hashlib.sha256(encoded).hexdigest() != doc[
        "payload_sha256"
    ] or not hmac.compare_digest(
        _context_auth_tag(dkey, encoded), doc.get("auth_tag", "")
    ):
        raise ValueError("context cache authentication failed")
    return payload


def read_disk_cache(namespace: str, logical_key: str) -> dict[str, Any] | None:
    """Read and cryptographically verify one cached payload; fail closed to None."""
    if not _persistent_key(logical_key):
        return None
    subdir = _namespace_dir(namespace, create=False)
    if subdir is None:
        return None
    _sub, prefix, schema, max_bytes, _max_entries = _NAMESPACES[namespace]
    dkey = _disk_key(namespace, logical_key)
    entry = subdir / f"{prefix}{dkey}.json"
    if not entry.exists():
        with _PCC_LOCK:
            _PCC_STATS["disk_misses"] += 1
        return None
    try:
        raw = _read_regular_bounded(entry, max_bytes)
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_distinct_fields)
        payload = _verified_context_payload(doc, schema, dkey, logical_key)
        with _PCC_LOCK:
            _PCC_STATS["disk_hits"] += 1
        return payload
    except (OSError, UnicodeError, ValueError, TypeError, RuntimeError):
        with _PCC_LOCK:
            _PCC_STATS["disk_misses"] += 1
            _PCC_STATS["tamper_rejects"] += 1
        return None


def write_disk_cache(namespace: str, logical_key: str, payload: dict[str, Any]) -> bool:
    """Atomically persist one canonical, SHA-256-sealed payload under the cache dir."""
    if not _persistent_key(logical_key) or not isinstance(payload, dict):
        return False
    subdir = _namespace_dir(namespace, create=True)
    if subdir is None:
        return False
    _sub, prefix, schema, max_bytes, max_entries = _NAMESPACES[namespace]
    dkey = _disk_key(namespace, logical_key)
    try:
        payload_bytes = canonical_ascii_json_compat_bytes(payload)
        entry = {
            "schema": schema,
            "key": dkey,
            "logical_key": logical_key,
            "payload_sha256": hashlib.sha256(payload_bytes).hexdigest(),
            "auth_tag": _context_auth_tag(dkey, payload_bytes),
            "payload": payload,
        }
        raw = canonical_ascii_json_compat_bytes(entry)
        if len(raw) > max_bytes:
            return False
        dest = subdir / f"{prefix}{dkey}.json"
        if _is_link_or_reparse(dest):
            return False
        tmp_path = subdir / f".{prefix}{os.urandom(12).hex()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(tmp_path, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
            _atomic_replace(tmp_path, dest)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        _prune_namespace(subdir, prefix, max_entries)
        with _PCC_LOCK:
            _PCC_STATS["disk_stores"] += 1
        return True
    except (OSError, TypeError, ValueError, RuntimeError):
        return False


def decode_oracle_cache_document(
    document: dict[str, Any], decode_context: Any, decode_structural: Any
) -> tuple[dict[Path, Any], list[Any]]:
    """Decode one verified oracle context cache payload into live structures."""
    contexts = {
        Path(item["path"]): decode_context(item, decode_structural)
        for item in document["contexts"]
    }
    return contexts, document["edges"]


def encode_oracle_cache_document(
    contexts: dict[Path, Any],
    edges: list[Any],
    encode_context: Any,
    encode_structural: Any,
) -> tuple[dict[str, Any], str]:
    """Encode oracle contexts and edges into canonical dict and JSON string."""
    rows = [
        encode_context(path, context, encode_structural)
        for path, context in sorted(contexts.items(), key=lambda item: str(item[0]))
    ]
    document = {"contexts": rows, "edges": edges}
    return document, json.dumps(document, sort_keys=True, separators=(",", ":"))


def disk_runtime_clean(mem_cache: Any, expected_mem_cache: Any) -> bool:
    """Skip cross-process disk cache when tests monkeypatch cache dicts or ast.parse."""
    if mem_cache is not expected_mem_cache:
        return False
    return (
        ast.parse is _STOCK_PARSE
        and _STOCK_PARSE_CODE is not None
        and getattr(ast.parse, "__code__", None) is _STOCK_PARSE_CODE
        and not hasattr(ast.parse, "__wrapped__")
        and getattr(ast.parse, "__module__", None) == "ast"
        and getattr(ast.parse, "__name__", None) == "parse"
    )


def read_oracle_disk_document(
    key: str, mem_cache: Any, expected_mem_cache: Any
) -> tuple[dict[str, Any], str] | None:
    """Read verified oracle cache document if runtime is clean, returning (doc, json)."""
    if not disk_runtime_clean(mem_cache, expected_mem_cache):
        return None
    doc = read_disk_cache("oracle", key)
    if doc is None:
        return None
    return doc, json.dumps(doc, sort_keys=True, separators=(",", ":"))


def oracle_cache_fetch_mem(
    cache: OrderedDict[str, tuple[Any, int, float]],
    total_bytes: int,
    key: str,
    ttl_seconds: float,
    now: float,
) -> tuple[Any | None, int]:
    """Pop expired or return live oracle memory cache entry, updating byte count."""
    cached = cache.get(key)
    if cached is None:
        return None, total_bytes
    payload, size, created = cached
    if now - created > ttl_seconds:
        cache.pop(key, None)
        return None, total_bytes - size
    cache.move_to_end(key)
    return payload, total_bytes


def oracle_cache_decode_payload(
    key: str,
    payload: Any | None,
    mem_cache: Any,
    expected_mem_cache: Any,
    validate_native: Any,
    store_mem: Any,
    decode_context: Any,
    decode_structural: Any,
) -> tuple[dict[Path, Any], list[Any]]:
    """Verify native memory payload or load verified disk document and decode."""
    if payload is None:
        hit = read_oracle_disk_document(key, mem_cache, expected_mem_cache)
        if hit is None:
            raise KeyError("miss")
        document, raw_json = hit
        store_mem(key, raw_json)
    elif not validate_native(payload, key):
        raise ValueError("oracle cache payload is not native or current")
    else:
        document = json.loads(payload)
    return decode_oracle_cache_document(document, decode_context, decode_structural)


def oracle_cache_store_module(
    mod: Any, key: str, encoded: str, now: float | None = None
) -> None:
    """Insert one native oracle payload into review_audits bounded memory cache."""
    payload = mod.integrity.NativeOraclePayload(encoded, key)
    size = len(payload.encode("utf-8")) + len(key) + 32
    ts = time.monotonic() if now is None else now
    with mod._ORACLE_CONTEXT_CACHE_LOCK:
        mod._ORACLE_CONTEXT_CACHE_BYTES = evict_oracle_mem_cache(
            mod._ORACLE_CONTEXT_CACHE,
            mod._ORACLE_CONTEXT_CACHE_BYTES,
            key,
            payload,
            size,
            mod.MAX_ORACLE_CONTEXT_CACHE_ENTRIES,
            mod.MAX_ORACLE_CONTEXT_CACHE_BYTES,
            ts,
        )


def oracle_cache_read_module(
    mod: Any, key: str, now: float, decode_context: Any, decode_structural: Any
) -> tuple[dict[Path, Any], list[Any]] | None:
    """Read and verify oracle context from memory or cross-process disk cache."""
    with mod._ORACLE_CONTEXT_CACHE_LOCK:
        payload, mod._ORACLE_CONTEXT_CACHE_BYTES = oracle_cache_fetch_mem(
            mod._ORACLE_CONTEXT_CACHE,
            mod._ORACLE_CONTEXT_CACHE_BYTES,
            key,
            mod.ORACLE_CONTEXT_CACHE_TTL_SECONDS,
            now,
        )
    try:
        result = oracle_cache_decode_payload(
            key,
            payload,
            mod._ORACLE_CONTEXT_CACHE,
            mod._ORACLE_CONTEXT_CACHE_ORIGINAL,
            mod.integrity.NativeOraclePayload.valid,
            lambda k, raw: oracle_cache_store_module(mod, k, raw, now),
            decode_context,
            decode_structural,
        )
        with mod._ORACLE_CONTEXT_CACHE_LOCK:
            mod._ORACLE_CONTEXT_CACHE_HITS += 1
        return result
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        with mod._ORACLE_CONTEXT_CACHE_LOCK:
            removed = mod._ORACLE_CONTEXT_CACHE.pop(key, None)
            mod._ORACLE_CONTEXT_CACHE_BYTES -= removed[1] if removed is not None else 0
            mod._ORACLE_CONTEXT_CACHE_MISSES += 1
        return None


def oracle_cache_write_module(
    mod: Any,
    key: str,
    contexts: dict[Path, Any],
    edges: list[Any],
    now: float,
    encode_context: Any,
    encode_structural: Any,
    capture: Path | None = None,
) -> None:
    """Encode, persist to disk if runtime is clean, and store in memory cache."""
    if capture is not None:
        contexts = {path.relative_to(capture): row for path, row in contexts.items()}
    encoded = write_oracle_disk_document(
        key,
        contexts,
        edges,
        encode_context,
        encode_structural,
        mod._ORACLE_CONTEXT_CACHE,
        mod._ORACLE_CONTEXT_CACHE_ORIGINAL,
        capture,
    )
    if encoded is not None:
        oracle_cache_store_module(mod, key, encoded, now)


def evict_oracle_mem_cache(
    cache: OrderedDict[str, tuple[Any, int, float]],
    total_bytes: int,
    key: str,
    payload: Any,
    size: int,
    max_entries: int,
    max_bytes: int,
    now: float,
) -> int:
    """Insert one oracle payload into bounded LRU memory cache, returning new byte total."""
    if size > max_bytes:
        return total_bytes
    prev = cache.pop(key, None)
    if prev is not None:
        total_bytes -= prev[1]
    cache[key] = (payload, size, now)
    total_bytes += size
    while len(cache) > max_entries or total_bytes > max_bytes:
        total_bytes -= cache.popitem(last=False)[1][1]
    return total_bytes


def write_oracle_disk_document(
    key: str,
    contexts: dict[Path, Any],
    edges: list[Any],
    encode_context: Any,
    encode_structural: Any,
    mem_cache: Any,
    expected_mem_cache: Any,
    capture: Path | None = None,
) -> str | None:
    """Encode oracle cache document, persist to disk if runtime is clean, return JSON."""
    document, encoded = encode_oracle_cache_document(
        contexts, edges, encode_context, encode_structural
    )
    # A nested absolute path could point at a deleted previous capture.
    if capture is not None and capture.name in encoded:
        return None
    if disk_runtime_clean(mem_cache, expected_mem_cache):
        write_disk_cache("oracle", key, document)
    return encoded


def write_db_disk_cache_bytes(
    logical_key: str,
    serialized: bytes,
    *,
    mem_cache: Any = None,
    expected_mem_cache: Any = None,
) -> bool:
    """Safely decode JSON bytes and persist a DB context entry if runtime is unpatched."""
    if not disk_runtime_clean(mem_cache, expected_mem_cache):
        return False
    if not isinstance(serialized, (bytes, bytearray)) or len(serialized) > 4_000_000:
        return False
    try:
        doc = json.loads(serialized.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        return False
    if not isinstance(doc, dict):
        return False
    return write_disk_cache("db", logical_key, doc)


# --- Bounded hash-bound cross-module DDL schema index ---

_DDL_IGNORED_PARTS = frozenset(
    {
        ".git",
        ".factory",
        ".venv",
        "venv",
        "build",
        "dist",
        "tmp",
        "vendor",
        "site-packages",
        "__pycache__",
        "node_modules",
    }
)
_DDL_DB_IMPORTS = frozenset(
    {
        "sqlite3",
        "aiosqlite",
        "apsw",
        "sqlalchemy",
        "sqlmodel",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "pymysql",
        "mysql",
        "duckdb",
        "peewee",
        "tortoise",
        "django",
    }
)
_DDL_EXEC_METHODS = frozenset({"execute", "executescript", "executemany"})
_MAX_IMPORT_DEPTH = 2
_MAX_MODULES = 16
_MAX_TOTAL_BYTES = 2 * 1024 * 1024
_MAX_SINGLE_BYTES = 1 * 1024 * 1024
_UNRESOLVED_PREFIX = "query_table_unresolved:"
_CONFLICT_PREFIX = "query_table_schema_conflict:"


def _safe_candidate_file(root: Path, root_resolved: Path, rel: str) -> bool:
    target = root / rel
    try:
        if target.is_symlink() or not target.is_file():
            return False
        return target.resolve().is_relative_to(root_resolved)
    except OSError:
        return False


def _type_checking_aliases(tree: ast.AST) -> set[str]:
    names = {"TYPE_CHECKING"}
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.ImportFrom) and node.module in {
            "typing",
            "typing_extensions",
        }:
            for alias in node.names:
                if alias.name == "TYPE_CHECKING":
                    names.add(alias.asname or alias.name)
    return names


def _static_bool_condition(test: ast.AST, tc_names: set[str]) -> bool | None:
    if isinstance(test, ast.Constant):
        return bool(test.value)
    if isinstance(test, ast.Name) and test.id in tc_names:
        return False
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return False
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = _static_bool_condition(test.operand, tc_names)
        return None if inner is None else (not inner)
    if isinstance(test, ast.BoolOp):
        vals = [_static_bool_condition(v, tc_names) for v in test.values]
        if isinstance(test.op, ast.And):
            if any(v is False for v in vals):
                return False
            return True if all(v is True for v in vals) else None
        if isinstance(test.op, ast.Or):
            if any(v is True for v in vals):
                return True
            return False if all(v is False for v in vals) else None
    return None


def _child_statement_lists(stmt: ast.AST, tc_names: set[str]) -> list[list[ast.stmt]]:
    if isinstance(stmt, ast.If):
        cond = _static_bool_condition(stmt.test, tc_names)
        if cond is False:
            return [stmt.orelse]
        return [stmt.body] if cond is True else [stmt.body, stmt.orelse]
    if isinstance(stmt, ast.While):
        cond = _static_bool_condition(stmt.test, tc_names)
        return [stmt.orelse] if cond is False else [stmt.body, stmt.orelse]
    lists = [
        sub
        for attr in ("body", "orelse", "finalbody")
        if isinstance((sub := getattr(stmt, attr, None)), list)
    ]
    for group in ("handlers", "cases"):
        for item in getattr(stmt, group, ()) or ():
            if isinstance(getattr(item, "body", None), list):
                lists.append(item.body)
    return lists


def _iter_live_statements(stmts: list[ast.stmt], tc_names: set[str]) -> list[ast.stmt]:
    out: list[ast.stmt] = []
    stack: list[list[ast.stmt]] = [list(stmts)]
    while stack:
        block = stack.pop()
        for stmt in block:
            out.append(stmt)
            for child in reversed(_child_statement_lists(stmt, tc_names)):
                if child:
                    stack.append(child)
    return out


def _import_stems(
    importer_rel: str, module: str | None, level: int, names: list[str]
) -> list[list[str]]:
    parts = list(PurePosixPath(importer_rel).parts[:-1])
    if level > 0:
        up = level - 1
        if up > len(parts):
            return []
        base_parts = parts[: len(parts) - up] if up else parts
    else:
        base_parts = []
    mod_parts = [p for p in (module or "").split(".") if p]
    stems: list[list[str]] = [base_parts + mod_parts] if mod_parts else []
    for name in names:
        if name and name != "*":
            stems.append(base_parts + mod_parts + [name])
    return stems


def _resolve_import_candidates(
    root: Path, importer_rel: str, module: str | None, level: int, names: list[str]
) -> list[str]:
    candidates: list[str] = []
    root_resolved = root.resolve()
    for stem in _import_stems(importer_rel, module, level, names):
        if not stem or any(p in _DDL_IGNORED_PARTS or p in {".", ".."} for p in stem):
            continue
        for suffix in (".py", "/__init__.py"):
            rel = "/".join(stem) + suffix
            if _safe_candidate_file(root, root_resolved, rel):
                candidates.append(rel)
    return candidates


def _node_import_candidates(root: Path, rel: str, node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        out: list[str] = []
        for alias in node.names:
            out.extend(_resolve_import_candidates(root, rel, alias.name, 0, []))
        return out
    if isinstance(node, ast.ImportFrom):
        names = [alias.name for alias in node.names]
        return _resolve_import_candidates(
            root, rel, node.module, node.level or 0, names
        )
    return []


def _static_imports(
    root: Path, rel: str, raw: bytes, tree: ast.AST | None
) -> list[str]:
    parsed = tree
    if parsed is None:
        try:
            parsed = ast.parse(raw.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, SyntaxError):
            return []
    tc_names = _type_checking_aliases(parsed)
    found: list[str] = []
    seen: set[str] = set()
    for stmt in _iter_live_statements(list(getattr(parsed, "body", ())), tc_names):
        for cand in _node_import_candidates(root, rel, stmt):
            if cand not in seen:
                seen.add(cand)
                found.append(cand)
    return found


def _collect_imported_ddl_for_file(
    root: Path,
    seed_rel: str,
    selected: dict[str, bytes],
    trees: dict[str, ast.AST] | None,
    read_source: Callable[[Path, str], bytes],
    iq: Any,
    read_cache: dict[str, tuple[bytes, str] | None],
) -> dict[str, tuple[bytes, str]]:
    visited = {seed_rel}
    queue: list[tuple[str, bytes, ast.AST | None, int]] = [
        (seed_rel, selected[seed_rel], (trees or {}).get(seed_rel), 0)
    ]
    ddl_modules: dict[str, tuple[bytes, str]] = {}
    examined, total_bytes = 0, 0
    while queue and examined < _MAX_MODULES and total_bytes < _MAX_TOTAL_BYTES:
        rel, raw, tree, depth = queue.pop(0)
        if depth >= _MAX_IMPORT_DEPTH:
            continue
        for cand in _static_imports(root, rel, raw, tree):
            if cand in visited or cand in selected or examined >= _MAX_MODULES:
                continue
            visited.add(cand)
            if cand not in read_cache:
                read_cache[cand] = _read_bounded_candidate(root, cand, read_source)
            entry = read_cache[cand]
            if entry is None:
                continue
            cand_raw, digest = entry
            if total_bytes + len(cand_raw) > _MAX_TOTAL_BYTES:
                continue
            examined += 1
            total_bytes += len(cand_raw)
            if iq._db_source_creates_table(cand_raw):
                ddl_modules[cand] = (cand_raw, digest)
            elif depth + 1 < _MAX_IMPORT_DEPTH:
                queue.append((cand, cand_raw, None, depth + 1))
    return ddl_modules


def _read_bounded_candidate(
    root: Path, cand: str, read_source: Callable[[Path, str], bytes]
) -> tuple[bytes, str] | None:
    try:
        cand_raw = read_source(root, cand)
    except Exception:  # noqa: BLE001 - safe bounded skip of unreadable candidate
        return None
    if not isinstance(cand_raw, bytes) or len(cand_raw) > _MAX_SINGLE_BYTES:
        return None
    return cand_raw, hashlib.sha256(cand_raw).hexdigest()


def _module_imports_db_driver(live_stmts: list[ast.stmt]) -> bool:
    for stmt in live_stmts:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name.split(".", 1)[0] in _DDL_DB_IMPORTS:
                    return True
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            if stmt.module.split(".", 1)[0] in _DDL_DB_IMPORTS:
                return True
    return False


def _static_str_expr(
    expr: ast.AST, str_vars: dict[str, str], depth: int = 0
) -> str | None:
    if depth > 8:
        return None
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.Name):
        return str_vars.get(expr.id)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left = _static_str_expr(expr.left, str_vars, depth + 1)
        right = _static_str_expr(expr.right, str_vars, depth + 1)
        if left is not None and right is not None:
            return left + right
    return None


def _collect_str_assignments(live_stmts: list[ast.stmt]) -> dict[str, str]:
    bindings: dict[str, str] = {}
    ambiguous: set[str] = set()
    for stmt in live_stmts:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if isinstance(target, ast.Name):
                val = _static_str_expr(stmt.value, bindings)
                if val is not None and target.id not in ambiguous:
                    if target.id in bindings and bindings[target.id] != val:
                        bindings.pop(target.id, None)
                        ambiguous.add(target.id)
                    else:
                        bindings[target.id] = val
    return bindings


def _stmt_direct_expr_roots(stmt: ast.stmt) -> list[ast.AST]:
    """Return expression subtrees directly owned by stmt without child statement bodies."""
    if isinstance(stmt, ast.Expr):
        return [] if isinstance(stmt.value, ast.Constant) else [stmt.value]
    if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Return)):
        return [stmt.value] if stmt.value is not None else []
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return [item.context_expr for item in stmt.items]
    if isinstance(stmt, (ast.For, ast.AsyncFor)):
        return [stmt.iter]
    if isinstance(stmt, (ast.If, ast.While, ast.Assert)):
        return [stmt.test]
    return []


def _call_ddl_literal(node: ast.AST, str_vars: dict[str, str], iq: Any) -> str | None:
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    if not (isinstance(func, ast.Attribute) and func.attr in _DDL_EXEC_METHODS):
        return None
    arg = node.args[0] if node.args else _sql_keyword_arg(node)
    if arg is None:
        return None
    text = _static_str_expr(arg, str_vars)
    if text is None or len(text) > 256 * 1024 or not iq._DB_CREATES_TABLE.search(text):
        return None
    return text


def _executed_ddl_literals(live_stmts: list[ast.stmt], iq: Any) -> list[str]:
    str_vars = _collect_str_assignments(live_stmts)
    sqls: list[str] = []
    seen: set[str] = set()
    for stmt in live_stmts:
        for root_expr in _stmt_direct_expr_roots(stmt):
            for node in ast.walk(root_expr):
                text = _call_ddl_literal(node, str_vars, iq)
                if text is not None and text not in seen:
                    seen.add(text)
                    sqls.append(text)
    return sqls


def _sql_keyword_arg(call: ast.Call) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg in {"sql", "statement", "sql_script"}:
            return kw.value
    return None


def _table_signature(table: dict[str, Any]) -> tuple[tuple[str, str, bool], ...]:
    cols = table.get("columns") or []
    return tuple(
        sorted(
            (
                str(c.get("name") or ""),
                str(c.get("type") or "").upper(),
                bool(c.get("nullable", True)),
            )
            for c in cols
            if isinstance(c, dict)
        )
    )


def _extract_module_ddl_tables(
    rel: str, raw: bytes, digest: str, dialect: str, iq: Any
) -> tuple[dict[str, dict[str, Any]], set[str]]:
    """Extract validated CREATE TABLE schemas from proven executed DDL calls only."""
    parser = iq._db_load_parser()
    if parser is None:
        return {}, set()
    sqlglot, exp, _version = parser
    try:
        tree = ast.parse(raw.decode("utf-8", errors="strict"), filename=rel)
    except (UnicodeDecodeError, SyntaxError):
        return {}, set()
    tc_names = _type_checking_aliases(tree)
    live_stmts = _iter_live_statements(list(tree.body), tc_names)
    if not _module_imports_db_driver(live_stmts):
        return {}, set()
    tables: dict[str, dict[str, Any]] = {}
    sigs: dict[str, tuple[tuple[str, str, bool], ...]] = {}
    conflicts: set[str] = set()
    for text in _executed_ddl_literals(live_stmts, iq):
        call_tables: dict[str, dict[str, Any]] = {}
        iq._db_read_sql(
            rel, text, digest, sqlglot, exp, dialect, call_tables, [], [], []
        )
        for tname, table in call_tables.items():
            sig = _table_signature(table)
            if tname in sigs and sigs[tname] != sig:
                conflicts.add(tname)
                tables.pop(tname, None)
            elif tname not in conflicts:
                sigs[tname] = sig
                tables[tname] = table
    return tables, conflicts


def _resolve_file_tables(
    ddl_modules: dict[str, tuple[bytes, str]],
    unresolved: set[str],
    base_tables: dict[str, dict[str, Any]],
    dialect: str,
    iq: Any,
    extract_cache: dict[tuple[str, str], tuple[dict[str, dict[str, Any]], set[str]]],
) -> tuple[dict[str, dict[str, Any]], set[str], list[tuple[str, bytes, str]]]:
    candidates: dict[str, list[tuple[str, bytes, str, dict[str, Any]]]] = {}
    conflicts: set[str] = set()
    for rel, (raw, digest) in sorted(ddl_modules.items()):
        ckey = (rel, digest)
        if ckey not in extract_cache:
            extract_cache[ckey] = _extract_module_ddl_tables(
                rel, raw, digest, dialect, iq
            )
        mod_tables, mod_conflicts = extract_cache[ckey]
        conflicts.update(mod_conflicts & unresolved)
        for tname, table in mod_tables.items():
            if tname in unresolved:
                candidates.setdefault(tname, []).append((rel, raw, digest, table))
    resolved = dict(base_tables)
    used_modules: dict[str, tuple[bytes, str]] = {}
    for tname, defs in sorted(candidates.items()):
        if tname in conflicts:
            continue
        all_sigs = {_table_signature(tbl) for _, _, _, tbl in defs}
        if tname in base_tables:
            all_sigs.add(_table_signature(base_tables[tname]))
        if len(all_sigs) > 1:
            conflicts.add(tname)
            resolved.pop(tname, None)
            continue
        rel, raw, digest, table = defs[0]
        resolved[tname] = table
        for mrel, mraw, mdig, _ in defs:
            used_modules[mrel] = (mraw, mdig)
    return (
        resolved,
        conflicts,
        [(r, b, d) for r, (b, d) in sorted(used_modules.items())],
    )


def _seed_files_for_unresolved(
    queries: list[Any], selected: dict[str, bytes], unresolved: set[str]
) -> list[str]:
    return sorted(
        {
            q["source"]["path"]
            for q in queries
            if isinstance(q, dict)
            and not q.get("private_schema_only")
            and not q.get("schema_unknown")
            and isinstance(q.get("source"), dict)
            and q["source"].get("path") in selected
            and (set(q.get("tables") or ()) & unresolved)
        }
    )


def _group_queries_by_path(queries: list[Any]) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = {}
    for query in queries:
        src = query.get("source") if isinstance(query, dict) else None
        path = src.get("path", "") if isinstance(src, dict) else ""
        grouped.setdefault(path, []).append(query)
    return grouped


def _collect_per_file_ddl_resolutions(
    root: Path,
    seed_files: list[str],
    selected: dict[str, bytes],
    trees: dict[str, ast.AST] | None,
    unresolved: set[str],
    base_tables: dict[str, dict[str, Any]],
    dialect: str,
    read_source: Callable[[Path, str], bytes],
    iq: Any,
) -> tuple[
    dict[str, dict[str, dict[str, Any]]],
    dict[str, set[str]],
    dict[str, tuple[bytes, str]],
    dict[str, dict[str, Any]],
    set[str],
]:
    read_cache: dict[str, tuple[bytes, str] | None] = {}
    extract_cache: dict[
        tuple[str, str], tuple[dict[str, dict[str, Any]], set[str]]
    ] = {}
    file_tables: dict[str, dict[str, dict[str, Any]]] = {}
    file_conflicts: dict[str, set[str]] = {}
    consulted_map: dict[str, tuple[bytes, str]] = {}
    all_resolved = dict(base_tables)
    all_conflicts: set[str] = set()
    for seed_rel in seed_files:
        ddl_mods = _collect_imported_ddl_for_file(
            root, seed_rel, selected, trees, read_source, iq, read_cache
        )
        if not ddl_mods:
            continue
        ftables, fconflicts, used = _resolve_file_tables(
            ddl_mods, unresolved, base_tables, dialect, iq, extract_cache
        )
        file_tables[seed_rel] = ftables
        file_conflicts[seed_rel] = fconflicts
        all_conflicts.update(fconflicts)
        for mrel, mraw, mdig in used:
            consulted_map[mrel] = (mraw, mdig)
        for tname, tbl in ftables.items():
            if tname not in all_resolved and tname not in all_conflicts:
                all_resolved[tname] = tbl
    return file_tables, file_conflicts, consulted_map, all_resolved, all_conflicts


def _bind_consulted_modules(
    bindings: list[dict[str, Any]], consulted_map: dict[str, tuple[bytes, str]]
) -> None:
    seen_bound = {b["path"] for b in bindings if isinstance(b, dict) and "path" in b}
    for mrel, (mraw, mdig) in sorted(consulted_map.items()):
        if mrel not in seen_bound:
            seen_bound.add(mrel)
            bindings.append({"path": mrel, "sha256": mdig, "bytes": len(mraw)})


def _revalidate_scoped_queries(
    queries: list[Any],
    base_tables: dict[str, dict[str, Any]],
    file_tables: dict[str, dict[str, dict[str, Any]]],
    file_conflicts: dict[str, set[str]],
    dca: Any,
) -> list[str]:
    revalidated_gaps: list[str] = []
    for fpath, fqueries in _group_queries_by_path(queries).items():
        dca._db_validate_queries(
            file_tables.get(fpath, base_tables), fqueries, revalidated_gaps
        )
        for tname in sorted(file_conflicts.get(fpath, ())):
            revalidated_gaps.append(f"{_CONFLICT_PREFIX}{tname}")
    return revalidated_gaps


def _unresolved_tables(result, gaps):
    if not result or any("limit" in g or "discovery" in g for g in gaps):
        return [], set()
    result_gaps = list(result.get("gaps") or [])
    unresolved = {
        g[len(_UNRESOLVED_PREFIX) :]
        for g in result_gaps
        if isinstance(g, str) and g.startswith(_UNRESOLVED_PREFIX)
    }
    return result_gaps, unresolved


def _merge_query_gaps(previous, current):
    reconsidered = (_UNRESOLVED_PREFIX, "query_column_unresolved:", _CONFLICT_PREFIX)
    retained = {
        g for g in previous if not isinstance(g, str) or not g.startswith(reconsidered)
    }
    return sorted(retained.union(current))


def resolve_imported_ddl_tables(
    root: Path,
    selected: dict[str, bytes],
    trees: dict[str, ast.AST] | None,
    result: dict[str, Any],
    dialect: str,
    read_source: Callable[[Path, str], bytes],
    bindings: list[dict[str, Any]],
    gaps: list[str],
    iq: Any,
    dca: Any,
) -> list[str]:
    """Resolve missing query tables per file via live statically imported DDL modules."""
    result_gaps, unresolved = _unresolved_tables(result, gaps)
    if not unresolved:
        return []
    queries = result.get("queries") or []
    seed_files = _seed_files_for_unresolved(queries, selected, unresolved)
    if not seed_files:
        return []
    base_tables: dict[str, dict[str, Any]] = {
        t["name"]: t
        for t in (result.get("tables") or [])
        if isinstance(t, dict) and "name" in t
    }
    file_tables, file_conflicts, consulted_map, all_resolved, all_conflicts = (
        _collect_per_file_ddl_resolutions(
            root,
            seed_files,
            selected,
            trees,
            unresolved,
            base_tables,
            dialect,
            read_source,
            iq,
        )
    )
    if not consulted_map and not all_conflicts:
        return []
    _bind_consulted_modules(bindings, consulted_map)
    revalidated_gaps = _revalidate_scoped_queries(
        queries, base_tables, file_tables, file_conflicts, dca
    )
    merged_gaps = _merge_query_gaps(result_gaps, revalidated_gaps)
    for tname in all_conflicts:
        all_resolved.pop(tname, None)
    result["gaps"] = merged_gaps
    result["tables"] = [all_resolved[k] for k in sorted(all_resolved)]
    result["status"] = "INCOMPLETE" if merged_gaps else "COMPLETE"
    return sorted(consulted_map)
