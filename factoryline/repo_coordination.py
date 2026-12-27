"""Local repository boundaries and read-only, pinned-head coordination plans."""

from __future__ import annotations


from contextlib import contextmanager, suppress
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any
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


class UnknownCheckBase(ValueError):
    """Git could not select a commit for --since."""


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


_GIT = ("git", "--no-replace-objects", "-c", "core.fsmonitor=false")
_BASE = ("rev-parse", "--verify", "-q", "--end-of-options")


def _check_git(root, deadline, *args):
    try:
        result = subprocess.run(
            [*_GIT, *args],
            cwd=root,
            capture_output=True,
            timeout=_remaining(deadline),
            check=True,
        )
    except subprocess.SubprocessError as exc:
        if args[:-1] == _BASE and getattr(exc, "returncode", None) == 1:
            raise UnknownCheckBase("Check the --since base and retry.") from exc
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
    buffer = ["--buffer"] if mode == "--batch-command" else []
    args = [*_GIT, "cat-file", *buffer, mode]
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


_SAFE_DIFF = ("--no-ext-diff", "--no-textconv")
_LIVE_CHECK = re.compile(
    rb"\.factory/live(?:-[0-9a-f]{24})?/checks/operation-[0-9]{20}-(?:[0-9a-f]{16}-)?[0-9a-f]{32}\.json"
)


def _check_dirty(git, since):
    # Never exempt tracked edits, even under CF-owned output directories.
    tracked = ("diff", *_SAFE_DIFF, "HEAD") if since else ("diff-files",)
    if git(*tracked, "--name-only", "-z"):
        return True
    untracked = git(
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
    # Existing Live directories may predate the local ignore rule.
    return any(
        p and not _LIVE_CHECK.fullmatch(p) for p in os.fsencode(untracked).split(b"\0")
    )


_RAW_DIFF_OPTIONS = (*_SAFE_DIFF, "--no-renames", "--raw", "--no-abbrev", "-z")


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
    raw = _check_git(root, deadline, *_INDEX_DIFF)
    return _snapshot_data(head, head, raw, staged_rows)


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
    base = head
    if since:
        base = git(*_BASE, since + "^{commit}").decode().strip()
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


WORKSPACE_GIT_ERRORS = (OSError, ValueError, subprocess.TimeoutExpired)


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
