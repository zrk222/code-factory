"""Bounded, lazily loaded operational coordination CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from . import compat_sha, canonical_json_bytes
from .counterexample import CounterexampleError
from contextlib import ExitStack
import os
import stat
import time
import hashlib
import re
from . import canonical_json_bytes as _canonical  # noqa: F401 - module encoder contract
from . import canonical_sha as _sha
from . import CodedError

COMMAND_GROUP = "coordination"
OWNER = "coordination-maintainers"


def _add_template_args(template: Any) -> None:
    template.add_argument(
        "--root", default=".", help="accepted for consistency; templates read no files"
    )
    template.add_argument("--json", action="store_true")


def add_parser(sub: Any) -> None:
    """Register coordination boundaries without loading their ledgers."""
    operations = sub.add_parser(
        "operations-control",
        help="bind verified isolation, repro budgets, change envelopes, proof tiers, architecture zones, and local repository heads without dispatching work",
    )
    operations_sub = operations.add_subparsers(
        required=True, dest="operations_control_cmd"
    )
    template = operations_sub.add_parser(
        "template", help="render a secret-free operations-control manifest template"
    )
    _add_template_args(template)
    assess = operations_sub.add_parser(
        "assess", help="write one fail-closed local operations-control receipt"
    )
    assess.add_argument("--root", default=".")
    assess.add_argument(
        "--manifest",
        required=True,
        help="workspace-relative factory.operations-control-manifest.v1 JSON",
    )
    assess.add_argument(
        "--out", help="workspace-relative output below .factory/operations-control"
    )
    assess.add_argument("--json", action="store_true")
    status = operations_sub.add_parser(
        "status", help="read local operations-control receipt summaries"
    )
    status.add_argument("--root", default=".")
    status.add_argument("--json", action="store_true")

    lifecycle = sub.add_parser(
        "lifecycle",
        help="record or inspect local hash-linked harness lifecycle facts without dispatching an agent",
    )
    lifecycle_sub = lifecycle.add_subparsers(required=True, dest="lifecycle_cmd")
    template = lifecycle_sub.add_parser(
        "template", help="render a secret-free lifecycle event template"
    )
    _add_template_args(template)
    record = lifecycle_sub.add_parser(
        "record", help="append one hash-linked local lifecycle event"
    )
    record.add_argument("--root", default=".")
    record.add_argument(
        "--event",
        required=True,
        help="workspace-relative factory.lifecycle-event.v1 JSON",
    )
    record.add_argument(
        "--out", help="workspace-relative output below .factory/lifecycle"
    )
    record.add_argument("--json", action="store_true")
    status = lifecycle_sub.add_parser(
        "status", help="read local lifecycle run summaries"
    )
    status.add_argument("--root", default=".")
    status.add_argument("--json", action="store_true")

    boundary = sub.add_parser(
        "service-boundary",
        help="check declared action, service, adapter, and core boundaries for changed source without rewriting code",
    )
    boundary_sub = boundary.add_subparsers(required=True, dest="service_boundary_cmd")
    template = boundary_sub.add_parser(
        "template", help="render a secret-free service-boundary manifest template"
    )
    _add_template_args(template)
    check = boundary_sub.add_parser(
        "check",
        help="classify changed source and fail closed on declared boundary violations",
    )
    check.add_argument("--root", default=".")
    check.add_argument(
        "--manifest",
        required=True,
        help="workspace-relative factory.service-boundary-manifest.v1 JSON",
    )
    check.add_argument(
        "--changed",
        required=True,
        action="append",
        help="workspace-relative changed source path; repeat as needed",
    )
    check.add_argument("--json", action="store_true")

    repair = sub.add_parser(
        "repair-loop",
        help="bind one exact failure, consequence assessment, candidate, independent re-check, and named human review without attempting a repair",
    )
    repair_sub = repair.add_subparsers(required=True, dest="repair_loop_cmd")
    template = repair_sub.add_parser(
        "template",
        help="render a secret-free proof-gated repair-loop manifest template",
    )
    _add_template_args(template)
    assess = repair_sub.add_parser(
        "assess",
        help="write one immutable local repair-loop packet after binding all supplied evidence",
    )
    assess.add_argument("--root", default=".")
    assess.add_argument(
        "--manifest",
        required=True,
        help="workspace-relative factory.repair-loop-manifest.v1 JSON",
    )
    assess.add_argument(
        "--out", help="workspace-relative output below .factory/repair-loops"
    )
    assess.add_argument("--json", action="store_true")
    status = repair_sub.add_parser(
        "status",
        help="read bounded local repair-loop packets without running any candidate",
    )
    status.add_argument("--root", default=".")
    status.add_argument("--json", action="store_true")

    coordinate = sub.add_parser(
        "repo-coordinate",
        help="inspect a pinned multi-repository dependency order without changing any repository",
    )
    coordinate_sub = coordinate.add_subparsers(
        required=True, dest="repo_coordinate_cmd"
    )
    template = coordinate_sub.add_parser(
        "template",
        help="render a secret-free multi-repository coordination manifest template",
    )
    _add_template_args(template)
    plan = coordinate_sub.add_parser(
        "plan", help="derive a fail-closed sequential plan from pinned local Git heads"
    )
    plan.add_argument("--root", default=".")
    plan.add_argument(
        "--manifest",
        required=True,
        help="workspace-relative factory.repo-coordination-manifest.v1 JSON",
    )
    plan.add_argument("--json", action="store_true")


def _emit(result: dict[str, Any], code: int) -> int:
    print(
        json.dumps(result, indent=2, sort_keys=True),
        file=sys.stderr if code else sys.stdout,
    )
    return code


def _run_operations(args: Any) -> int:
    from .operations_control import (
        OperationsControlError,
        assess_operations_control,
        operations_control_projection,
        operations_control_template,
    )

    root = Path(args.root).resolve()
    try:
        if args.operations_control_cmd == "template":
            result = operations_control_template()
        elif args.operations_control_cmd == "assess":
            result = assess_operations_control(
                root, Path(args.manifest), Path(args.out) if args.out else None
            )
        else:
            result = operations_control_projection(root)
        code = (
            0
            if args.operations_control_cmd == "template"
            or (
                result.get("marker") in {"OPS_CONTROL_READY", "OPS_CONTROL_READ_ONLY"}
                and int(result.get("invalid_count", 0)) == 0
            )
            else 1
        )
    except (
        OperationsControlError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.operations-control.error.v1",
            "marker": "OPS_CONTROL_INPUT_REJECTED",
            "code": getattr(exc, "code", "E_OPS_CONTROL_SCHEMA"),
            "message": str(exc),
        }
        code = 2
    return _emit(result, code)


def _run_lifecycle(args: Any) -> int:
    from .lifecycle_ledger import (
        LifecycleLedgerError,
        lifecycle_projection,
        lifecycle_template,
        record_lifecycle_event,
    )

    root = Path(args.root).resolve()
    try:
        if args.lifecycle_cmd == "template":
            result = lifecycle_template()
        elif args.lifecycle_cmd == "record":
            result = record_lifecycle_event(
                root, Path(args.event), Path(args.out) if args.out else None
            )
        else:
            result = lifecycle_projection(root)
        code = (
            0
            if args.lifecycle_cmd == "template"
            or (
                result.get("marker")
                in {"LIFECYCLE_EVENT_RECORDED", "LIFECYCLE_READ_ONLY"}
                and int(result.get("invalid_count", 0)) == 0
            )
            else 1
        )
    except (
        LifecycleLedgerError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.lifecycle.error.v1",
            "marker": "LIFECYCLE_INPUT_REJECTED",
            "code": getattr(exc, "code", "E_LIFECYCLE_SCHEMA"),
            "message": str(exc),
        }
        code = 2
    return _emit(result, code)


def _run_boundary(args: Any) -> int:
    root = Path(args.root).resolve()
    try:
        result = (
            service_boundary_template()
            if args.service_boundary_cmd == "template"
            else check_service_boundaries(root, Path(args.manifest), args.changed)
        )
        code = (
            0
            if args.service_boundary_cmd == "template"
            or result.get("marker") == "SERVICE_BOUNDARY_READY"
            else 1
        )
    except (
        ServiceBoundaryError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.service-boundary.error.v1",
            "marker": "SERVICE_BOUNDARY_INPUT_REJECTED",
            "code": getattr(exc, "code", "E_SERVICE_BOUNDARY_SCHEMA"),
            "message": str(exc),
        }
        code = 2
    return _emit(result, code)


def _run_repair(args: Any) -> int:
    from .repair_loop import (
        RepairLoopError,
        assess_repair_loop,
        repair_loop_projection,
        repair_loop_template,
    )

    root = Path(args.root).resolve()
    try:
        if args.repair_loop_cmd == "template":
            result = repair_loop_template()
        elif args.repair_loop_cmd == "assess":
            result = assess_repair_loop(
                root, Path(args.manifest), Path(args.out) if args.out else None
            )
        else:
            result = repair_loop_projection(root)
        code = (
            0
            if args.repair_loop_cmd == "template"
            or (
                result.get("marker") in {"REPAIR_LOOP_READY", "REPAIR_LOOP_READ_ONLY"}
                and int(result.get("invalid_count", 0)) == 0
            )
            else 1
        )
    except (
        RepairLoopError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.repair-loop.error.v1",
            "marker": "REPAIR_LOOP_INPUT_REJECTED",
            "code": getattr(exc, "code", "E_REPAIR_LOOP_SCHEMA"),
            "message": str(exc),
        }
        code = 2
    return _emit(result, code)


def _run_coordinate(args: Any) -> int:
    from .repo_coordination import (
        RepoCoordinationError,
        coordinate_repositories,
        repo_coordination_template,
    )

    root = Path(args.root).resolve()
    try:
        result = (
            repo_coordination_template()
            if args.repo_coordinate_cmd == "template"
            else coordinate_repositories(root, Path(args.manifest))
        )
        code = (
            0
            if args.repo_coordinate_cmd == "template"
            or result.get("marker") == "REPO_COORDINATION_READY"
            else 1
        )
    except (
        RepoCoordinationError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.repo-coordination.error.v1",
            "marker": "REPO_COORDINATION_INPUT_REJECTED",
            "code": getattr(exc, "code", "E_REPO_COORDINATION_SCHEMA"),
            "message": str(exc),
        }
        code = 2
    return _emit(result, code)


def run(args: Any) -> int:
    """Dispatch coordination commands without importing their engines eagerly."""
    return {
        "operations-control": _run_operations,
        "lifecycle": _run_lifecycle,
        "service-boundary": _run_boundary,
        "repair-loop": _run_repair,
        "repo-coordinate": _run_coordinate,
    }[args.cmd](args)


# Human-directed changes are recorded outside the worktree. The editor and
# repository cannot mint undo records by planting files below .factory.
def _review_dir(root):
    from hashlib import sha256

    key = sha256(str(root.resolve()).encode()).hexdigest()
    path = Path.home() / ".factoryline" / "review" / key
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.resolve() != path:
        raise ValueError("unsafe review directory")
    return path


def _review_target(root, name):
    part = Path(name)
    if not part.parts or part.anchor or ".." in part.parts or ":" in str(name):
        raise ValueError("expected a relative project file")
    from .repo_coordination import workspace_path_without_links

    path = workspace_path_without_links(root.resolve(), part, missing=True)
    if path.resolve() != path or path.is_symlink():
        raise ValueError("linked paths cannot be edited")
    if path.exists():
        stat = path.stat()
        if not path.is_file() or stat.st_nlink != 1 or stat.st_size > 2_097_152:
            raise ValueError("expected a single regular file up to 2 MiB")
        if os.name == "nt" and getattr(stat, "st_file_attributes", 0) & 0x400:
            raise ValueError("unsafe file link")
    return path


def _private_replace(path, data, mode=0o600):
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
            out.close()
            tmp.chmod(mode)
            os.replace(tmp, path)
        finally:
            out.close()
            tmp.unlink(missing_ok=True)


def _edit_digest(raw):
    from hashlib import sha256

    return sha256(raw).hexdigest() if raw is not None else None


def _read_current(root, relative):
    path = _review_target(root, relative)
    return path.read_bytes() if path.exists() else None


def _inverse_edit(relative, before, after):
    """Keep only changed lines for source files, never a backup of unrelated code."""
    import base64

    if before is None:
        return {}
    if not str(relative).endswith(".py"):
        return {"original": base64.b64encode(before).decode()}
    old, new = before.splitlines(True), after.splitlines(True)
    if len(old) != len(new):
        # Assertion strengthening replaces one statement with up to three.
        index = next((i for i, (a, b) in enumerate(zip(old, new)) if a != b), len(old))
        extra = len(new) - len(old)
        replaced = int(old[index:] != new[index + extra :])
        if (
            not 1 <= extra <= 2
            or old[index + replaced :] != new[index + extra + replaced :]
        ):
            raise ValueError("unexpected assertion edit")
        return {
            "splice": [
                index,
                extra + replaced,
                base64.b64encode(b"".join(old[index : index + replaced])).decode(),
            ]
        }
    return {
        "lines": [
            (i, base64.b64encode(a).decode())
            for i, (a, b) in enumerate(
                zip(
                    before.splitlines(keepends=True),
                    after.splitlines(keepends=True),
                    strict=True,
                )
            )
            if a != b
        ]
    }


def _restore_edit(entry, current):
    import base64

    if "splice" in entry:
        index, count, data = entry["splice"]
        lines = current.splitlines(True)
        lines[index : index + count] = [base64.b64decode(data, validate=True)]
        return b"".join(lines)
    if "lines" in entry:
        lines = current.splitlines(keepends=True)
        for index, data in entry["lines"]:
            lines[index] = base64.b64decode(data, validate=True)
        return b"".join(lines)
    if "original" in entry:
        return base64.b64decode(entry["original"], validate=True)
    return None


def _display_value(value):
    import unicodedata

    return "".join(
        c if c.isprintable() and unicodedata.category(c) != "Cf" else "?"
        for c in str(value)
    )[:500]


def _pin_parent(path, held):
    """Keep a directory handle during replacement, including Windows rename guards."""

    if os.name != "nt":
        from .cli_ops import _janitor_posix_parent

        return _janitor_posix_parent(path, held)
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    acquire = kernel.CreateFileW
    acquire.restype = wintypes.HANDLE
    acquire.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    handle = acquire(str(path.parent), 0, 3, None, 3, 0x02200000, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        raise OSError("cannot pin the project directory")
    held.callback(kernel.CloseHandle, wintypes.HANDLE(handle))
    return None


def _pinned_preimage(path, parent, before):
    """Read through the same directory used by rename, including after a parent swap."""

    if parent is not None and not os.path.samestat(
        os.fstat(parent), path.parent.lstat()
    ):
        raise ValueError("review directory changed")
    target = path if parent is None else path.name
    try:
        info = os.stat(target, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        if before is None:
            return None
        raise ValueError("reviewed file disappeared") from None
    if before is None or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("reviewed path changed")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags | getattr(os, "O_NONBLOCK", 0), dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        if (
            not os.path.samestat(info, os.fstat(fd))
            or stream.read(len(before) + 1) != before
        ):
            raise ValueError("file changed after preview")
        if parent is not None and hasattr(os, "listxattr") and os.listxattr(fd):
            raise ValueError("review files with extended attributes manually")
    return info


def _review_mode(fd, info):
    """Do not transfer ownership or discard special permissions during replacement."""

    if info is None or os.name == "nt":
        return
    tmp = os.fstat(fd)
    if info.st_uid != tmp.st_uid or stat.S_IMODE(info.st_mode) & ~0o777:
        raise ValueError("review ownership or special permissions manually")
    if tmp.st_gid != info.st_gid:
        os.fchown(fd, -1, info.st_gid)
    os.fchmod(fd, stat.S_IMODE(info.st_mode))


def _publish_review(temp, target, parent, info):
    if info is None:
        # Publish a new review file only if the target is still absent.
        if parent is None:
            os.rename(temp, target)  # Windows refuses an existing destination.
        else:
            os.link(
                temp,
                target,
                src_dir_fd=parent,
                dst_dir_fd=parent,
                follow_symlinks=False,
            )
        return
    if parent is None:
        # Keep NTFS ACLs. Never opt out of metadata merge errors.
        import ctypes

        replace = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
        if not replace(str(target), str(temp), None, 0, None, None):
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        os.replace(temp, target, src_dir_fd=parent, dst_dir_fd=parent)


def _replace_review(root, name, before, after):
    import secrets

    path = _review_target(root, name)
    if not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    with ExitStack() as held:
        parent = _pin_parent(path, held)
        target = path.name if parent is not None else path
        info = _pinned_preimage(path, parent, before)
        if after is None:
            os.unlink(target, dir_fd=parent)
            return
        if len(after) > 2097152:
            raise ValueError("edit exceeds 2 MiB")
        tmp = path.with_name(".cf-review-" + secrets.token_hex(12))
        temp = tmp.name if parent is not None else tmp
        fd = os.open(
            temp,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
            0o600,
            dir_fd=parent,
        )
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(after)
                out.flush()
                _review_mode(fd, info)
                os.fsync(fd)
                staged = os.fstat(fd)
            latest = _pinned_preimage(path, parent, before)
            if (
                info is not None and not os.path.samestat(info, latest)
            ) or not os.path.samestat(
                staged, os.stat(temp, dir_fd=parent, follow_symlinks=False)
            ):
                raise ValueError("file changed while preparing the edit")
            _publish_review(temp, target, parent, info)
        finally:
            try:
                os.unlink(temp, dir_fd=parent)
            except FileNotFoundError:
                pass


def _verify_accepted(root, sources):
    if any(
        _edit_digest(_read_current(root, path)) != expected
        for path, expected in sources.items()
    ):
        raise ValueError("accepted source changed during triage")


def _apply_batch(root, writes, accepted=None):
    done = []
    try:
        for index, (name, before, after) in enumerate(writes):
            if accepted and index == len(writes) - 1:
                # The baseline is last. Include any approved repairs in its preconditions.
                expected = {
                    p: _edit_digest(data) for p, _, data in writes[:-1] if p in accepted
                }
                _verify_accepted(root, {**accepted, **expected})
            _replace_review(root, name, before, after)
            done.append((name, after, before))
    except (OSError, ValueError, KeyboardInterrupt):
        for entry in reversed(done):
            _replace_review(root, *entry)
        raise


def _write_reviewed(root, relative, before, after):
    return _write_batch(root, [(relative, before, after)])


def _write_batch(root, writes, accepted=None):
    from .integrations import _issue_file_lock

    folder = _review_dir(root)
    with _issue_file_lock(folder / "writing.lock", "another edit is in progress"):
        if len({str(row[0]) for row in writes}) != len(writes):
            raise ValueError("ambiguous edit target")
        _verify_accepted(root, accepted or {})
        records = []
        for name, before, after in writes:
            if _read_current(root, name) != before:
                raise ValueError("file changed since review, rerun the scan")
            records.append(
                dict(
                    path=str(name),
                    before=_edit_digest(before),
                    after=_edit_digest(after),
                    **_inverse_edit(name, before, after),
                )
            )
        journal = folder / f"edit-{time.time_ns()}.json"
        _private_replace(journal, json.dumps(records).encode())
        _apply_batch(root, writes, accepted)


def _undo_review(root):
    from .integrations import _issue_file_lock

    folder = _review_dir(root)
    with _issue_file_lock(folder / "writing.lock", "another edit is in progress"):
        for journal in sorted(folder.glob("edit-*.json"), reverse=True):
            restore = []
            for entry in json.loads(journal.read_bytes()):
                name = entry["path"]
                current = _read_current(root, name)
                if _edit_digest(current) == entry["before"]:
                    continue
                if _edit_digest(current) != entry["after"]:
                    raise ValueError("content has changed, undo refused")
                original = _restore_edit(entry, current)
                if _edit_digest(original) != entry["before"]:
                    raise ValueError("damaged journal, undo refused")
                restore.append((name, current, original))
            _apply_batch(root, restore)
            journal.unlink()
            if restore:
                print(
                    f"Restored {len(restore)} files. Recheck before relying on the earlier result."
                )
                return
    raise ValueError("no saved local edit to undo")


def _assertion_options(args):
    if not all(
        (
            args.auto_accept,
            args.test,
            args.trust_tests,
            args.repair_oracle,
            args.intent_sha256,
        )
    ):
        raise ValueError(
            "Use --auto-accept with --test FILE::TEST, --trust-tests, --repair-oracle and --intent-sha256."
        )
    if any(
        getattr(args, flag, None)
        for flag in (
            "discover",
            "since",
            "print_hooks",
            "t3_checkpoint",
            "checkpoint_status",
            "checkpoint_store",
            "checkpoint_mission",
            "current_mission",
            "require_strict_spec",
            "native_manifest",
            "typescript_manifest",
            "out_dir",
            "comment_out",
        )
    ):
        raise ValueError("Run assertion repair separately on one local pytest test.")
    filename, _, name = args.test.partition("::")
    if (
        not name.isidentifier()
        or not name.startswith("test")
        or not filename.endswith(".py")
        or not (
            Path(filename).name.startswith("test_") or filename.endswith("_test.py")
        )
    ):
        raise ValueError("Select a single Python test function.")


def _accepted_assertion_bytes(root, subject, contract, candidate):
    from .repair_loop import _repair_assertion, _repair_target

    path, name, module, function, expected = _repair_target(subject, contract)
    if (
        path == module
        or path != candidate["test_path"]
        or module != candidate["module_path"]
    ):
        raise ValueError(
            "The test and source must be distinct and match the rehearsal."
        )
    before = _read_current(root, path)
    if _edit_digest(before) != candidate["before_sha256"]:
        raise ValueError("Test changed during the rehearsal.")
    after = _repair_assertion(before.decode("utf8"), name, function, expected).encode()
    if _edit_digest(after) != candidate["after_sha256"]:
        raise ValueError("The approved assertion differs from the rehearsal.")
    return path, before, after


def _accept_test_edit(root, change, verify):
    from .integrations import _issue_file_lock

    name, before, after = change
    folder = _review_dir(root)
    with _issue_file_lock(folder / "writing.lock", "another edit is in progress"):
        record = dict(
            path=name,
            before=_edit_digest(before),
            after=_edit_digest(after),
            **_inverse_edit(name, before, after),
        )
        journal = folder / f"edit-{time.time_ns()}.json"
        _private_replace(journal, json.dumps([record]).encode())
        _replace_review(root, name, before, after)
        try:
            receipt = verify()
            _private_replace(
                folder / ("assertion-" + receipt["receipt_sha256"] + ".json"),
                json.dumps(receipt, sort_keys=True).encode(),
            )
            return receipt
        except BaseException:
            # Revert only the exact bytes this invocation installed.
            _replace_review(root, name, after, before)
            journal.unlink(missing_ok=True)
            raise


def _assertion_inputs(root, deadline, args, git):
    from .repair_loop import checked_expectations, _repair_target, _repair_file_digest

    intent = checked_expectations(root, args.repair_oracle, args.intent_sha256)
    binding = intent["values"].get(args.test)
    if not isinstance(binding, dict) or not isinstance(binding.get("function"), str):
        raise ValueError("No approved expectation for this test.")
    subject = {"test": args.test, "function": binding["function"]}
    path, _, module, _, _ = _repair_target(subject, intent)
    if path == module or git(root, deadline, "diff", "--cached", "--name-only", "-z"):
        raise ValueError("Use a separate tracked test on a clean index.")
    git(
        root,
        deadline,
        "--literal-pathspecs",
        "ls-files",
        "--error-unmatch",
        "--",
        path,
        module,
    )
    return intent, (_repair_file_digest(root, path), _repair_file_digest(root, module))


def _auto_assertion(args, child, rehearse):
    from .repair_loop import (
        checked_expectations,
        verified_regression,
        _repair_candidate_files,
    )
    from .repo_coordination import _check_snapshot, _check_git

    _assertion_options(args)
    root = Path(args.root).resolve()
    deadline = time.monotonic() + 300
    snapshot = _check_snapshot(root, deadline, "HEAD", True)
    intent, preimage = _assertion_inputs(root, deadline, args, _check_git)

    def prove():
        flags = ["--python", str(Path(args.python).absolute())] if args.python else []
        return child(root, deadline, "first-proof", "--test", args.test, *flags)[
            "activation"
        ]

    original = prove()
    if (
        original["subject"]["test"] != args.test
        or original["marker"] != "HOLLOW_TEST_DETECTED"
    ):
        raise ValueError("No matching missed mutation. No edit needed or justified.")
    candidate = rehearse(root, deadline, args, original)
    if preimage != (candidate["before_sha256"], candidate["module_sha256"]):
        raise ValueError("Source or test drifted during proof.")
    change = _accepted_assertion_bytes(root, original["subject"], intent, candidate)
    if snapshot != _check_snapshot(root, deadline, "HEAD", True):
        raise ValueError("The worktree changed during rehearsal.")
    if _assertion_inputs(root, deadline, args, _check_git) != (intent, preimage):
        raise ValueError("Repair inputs drifted after rehearsal.")

    def verify():
        activation = prove()
        regression = verified_regression(candidate, activation)
        checked_expectations(root, args.repair_oracle, args.intent_sha256)
        _repair_candidate_files(root, candidate)
        _check_edited_snapshot(root, deadline, snapshot["head"], change[0], _check_git)
        receipt = dict(
            schema="factory.assertion-repair.v1",
            state="APPLIED_VERIFIED",
            head=snapshot["head"],
            test=args.test,
            before_sha256=candidate["before_sha256"],
            before_proof=candidate["before_proof"],
            after_proof=candidate["after_proof"],
            expected_results_sha256=intent["source_sha256"],
            regression=regression,
            attempts=1,
            applied=True,
            staged=False,
            merge=False,
            release_approval=False,
        )
        return {**receipt, "receipt_sha256": compat_sha(receipt)}

    return _accept_test_edit(root, change, verify)


def _check_edited_snapshot(root, deadline, head, path, git):
    if (
        git(root, deadline, "rev-parse", "HEAD").decode().strip() != head
        or git(root, deadline, "diff", "--cached", "--name-only", "-z")
        or git(
            root,
            deadline,
            "diff",
            "--name-only",
            "--no-ext-diff",
            "--no-textconv",
            "-z",
        )
        != path.encode() + b"\0"
    ):
        raise ValueError(
            "The revision, index or working changes drifted during verification."
        )


def run_assertion_repair(args, child, rehearse):
    """Apply a single approved assertion only after paired First Proof verification."""
    try:
        result = _auto_assertion(args, child, rehearse)
    except (ValueError, OSError, KeyError, TypeError, RuntimeError) as exc:
        message = (
            str(exc)
            if type(exc) is ValueError
            else "Unable to verify the repair. Inspect the test and run git diff."
        )
        print(
            json.dumps({"state": "BLOCKED", "reason": message})
            if args.json
            else message
        )
        return 2
    print(
        json.dumps(result, sort_keys=True)
        if args.json
        else "Verified one assertion against the original break. Review with git diff or reverse with factory undo."
    )
    return 0


def record_probe(workspace, args):
    """Run a pinned probe and write its local receipt to a new workspace file."""
    from .repair_sandbox import reproduce_counterexample

    try:
        plan, out = workspace / args.plan, workspace / args.out
        for path in (plan, out):
            path.resolve().relative_to(workspace)
            if path != path.resolve():
                raise ValueError("Unsafe path")
        if out.exists() or out.is_symlink() or not out.parent.is_dir():
            raise ValueError("Expected a new output")
        result = reproduce_counterexample(
            plan,
            args.plan_sha256,
            reported_contract_sha256=args.reported_contract_sha256,
        )
        with out.open("xb") as stream:
            stream.write(canonical_json_bytes(result) + b"\n")
        return result
    except (OSError, ValueError, RuntimeError) as exc:
        raise CounterexampleError(
            "PROBE_INPUT_ERROR",
            "Check pinned inputs and use a new workspace receipt path",
        ) from exc


# Consolidated from factoryline/service_boundaries.py
MANIFEST_SCHEMA = "factory.service-boundary-manifest.v1"
REPORT_SCHEMA = "factory.service-boundary-report.v1"
MAX_BYTES = 512_000
_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,95}$")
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


class ServiceBoundaryError(CodedError):
    pass


def _path(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", f"{label} must be a workspace-relative path"
        )
    path = Path(value.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_PATH", f"{label} escapes the workspace"
        )
    return path.as_posix().rstrip("/") or "."


def _paths(value: object, label: str, *, minimum: int = 0) -> list[str]:
    if not isinstance(value, list) or not minimum <= len(value) <= 128:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", f"{label} must contain {minimum}-128 paths"
        )
    result = sorted({_path(item, label) for item in value})
    if len(result) != len(value):
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", f"{label} must be unique"
        )
    return result


def _under(prefixes: list[str], path: str) -> bool:
    return any(
        prefix == "." or path == prefix or path.startswith(prefix.rstrip("/") + "/")
        for prefix in prefixes
    )


def _inside(root: Path, relative: str) -> Path:
    target = (root / relative).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_PATH", "path escapes the workspace"
        ) from exc
    if not target.is_file():
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_PATH", f"changed file is unavailable: {relative}"
        )
    return target


def _manifest_relative_path(root: Path, source: Path) -> str:
    try:
        return (
            source.resolve().relative_to(root).as_posix()
            if source.is_absolute()
            else _path(str(source), "manifest")
        )
    except ValueError as exc:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_PATH", "manifest escapes the workspace"
        ) from exc


def _load_manifest_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", "manifest must be UTF-8 JSON"
        ) from exc


def _manifest_object(value: object) -> dict[str, Any]:
    fields = {
        "schema",
        "id",
        "actions_paths",
        "services_paths",
        "adapters_paths",
        "core_paths",
        "forbidden_literals",
    }
    if (
        not isinstance(value, dict)
        or set(value) != fields
        or value.get("schema") != MANIFEST_SCHEMA
    ):
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA",
            f"manifest must use exact {MANIFEST_SCHEMA} fields",
        )
    return value


def _manifest_id(value: dict[str, Any]) -> str:
    identifier = value["id"]
    if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", "id must be a safe identifier"
        )
    return identifier


def _manifest_zones(value: dict[str, Any]) -> dict[str, list[str]]:
    return {
        "actions": _paths(value["actions_paths"], "actions_paths"),
        "services": _paths(value["services_paths"], "services_paths"),
        "adapters": _paths(value["adapters_paths"], "adapters_paths"),
        "core": _paths(value["core_paths"], "core_paths"),
    }


def _zone_pair_overlaps(first: list[str], second: list[str]) -> bool:
    return any(_under(second, path) for path in first) or any(
        _under(first, path) for path in second
    )


def _validate_zone_overlaps(zones: dict[str, list[str]]) -> None:
    names = list(zones)
    for index, name in enumerate(names):
        for other in names[index + 1 :]:
            if _zone_pair_overlaps(zones[name], zones[other]):
                raise ServiceBoundaryError(
                    "E_SERVICE_BOUNDARY_SCHEMA",
                    f"{name} and {other} path zones must not overlap",
                )


def _manifest_literal_valid(item: object) -> bool:
    return (
        isinstance(item, dict)
        and set(item) == {"zone", "literal"}
        and item["zone"] in {"actions", "services", "adapters", "core"}
        and isinstance(item["literal"], str)
        and bool(item["literal"].strip())
        and len(item["literal"]) <= 128
    )


def _manifest_forbidden_literals(value: dict[str, Any]) -> list[dict[str, str]]:
    literals = value["forbidden_literals"]
    if not isinstance(literals, list) or len(literals) > 64:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA",
            "forbidden_literals must contain at most 64 entries",
        )
    normalized = []
    for index, item in enumerate(literals):
        if not _manifest_literal_valid(item):
            raise ServiceBoundaryError(
                "E_SERVICE_BOUNDARY_SCHEMA", f"forbidden_literals[{index}] is invalid"
            )
        normalized.append({"zone": item["zone"], "literal": item["literal"]})
    return sorted(normalized, key=lambda item: (item["zone"], item["literal"]))


def _manifest(root: Path, source: Path) -> tuple[dict[str, Any], str]:
    relative = _manifest_relative_path(root, source)
    path = _inside(root, relative)
    value = _manifest_object(_load_manifest_json(path))
    identifier = _manifest_id(value)
    zones = _manifest_zones(value)
    _validate_zone_overlaps(zones)
    literals = _manifest_forbidden_literals(value)
    return {
        "id": identifier,
        "zones": zones,
        "forbidden_literals": literals,
        "path": relative,
    }, hashlib.sha256(path.read_bytes()).hexdigest()


def _changed_paths(changed: list[str]) -> list[str]:
    normalized = sorted({_path(item, "changed path") for item in changed})
    if not normalized or len(normalized) > 256:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", "changed must contain 1-256 unique paths"
        )
    return normalized


def _classify_zone(manifest: dict[str, Any], relative: str) -> str | None:
    matches = [
        name
        for name, prefixes in manifest["zones"].items()
        if _under(prefixes, relative)
    ]
    return matches[0] if len(matches) == 1 else None


def _unclassified_finding(relative: str) -> dict[str, str]:
    return {
        "code": "SERVICE_BOUNDARY_UNCLASSIFIED",
        "path": relative,
        "severity": "blocking",
        "message": "Changed source is not assigned to actions, services, adapters, or core.",
    }


def _source_text(path: Path) -> tuple[str, bool]:
    text = (
        path.read_text(encoding="utf-8", errors="replace")
        if path.stat().st_size <= MAX_BYTES
        else ""
    )
    return text, not text and path.stat().st_size > MAX_BYTES


def _oversized_finding(relative: str) -> dict[str, str]:
    return {
        "code": "SERVICE_BOUNDARY_SOURCE_TOO_LARGE",
        "path": relative,
        "severity": "blocking",
        "message": "Changed source exceeds the scan limit.",
    }


def _literal_findings(
    rules: list[dict[str, str]], zone: str, text: str, relative: str
) -> list[dict[str, str]]:
    findings = []
    for rule in rules:
        if rule["zone"] == zone and rule["literal"] in text:
            findings.append(
                {
                    "code": "SERVICE_BOUNDARY_LITERAL",
                    "path": relative,
                    "severity": "blocking",
                    "literal": rule["literal"],
                    "message": "A declared prohibited direct dependency is present in this architecture zone.",
                }
            )
    return findings


def _inspect_changed_path(
    workspace: Path, manifest: dict[str, Any], relative: str
) -> tuple[dict[str, str | None], list[dict[str, str]]]:
    path = _inside(workspace, relative)
    zone = _classify_zone(manifest, relative)
    if zone is None:
        return {"path": relative, "zone": None}, [_unclassified_finding(relative)]
    text, oversized = _source_text(path)
    findings = [_oversized_finding(relative)] if oversized else []
    findings.extend(
        _literal_findings(manifest["forbidden_literals"], zone, text, relative)
    )
    return {"path": relative, "zone": zone}, findings


def _service_boundary_report(
    manifest: dict[str, Any],
    manifest_sha: str,
    classifications: list[dict[str, str | None]],
    findings: list[dict[str, str]],
) -> dict[str, Any]:
    blockers = [item for item in findings if item["severity"] == "blocking"]
    core_changed = [item["path"] for item in classifications if item["zone"] == "core"]
    core = {
        "schema": REPORT_SCHEMA,
        "marker": "SERVICE_BOUNDARY_READY"
        if not blockers
        else "SERVICE_BOUNDARY_BLOCKED",
        "manifest": {
            "id": manifest["id"],
            "path": manifest["path"],
            "sha256": manifest_sha,
        },
        "classifications": classifications,
        "findings": findings,
        "core_changed": core_changed,
        "next_action": {
            "action": "classify_or_move_change"
            if blockers
            else "review_service_boundary_packet",
            "reason": "Every changed file has a declared layer and no declared prohibited direct dependency was found."
            if not blockers
            else "Resolve unclassified paths, oversized scans, or declared prohibited dependencies before treating the change as reviewable.",
        },
        "authority": dict(AUTHORITY),
        "scope_limits": [
            "This is deterministic text and path analysis, not a semantic type checker or proof that a service is behaviorally correct.",
            "It does not execute code, move files, create a worktree, invoke an agent, or merge a change.",
        ],
    }
    return {**core, "report_sha256": _sha(core)}


def check_service_boundaries(
    root: Path, manifest_path: Path, changed: list[str]
) -> dict[str, Any]:
    """Classify changed files and report declared architecture boundary violations."""
    workspace = Path(root).resolve()
    manifest, manifest_sha = _manifest(workspace, manifest_path)
    normalized = _changed_paths(changed)
    findings = []
    classifications = []
    for relative in normalized:
        classification, path_findings = _inspect_changed_path(
            workspace, manifest, relative
        )
        findings.extend(path_findings)
        classifications.append(classification)
    return _service_boundary_report(manifest, manifest_sha, classifications, findings)


def service_boundary_template() -> dict[str, Any]:
    """Return a secret-free actions, services, adapters, and core boundary template."""
    return {
        "schema": "factory.service-boundary-template.v1",
        "manifest_schema": MANIFEST_SCHEMA,
        "authority": dict(AUTHORITY),
        "claim_boundary": "Template only. It does not rewrite architecture, install a linter, or infer domain boundaries.",
        "manifest": {
            "schema": MANIFEST_SCHEMA,
            "id": "replace-with-boundary-id",
            "actions_paths": ["src/actions"],
            "services_paths": ["src/services"],
            "adapters_paths": ["src/adapters"],
            "core_paths": ["src/core"],
            "forbidden_literals": [{"zone": "actions", "literal": "direct-db-client"}],
        },
    }
