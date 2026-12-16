"""CLI boundary for share cards, adoption, counterexamples, guardrails, and resilience."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def add_parser(sub: Any) -> None:
    """Register bounded review and evidence-surface command families."""
    explain = sub.add_parser(
        "explain", help="explain one scan finding by rule or unique ID prefix"
    )
    explain.add_argument("finding")
    explain.add_argument(
        "--report", help="read a saved scan JSON report instead of local history"
    )
    undo = sub.add_parser(
        "undo", help="restore the last review edit if its bytes still match"
    )
    config = sub.add_parser(
        "config-init",
        help="create a reviewable factory.toml without overwriting a file",
    )
    pulse = sub.add_parser(
        "pulse", help="print the last local check or seven-day verified recap"
    )
    pulse.add_argument("--week", action="store_true")
    pulse.add_argument("--host", default="terminal")
    pulse.add_argument("--app")
    for parser in (explain, undo, config, pulse):
        parser.add_argument("--root", default=".")
    proof_card = sub.add_parser(
        "proof-card",
        help="create a privacy-safe share card from one verified local E2E receipt",
    )
    proof_card.add_argument(
        "receipt",
        help="workspace-contained E2E receipt, or mission completion with --local-details",
    )
    proof_card.add_argument("--root", default=".")
    proof_card.add_argument(
        "--out-dir",
        default=None,
        help="output directory (default: .factory/share; local details: .factory/completion-details)",
    )
    proof_card.add_argument("--json", action="store_true")
    proof_card.add_argument(
        "--local-details",
        action="store_true",
        help="summarize a mission completion receipt locally; includes task and file details",
    )

    adoption = sub.add_parser(
        "adoption",
        help="record and inspect local opt-in activation milestones without central telemetry",
    )
    adoption_sub = adoption.add_subparsers(required=True, dest="adoption_cmd")
    adoption_status = adoption_sub.add_parser(
        "status", help="read local aggregate activation milestones"
    )
    adoption_status.add_argument("--root", default=".")
    adoption_status.add_argument("--json", action="store_true")
    adoption_record = adoption_sub.add_parser(
        "record", help="record one explicit local activation milestone"
    )
    adoption_record.add_argument(
        "milestone", choices=["first_proof_completed", "seven_day_return"]
    )
    adoption_record.add_argument("--root", default=".")
    adoption_record.add_argument("--evidence-sha256")
    adoption_record.add_argument("--json", action="store_true")
    adoption_export = adoption_sub.add_parser(
        "export", help="write an aggregate, identity-free activation status receipt"
    )
    adoption_export.add_argument("--root", default=".")
    adoption_export.add_argument("--out", required=True)
    adoption_export.add_argument("--json", action="store_true")

    counterexample = sub.add_parser(
        "counterexample",
        help="compile and verify deterministic negative-proof obligations without execution",
    )
    counterexample_sub = counterexample.add_subparsers(
        required=True, dest="counterexample_cmd"
    )
    counterexample_plan = counterexample_sub.add_parser(
        "plan",
        help="compile one hash-sealed negative-proof plan from bounded requirements",
    )
    counterexample_plan.add_argument(
        "source", help="workspace-contained factory.counterexample-source.v1 JSON path"
    )
    counterexample_plan.add_argument("--root", default=".")
    counterexample_plan.add_argument(
        "--out", required=True, help="explicit plan output path"
    )
    counterexample_plan.add_argument("--json", action="store_true")
    counterexample_verify = counterexample_sub.add_parser(
        "verify",
        help="fail closed for tampered, stale, or incomplete negative-proof plans",
    )
    counterexample_verify.add_argument(
        "plan", help="workspace-contained factory.counterexample-plan.v1 JSON path"
    )
    counterexample_verify.add_argument("--root", default=".")
    counterexample_verify.add_argument("--json", action="store_true")

    guardrail = sub.add_parser(
        "guardrail",
        help="evaluate promoted continuity metadata as redacted local guardrails",
    )
    guardrail_sub = guardrail.add_subparsers(required=True, dest="guardrail_cmd")
    guardrail_evaluate = guardrail_sub.add_parser(
        "evaluate",
        help="read promoted exact-scope metadata without retrieving memory content",
    )
    guardrail_evaluate.add_argument(
        "manifest", help="factory.guardrail-manifest.v1 JSON path"
    )
    guardrail_evaluate.add_argument(
        "--db", required=True, help="existing local continuity database"
    )
    guardrail_evaluate.add_argument("--tenant", required=True)
    guardrail_evaluate.add_argument("--subject", required=True)
    guardrail_evaluate.add_argument(
        "--roles",
        default="reader",
        help="comma-separated local roles; values are not authenticated identity",
    )
    guardrail_evaluate.add_argument(
        "--purposes", required=True, help="comma-separated exact purpose references"
    )
    guardrail_evaluate.add_argument(
        "--changed",
        action="append",
        required=True,
        help="workspace-relative changed path; repeat as needed",
    )
    guardrail_evaluate.add_argument("--json", action="store_true")
    guardrail_verify = guardrail_sub.add_parser(
        "verify", help="verify an evaluation hash and no-content redaction boundary"
    )
    guardrail_verify.add_argument(
        "evaluation", help="factory.guardrail-evaluation.v1 JSON path"
    )
    guardrail_verify.add_argument("--json", action="store_true")

    resilience = sub.add_parser(
        "resilience",
        help="derive bounded temporal fault schedules from sealed graph lineage without execution",
    )
    resilience_sub = resilience.add_subparsers(required=True, dest="resilience_cmd")
    resilience_plan = resilience_sub.add_parser(
        "plan", help="compile read-only stale, replay, and concurrency fault schedules"
    )
    resilience_plan.add_argument(
        "lineage", help="workspace-contained factory.graph-lineage.v1 JSON path"
    )
    resilience_plan.add_argument("--root", default=".")
    resilience_plan.add_argument(
        "--out", required=True, help="explicit plan output path"
    )
    resilience_plan.add_argument("--json", action="store_true")
    resilience_verify = resilience_sub.add_parser(
        "verify",
        help="fail closed for tampered, stale, or incomplete temporal schedules",
    )
    resilience_verify.add_argument(
        "plan", help="workspace-contained factory.temporal-resilience-plan.v1 JSON path"
    )
    resilience_verify.add_argument("--root", default=".")
    resilience_verify.add_argument("--json", action="store_true")


def _handle_proof_card(args):
    if getattr(args, "local_details", False):
        return _handle_completion_card(args)
    from .adoption import (
        AdoptionError,
        proof_card_from_receipt,
        record_adoption_event,
    )

    workspace = Path(args.root).resolve()
    try:
        result = proof_card_from_receipt(
            workspace, Path(args.receipt), Path(args.out_dir or ".factory/share")
        )
        record_adoption_event(
            workspace,
            "proof_card_saved",
            evidence_sha256=result["card"]["card_sha256"],
        )
    except (AdoptionError, OSError) as exc:
        code = getattr(exc, "code", "E_PROOF_CARD_FAILED")
        error = {
            "schema": "factory.proof-card.error.v1",
            "code": code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"proof card failed: {code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("factory proof-card")
        print("=" * 44)
        print(f"outcome  : {result['card']['outcome']}")
        print(f"card     : {result['paths']['svg']}")
        print(
            "privacy  : no commands, paths, repository name, prompts, logs, or user identity"
        )
    return 0


def _handle_completion_card(args):
    from .adoption import AdoptionError, completion_card_from_receipt

    try:
        result = completion_card_from_receipt(
            Path(args.root),
            Path(args.receipt),
            Path(args.out_dir or ".factory/completion-details"),
        )
    except (AdoptionError, OSError) as exc:
        print(f"local completion summary failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(result["markdown"])
        print(f"Saved locally: {result['paths']['markdown']}")
    return 0


def _handle_adoption(args):
    from .adoption import (
        AdoptionError,
        adoption_status,
        export_adoption_status,
        record_adoption_event,
    )

    workspace = Path(args.root).resolve()
    try:
        if args.adoption_cmd == "record":
            result = record_adoption_event(
                workspace, args.milestone, evidence_sha256=args.evidence_sha256
            )
        elif args.adoption_cmd == "export":
            result = export_adoption_status(workspace, Path(args.out))
        else:
            result = adoption_status(workspace)
    except (AdoptionError, OSError) as exc:
        code = getattr(exc, "code", "E_ADOPTION_FAILED")
        error = {
            "schema": "factory.adoption.error.v1",
            "code": code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"adoption failed: {code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("factory adoption")
        print("=" * 44)
        if args.adoption_cmd == "record":
            print(f"milestone: {result['event']['milestone']}")
            print(f"receipt  : {result['path']}")
        else:
            status = result.get("status", result)
            print(f"events   : {status['events']}")
            print(f"first    : {status['milestones']['first_proof_completed']}")
            print(f"returns  : {status['milestones']['seven_day_return']}")
            print(
                "boundary : local opt-in counts only; not users, conversion, or attribution"
            )
    return 0


def _workspace_path(workspace: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else workspace / path


def _bounded_output(
    workspace: Path, value: str, error_type, code: str, message: str
) -> Path:
    output = _workspace_path(workspace, value)
    try:
        output.resolve().relative_to(workspace)
    except ValueError as exc:
        raise error_type(code, message) from exc
    return output


def _handle_counterexample(args):
    from .counterexample import (
        CounterexampleError,
        compile_counterexample_plan,
        verify_counterexample_plan,
        write_counterexample_plan,
    )

    workspace = Path(args.root).resolve()
    try:
        if args.counterexample_cmd == "plan":
            source = _workspace_path(workspace, args.source)
            out = _bounded_output(
                workspace,
                args.out,
                CounterexampleError,
                "COUNTEREXAMPLE_PATH_INVALID",
                "plan output must stay inside the workspace",
            )
            payload = compile_counterexample_plan(workspace, source)
            path = write_counterexample_plan(payload, out)
            payload = {**payload, "path": str(path.resolve())}
        else:
            plan = _workspace_path(workspace, args.plan)
            payload = verify_counterexample_plan(workspace, plan)
    except CounterexampleError as exc:
        error = {
            "schema": "factory.counterexample.error.v1",
            "code": exc.code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"counterexample failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory counterexample")
        print("=" * 44)
        print(f"marker    : {payload['marker']}")
        print(
            f"cases     : {payload.get('facts', {}).get('case_count', payload.get('case_count', 0))}"
        )
        print(
            "authority : negative-proof planning only; execution, source writes, repair, approval, and publication are locked"
        )
    return 0 if args.counterexample_cmd == "plan" or payload["ok"] else 1


def _handle_guardrail(args):
    from .continuity import (
        ContinuityError,
        principal_from_args as continuity_principal_from_args,
    )
    from .guardrails import (
        GuardrailError,
        evaluate_guardrails,
        verify_guardrail_evaluation,
    )

    try:
        if args.guardrail_cmd == "evaluate":
            principal = continuity_principal_from_args(
                args.subject,
                args.tenant,
                args.roles.split(","),
                args.purposes.split(","),
            )
            payload = evaluate_guardrails(
                Path(args.manifest),
                Path(args.db),
                principal,
                changed_paths=args.changed,
            )
        else:
            payload = verify_guardrail_evaluation(
                json.loads(Path(args.evaluation).read_text(encoding="utf-8"))
            )
    except (GuardrailError, ContinuityError, OSError, json.JSONDecodeError) as exc:
        error = {
            "schema": "factory.guardrail.error.v1",
            "code": getattr(exc, "code", "GUARDRAIL_INPUT_INVALID"),
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"guardrail failed: {error['code']}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory guardrail")
        print("=" * 44)
        print(f"marker    : {payload['marker']}")
        print(f"active    : {payload.get('facts', {}).get('active_count', 0)}")
        print(f"withheld  : {payload.get('facts', {}).get('withheld_count', 0)}")
        print(
            "boundary  : only redacted promoted metadata is evaluated; memory content, edits, execution, and promotion remain unavailable"
        )
    return 0


def _handle_resilience(args):
    from .resilience import (
        ResilienceError,
        compile_temporal_resilience_plan,
        verify_temporal_resilience_plan,
        write_temporal_resilience_plan,
    )

    workspace = Path(args.root).resolve()
    try:
        if args.resilience_cmd == "plan":
            lineage = _workspace_path(workspace, args.lineage)
            out = _bounded_output(
                workspace,
                args.out,
                ResilienceError,
                "RESILIENCE_PATH_INVALID",
                "plan output must stay inside the workspace",
            )
            payload = compile_temporal_resilience_plan(workspace, lineage)
            path = write_temporal_resilience_plan(payload, out)
            payload = {**payload, "path": str(path.resolve())}
        else:
            plan = _workspace_path(workspace, args.plan)
            payload = verify_temporal_resilience_plan(workspace, plan)
    except ResilienceError as exc:
        error = {
            "schema": "factory.temporal-resilience.error.v1",
            "code": exc.code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"resilience failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory temporal resilience")
        print("=" * 44)
        print(f"marker    : {payload['marker']}")
        print(
            f"schedules : {payload.get('facts', {}).get('schedule_count', payload.get('schedule_count', 0))}"
        )
        print(
            "authority : schedule derivation only; graph invocation, replay, checkpoint mutation, repair, and approval are locked"
        )
    return 0 if args.resilience_cmd == "plan" or payload["ok"] else 1


def run(args: Any) -> int:
    """Dispatch one bounded review-surface command."""
    handlers = {
        "proof-card": _handle_proof_card,
        "adoption": _handle_adoption,
        "counterexample": _handle_counterexample,
        "guardrail": _handle_guardrail,
    }
    if args.cmd in ("explain", "undo", "config-init", "pulse"):
        return _review_command(args)
    handler = handlers.get(args.cmd, _handle_resilience)
    return handler(args)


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
    import os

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
    import os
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
    import os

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


def _replace_review(root, name, before, after):
    import os
    import secrets
    from contextlib import ExitStack

    path = _review_target(root, name)
    if not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    with ExitStack() as held:
        parent = _pin_parent(path, held)
        target = path.name if parent is not None else path
        if _read_current(root, name) != before:
            raise ValueError("file changed after preview")
        if after is None:
            os.unlink(target, dir_fd=parent)
            return
        if len(after) > 2097152:
            raise ValueError("edit exceeds 2 MiB")
        mode = path.stat().st_mode & 0o777 if before is not None else 0o600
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
                os.fsync(out.fileno())
            os.chmod(temp, mode, dir_fd=parent)
            if _read_current(root, name) != before:
                raise ValueError("file changed while preparing the edit")
            os.replace(temp, target, src_dir_fd=parent, dst_dir_fd=parent)
        finally:
            try:
                os.unlink(temp, dir_fd=parent)
            except FileNotFoundError:
                pass


def _apply_batch(root, writes):
    done = []
    try:
        for name, before, after in writes:
            _replace_review(root, name, before, after)
            done.append((name, after, before))
    except (OSError, ValueError, KeyboardInterrupt):
        for entry in reversed(done):
            _replace_review(root, *entry)
        raise


def _write_reviewed(root, relative, before, after):
    return _write_batch(root, [(relative, before, after)])


def _write_batch(root, writes):
    import time
    from .integrations import _issue_file_lock

    folder = _review_dir(root)
    with _issue_file_lock(folder / "writing.lock", "another edit is in progress"):
        if len({str(row[0]) for row in writes}) != len(writes):
            raise ValueError("ambiguous edit target")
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
        _apply_batch(root, writes)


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


def _review_security_evidence(args, root, report, snapshot):
    """Bind a requested defensive observation to a clean PR diff and exact environment."""
    from .external_evidence import ExternalEvidenceError, verify_imported_redteam_report

    values = [
        getattr(args, "redteam_" + key, None)
        for key in ("receipt", "sha256", "project", "test", "environment")
    ]
    if not any(v is not None for v in values):
        return
    lane = {"lane": "red_team", "state": "BLOCK", "authority": "observed_external"}
    report["lanes"].append(lane)
    if not all(values) or not args.since:
        raise ValueError(
            "RED-TEAM readback requires --since and all five --redteam-* values."
        )
    receipt, digest, project, test, environment = values
    scope = dict(
        project_id=project,
        test_id=test,
        environment_fingerprint=environment,
        snapshot_id=snapshot["change_sha256"],
        code_version=snapshot["head"],
    )
    try:
        proof = verify_imported_redteam_report(
            root, Path(receipt), receipt_sha256=digest, scope=scope
        )
    except (ExternalEvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError(
            "RED-TEAM report unavailable or mismatched. Check the receipt pin, Git scope and environment."
        ) from exc
    lane.update(receipt_sha256=proof["receipt_sha256"], verdict=proof["verdict"])
    if proof["verdict"] != "passed":
        raise ValueError(
            "The bound RED-TEAM report records a failed audit. Review it and supply a verified retest."
        )
    lane.update(state="PASS")


def add_scan_parser(sub: Any, *, telemetry: bool = False) -> None:
    """Register the same scan options for quick and full discovery."""
    scan = sub.add_parser(
        "scan",
        add_help=not telemetry,
        exit_on_error=not telemetry,
        help="check your code and show findings, missing checks, and next steps",
        description=(
            "Run local checks and authorized configured workers. Use --static-only "
            "to skip workers, --check-deps to look up pinned dependencies on OSV, "
            "or --no-fast-checks to omit supplemental leads."
        ),
        epilog=(
            "Exit 0: no blocking findings/checks (advisories may remain). Exit 1: "
            "--fail-on found findings at or above its severity that the baseline "
            "does not accept. Exit 2: blocked or invalid analysis, new HIGH or "
            "CRITICAL findings without --fail-on, or an incomplete result under --strict. "
            "Exit 3: workspace scan could not start due to quota or entitlement. "
            "INCOMPLETE means evidence gaps remain. Base static analysis covers Python. "
            "Supplemental leads are advisory."
        ),
    )
    roots = scan.add_mutually_exclusive_group()
    roots.add_argument(
        "workspace", nargs="?", metavar="PATH", help="workspace (default: .)"
    )
    roots.add_argument(
        "--root", metavar="PATH", help="workspace (same as positional PATH)"
    )
    scan.add_argument(
        "--max-files",
        type=int,
        help="Python source budget and separate staged text budget, 1..2000 (default: 2000)",
    )
    scan.add_argument(
        "--partition",
        metavar="INDEX/COUNT",
        help="scan one numbered subset of Python files with --static-only (e.g. 1/3)",
    )
    scan_scope = scan.add_mutually_exclusive_group()
    scan_scope.add_argument(
        "--deep",
        action="store_true",
        default=True,
        help="use the default full local scan (retained for compatibility)",
    )
    scan_scope.add_argument(
        "--static-only",
        action="store_false",
        dest="deep",
        help="run Python source checks without configured workers",
    )
    scan_scope.add_argument(
        "--staged",
        action="store_true",
        help="scan bounded regular staged Git blobs offline, excluding reserved .factory paths",
    )
    scan.add_argument(
        "--worker-config",
        help="workspace-relative signed worker configuration; otherwise discover .factory/native-worker-config.json",
    )
    formats = scan.add_mutually_exclusive_group()
    for flag in ("json", "sarif", "output-contract", "pre-commit-config"):
        formats.add_argument("--" + flag, action="store_true")
    dependencies = scan.add_mutually_exclusive_group()
    dependencies.add_argument(
        "--check-deps",
        action="store_true",
        help="send pinned package names and versions to api.osv.dev for an advisory lookup",
    )
    dependencies.add_argument(
        "--no-deps",
        action="store_true",
        help="keep dependency advisory lookup offline (the default)",
    )
    scan.add_argument(
        "--no-fast-checks",
        action="store_true",
        help="skip the built-in PHP/JS/TS/Ruby/Go pattern checks and the dependency check",
    )
    scan.add_argument(
        "--require-complete",
        "--strict",
        action="store_true",
        help="CI policy: exit 2 unless state and verdict are both PASS; retain advisory default",
    )
    scan.add_argument(
        "--fail-on",
        type=str.lower,
        choices=("critical", "high", "medium", "low"),
        help="CI gate: exit 1 when a finding at or above this severity is not "
        "accepted by the baseline (default: new HIGH or CRITICAL findings exit 2)",
    )
    scan.add_argument(
        "--explain",
        action="store_true",
        help="include detailed evidence, lanes and follow-up",
    )
    review = scan.add_mutually_exclusive_group()
    review.add_argument(
        "--fix",
        action="store_true",
        help="preview bounded Python changes and press Enter to apply and recheck",
    )
    review.add_argument(
        "--triage",
        action="store_true",
        help="review individual findings in a trusted local terminal",
    )
    baseline = scan.add_mutually_exclusive_group()
    baseline.add_argument(
        "--baseline",
        metavar="PATH",
        help="workspace-relative accepted-findings file "
        "(default: .factory/scan-baseline.json when present)",
    )
    baseline.add_argument(
        "--no-baseline", action="store_true", help="ignore accepted findings"
    )
    scan.add_argument(
        "--update-baseline",
        action="store_true",
        help="accept every current finding in the baseline; needs --owner and --reason",
    )
    scan.add_argument("--owner", help="owner of findings accepted by --update-baseline")
    scan.add_argument("--reason", help="why --update-baseline accepts these findings")
    scan.add_argument(
        "--expires",
        metavar="YYYY-MM-DD",
        help="expiry for --update-baseline (default: 90 days; at most 366)",
    )
    for flag, help_text in (
        ("oracle-evidence", "workspace-relative DSSE per-test mutation attestation"),
        ("oracle-trust-root", "workspace-relative oracle-verifier public trust root"),
        ("oracle-trust-sha256", "operator-pinned trust root SHA-256"),
        ("oracle-environment-sha256", "expected runner/environment contract SHA-256"),
    ):
        scan.add_argument("--" + flag, help=help_text)


def _scan_baseline_request(args: Any) -> dict | None:
    """Validate baseline flags and load the committed baseline before any scan runs."""
    from .adoption import load_scan_baseline, scan_baseline_expiry

    update = getattr(args, "update_baseline", False)
    details = [getattr(args, key, None) for key in ("owner", "reason", "expires")]
    if not update and any(value is not None for value in details):
        raise ValueError(
            "--owner, --reason and --expires apply only to --update-baseline"
        )
    if update:
        if not all((value or "").strip() for value in details[:2]):
            raise ValueError(
                "--update-baseline needs --owner and --reason so every accepted "
                "finding has an accountable owner"
            )
        if args.staged or args.partition or args.no_baseline:
            raise ValueError("--update-baseline needs a full workspace scan")
        args.owner, args.reason = args.owner.strip(), args.reason.strip()
        args.expires = scan_baseline_expiry(args.expires)
    if getattr(args, "no_baseline", False):
        return None
    return load_scan_baseline(Path(args.root), getattr(args, "baseline", None))


def _scan_review_requested(args):
    return bool(getattr(args, "fix", False) or getattr(args, "triage", False))


def _scan_preferences(args):
    _project_scan_options(args)
    if not _scan_review_requested(args):
        return
    if any(
        getattr(args, name, False)
        for name in (
            "staged",
            "partition",
            "json",
            "sarif",
            "update_baseline",
            "worker_config",
            "check_deps",
        )
    ):
        raise ValueError(
            "--fix and --triage require a local, unpartitioned workspace scan"
        )
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError("--fix and --triage require an interactive terminal")


def _print_scan_elapsed(result: dict, elapsed: float | None) -> None:
    if elapsed is None:
        return
    cached = ((result.get("fast_checks") or {}).get("patterns") or {}).get("cache_hits")
    suffix = f" ({cached} sensor files cached)" if cached else ""
    print(f"elapsed  : {elapsed:.2f}s{suffix}")


def _print_scan_blocking_reason(
    security: dict, coverage: dict, gate: dict | None = None
) -> None:
    discovered = coverage.get("files_discovered", 0)
    limit = coverage.get("limit") or discovered
    if discovered > limit and coverage.get("files_attempted") == 0:
        from .runtime_audit_common import MAX_SECURITY_SOURCE_FILES

        print(
            f"why      : BLOCKED: {discovered} Python files exceed the scan limit of {limit}."
        )
        if discovered <= MAX_SECURITY_SOURCE_FILES:
            print(
                f"next     : Rerun with --max-files {discovered} or scan a smaller folder."
            )
        else:
            print("next     : Scan a smaller folder with factory scan --root PATH.")
        return
    gate = gate or {}
    accepted = {row["finding_id"] for row in gate.get("accepted_findings", [])}
    if accepted and gate["decision"] == "PASS":
        return
    blocking = [
        row
        for row in security.get("findings", [])
        if row.get("finding_id") not in accepted
        and str(row.get("severity", "")).upper() in {"CRITICAL", "HIGH"}
    ]
    if len(blocking) == 1:
        finding = blocking[0]
        kind = (
            "credential lead"
            if finding.get("code") == "SECURITY_HARDCODED_SECRET"
            else "finding"
        )
        print(
            f"why      : BLOCKED: 1 {finding['severity'].upper()} {kind} at {finding.get('path', '.')}:{finding.get('line', 1)}"
        )
    elif blocking:
        print(
            f"why      : BLOCKED: {len(blocking)} HIGH or CRITICAL source results. Review their locations below."
        )


def _project_scan_options(args):
    root = Path(args.root)
    file = root / "factory.toml"
    if not file.exists() and not file.is_symlink():
        return
    raw = _read_current(root, "factory.toml")
    if not raw or len(raw) > 65536:
        raise ValueError("factory.toml must be nonempty and at most 64 KiB")
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib
    config = tomllib.loads(raw.decode("utf-8-sig"))
    scan = config.get("scan", {})
    if not isinstance(scan, dict) or set(scan) - {
        "baseline",
        "fail_on",
        "ignore_paths",
    }:
        raise ValueError(
            "factory.toml [scan] supports fail_on, baseline and ignore_paths"
        )
    _apply_scan_options(args, scan)


def _apply_scan_options(args, scan):
    level = scan.get("fail_on", "high")
    if level not in ("low", "medium", "high", "critical"):
        raise ValueError("invalid factory.toml fail_on")
    if "fail_on" in scan and args.fail_on is None:
        args.fail_on = level
    if "baseline" in scan and not (args.no_baseline or args.baseline):
        if not isinstance(scan["baseline"], str) or not scan["baseline"].endswith(
            ".json"
        ):
            raise ValueError("factory.toml baseline must name a project JSON file")
        args.baseline = scan["baseline"]
    ignore = scan.get("ignore_paths", [])
    if not isinstance(ignore, list) or not all(
        isinstance(p, str) and 0 < len(p) <= 256 for p in ignore
    ):
        raise ValueError("ignore_paths must be a list of relative display globs")
    args.ignore_paths = ignore


def _describe_row(row, fixes):
    code = row.get("code") or row.get("rule_id") or "review"
    fid = row.get("finding_id", "")
    site = f"{row.get('path', '.')}" + f":{row.get('line', 1)}"
    call = (row.get("facts") or {}).get("call")
    hops = [row.get("enclosing_symbol"), call]
    return dict(
        id=fid,
        rule=code,
        site=site,
        path=" → ".join(str(v)[:100] for v in hops if v) or "No recorded call path",
        why=str(
            row.get("message") or row.get("summary") or "Review the bound evidence."
        )[:300],
        fix=fixes.get(code, "Inspect the reported line and rerun the same scan."),
    )


def _explain_review(args, root):
    import re

    if args.report:
        from .protocol import _scan_findings

        report = json.loads(Path(args.report).read_bytes())
        rows = [_describe_row(r, {}) for r in _scan_findings(report)]
    else:
        rows = json.loads((_review_dir(root) / "findings.json").read_bytes())
    token = args.finding
    hits = [
        r
        for r in rows
        if r["rule"] == token or (len(token) >= 8 and r["id"].startswith(token))
    ]
    if len(hits) != 1:
        raise ValueError(
            "use a unique finding ID from scan, or provide --report SCAN.json"
        )
    row = hits[0]
    for label, key in (
        ("Where", "site"),
        ("Rule", "rule"),
        ("Why", "why"),
        ("Trace", "path"),
        ("Fix", "fix"),
    ):
        print(label, re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(row[key])))
    print(
        "To accept this finding, run factory scan --triage, press a and supply an owner and reason."
    )


def _remember_findings(root, rows, fixes):
    try:
        path = _review_dir(root) / "findings.json"
        summary = [_describe_row(row, fixes) for row in rows[:1000]]
        _private_replace(path, json.dumps(summary).encode())
    except (OSError, ValueError):
        print(
            "Could not save local explanations. Use factory explain with --report.",
            file=sys.stderr,
        )


def _review_command(args):
    root = Path(args.root).resolve()
    try:
        if args.cmd == "undo":
            _undo_review(root)
        elif args.cmd == "explain":
            _explain_review(args, root)
        elif args.cmd == "pulse":
            _terminal_pulse(args, root)
        else:
            _write_reviewed(
                root,
                "factory.toml",
                None,
                b'[scan]\nfail_on = "high"\nignore_paths = []\n# baseline = ".factory/scan-baseline.json"\n',
            )
            print("Created factory.toml. Use factory undo to reverse this change.")
    except (
        OSError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        RecursionError,
    ) as exc:
        print(f"{args.cmd} refused: {_display_value(exc)}", file=sys.stderr)
        return 2
    return 0


def _terminal_pulse(args, root):
    import time
    from .live_activity import app_scope, client_app, live_pulse, _weekly_view

    with app_scope(args.app or client_app(args.host)):
        if args.week:
            result = _weekly_view(root, int(time.time()) // 5)
            delta = result.get("saved_ms")
            saved = (
                f"{delta / 60000:+.1f} min saved"
                if delta is not None
                else "no paired timings"
            )
            print(
                f"7 days · {result['passes']} verified passes · {result['repairs']} repairs · {result['reused']} reused checks · {saved}"
            )
            return
        latest = live_pulse(root)["latest"]
        if (
            not latest
            or time.time() * 1000 - latest["started_ms"] - latest["elapsed_ms"] > 120000
        ):
            print("○ CF idle")
            return
        state = latest["state"]
        icon = {"red": "🔴", "green": "🟢", "amber": "🟠", "running": "◉"}.get(
            state, "○"
        )
        print(f"{icon} CF {latest['action']} · {state}")


def _module_imported(tree, module):
    import ast

    names = list(ast.walk(tree))
    imports = [
        n
        for n in tree.body
        if isinstance(n, ast.Import)
        and any(a.name == module and a.asname is None for a in n.names)
    ]
    return len(imports) == 1 and not any(_rebinds(n, module) for n in names)


def _rebinds(node, name):
    import ast

    if isinstance(node, ast.Name):
        return node.id == name and not isinstance(node.ctx, ast.Load)
    if isinstance(node, ast.alias):
        return node.name == "*" or node.asname == name
    if isinstance(node, ast.ImportFrom):
        return any(a.name == name for a in node.names)
    return name in (getattr(node, "name", None), getattr(node, "arg", None))


def _mechanical_change(call, lines, imports):
    """Single-line direct calls. Never interpret a command or evaluate user code."""
    import ast
    import re

    if not isinstance(call, ast.Call) or call.lineno != call.end_lineno:
        return
    line = lines[call.lineno - 1]
    if not line.isascii() or len(line) > 180 or not line.expandtabs().isprintable():
        return
    raw = line.encode()[call.col_offset : call.end_col_offset].decode()
    if line.strip() != raw and not re.fullmatch(
        r"(?:return |[a-zA-Z_]\w* *= *)" + re.escape(raw), line.strip()
    ):
        return
    if "requests" in imports and re.fullmatch(r"requests\.get\(url\)", raw):
        return ("REQUEST_TIMEOUT", line, line.replace(raw, raw[:-1] + ", timeout=10)"))
    if "subprocess" in imports and re.fullmatch(
        r"""subprocess\.run\(\[(['"])[a-zA-Z0-9_.-]{1,40}\1\], *shell *= *True\)""", raw
    ):
        return ("SECURITY_SHELL_COMMAND", line, line.replace("True)", "False)"))


def _source_edits(root, source, matching):
    import ast

    name = source.get("path", "")
    if not name.endswith(".py") or source.get("bytes", 0) > 1048576:
        return
    raw = _read_current(root, name)
    if raw is None or _edit_digest(raw) != source.get("sha256"):
        raise ValueError(f"stale scan for {_display_value(name)}")
    if b"shell" not in raw and b"requests.get" not in raw:
        return
    text = raw.decode("utf-8-sig")
    tree = ast.parse(text)
    imports = {
        m
        for m in ("requests", "subprocess")
        if _module_imported(tree, m)
        and not any(
            (base / entry).exists()
            for base in (root, (root / name).parent)
            for entry in (m, m + ".py")
        )
    }
    lines = text.splitlines()
    for node in ast.walk(tree):
        patch = _mechanical_change(node, lines, imports)
        if not patch:
            continue
        rule, old, new = patch
        fid = matching.get((name, node.lineno, rule))
        if fid or rule == "REQUEST_TIMEOUT":
            yield dict(
                path=name,
                line=node.lineno,
                rule=rule,
                old=old,
                new=new,
                fid=fid,
                sha=source["sha256"],
            )


def _proposals(root, result):
    static = result.get("static_security") or {}
    hits = {
        (r["path"], r["line"], r.get("code")): r.get("finding_id")
        for r in static.get("findings", [])
        if type(r.get("line")) is int and r.get("path")
    }
    for source in static.get("sources", []):
        try:
            yield from _source_edits(root, source, hits)
        except (SyntaxError, UnicodeError, RecursionError):
            continue


def _show_patch(change):
    print(
        f"@@ {_display_value(change['path'])}:{change['line']} · {_display_value(change['rule'])} @@"
    )
    if change["rule"] == "SECURITY_SHELL_COMMAND":
        print(
            "Review executable lookup and behavior without the shell before applying."
        )
    print("-", change["old"])
    print("+", change["new"])


def _apply_reviewed(root, changes, baseline=None):
    """Group line changes so each file has one validated preimage."""
    import ast
    from collections import defaultdict

    plans = defaultdict(list)
    for change in changes:
        plans[change["path"]].append(change)
    writes = []
    for name, edits in plans.items():
        raw = _read_current(root, name)
        if _edit_digest(raw) != edits[0]["sha"]:
            raise ValueError(f"{_display_value(name)} changed after preview")
        lines = raw.splitlines(keepends=True)
        for edit in edits:
            i = edit["line"] - 1
            if lines[i].rstrip(b"\r\n").decode("utf-8-sig") != edit["old"]:
                raise ValueError("edit no longer matches")
            lines[i] = lines[i].replace(edit["old"].encode(), edit["new"].encode(), 1)
        output = b"".join(lines)
        ast.parse(output.decode("utf-8-sig"))
        writes.append((name, raw, output))
    if baseline:
        writes.append(baseline)
    if writes:
        _write_batch(root, writes)
    return bool(writes)


def _review_key():
    if sys.platform == "win32":
        import msvcrt

        key = msvcrt.getwch()
        if key in ("\x00", "\xe0"):
            return {"H": "up", "P": "down"}.get(msvcrt.getwch(), "")
        return key.lower()
    import tty
    import termios
    import select

    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        key = sys.stdin.read(1)
        if key == "\x1b" and select.select([fd], [], [], 0.1)[0]:
            return {"[A": "up", "[B": "down"}.get(sys.stdin.read(2), "")
        return key.lower()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def _accept_selected(root, args, result, selected):
    from .adoption import accept_scan_findings, load_scan_baseline, scan_baseline_expiry

    if args.no_baseline:
        raise ValueError("cannot accept findings with --no-baseline")
    owner = input("Owner: ").strip()
    reason = input("Reason for these acceptances: ").strip()
    if not owner or not reason:
        raise ValueError("owner and reason are required")
    expiry = scan_baseline_expiry(
        input("Expiry (YYYY-MM-DD, Enter for default): ").strip() or None
    )
    current = load_scan_baseline(root, args.baseline)
    doc, _ = accept_scan_findings(
        result, current, owner=owner, reason=reason, expires=expiry
    )
    prior = {r["finding_id"]: r for r in (current or {}).get("entries", [])}
    approved = [r for r in doc["entries"] if r["finding_id"] in selected]
    if len(approved) != len(selected):
        raise ValueError("only uniquely identified static findings can be accepted")
    prior.update({r["finding_id"]: r for r in approved})
    doc["entries"] = list(prior.values())
    doc["rename_sha256"] = {
        **(current or {}).get("rename_sha256", {}),
        **{k: v for k, v in doc.get("rename_sha256", {}).items() if k in selected},
    }
    expected = (result.get("gate", {}).get("baseline") or {}).get("sha256")
    if expected != (current or {}).get("sha256"):
        raise ValueError("baseline changed during triage")
    sources = {
        item["path"]: item["sha256"] for item in result["static_security"]["sources"]
    }
    if any(
        _edit_digest(_read_current(root, row["path"])) != sources[row["path"]]
        for row in approved
    ):
        raise ValueError("accepted source changed during triage")
    return _prepare_baseline(root, args.baseline, doc, current)


def write_review_baseline(root, relative, document, current):
    """Validate the current baseline preimage and retain a reversible edit."""
    change = _prepare_baseline(root, relative, document, current)
    _write_reviewed(root, *change)
    return root / change[0]


def _prepare_baseline(root, relative, document, current):
    from .first_lap import SCAN_BASELINE_PATH, _baseline_entries, _utc_today

    name = relative or SCAN_BASELINE_PATH
    old = _read_current(root, name)
    if _edit_digest(old.replace(b"\r\n", b"\n") if old is not None else None) != (
        current or {}
    ).get("sha256"):
        raise ValueError("baseline changed, scan again")
    data = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    _baseline_entries(data, _utc_today())
    return name, old, data


def _triage_rows(rows, edits):
    approved = set()
    accepted = set()
    cursor = 0
    while cursor < len(rows):
        row = rows[cursor]
        fid = row.get("finding_id")
        print(
            f"{cursor + 1}/{len(rows)} {_display_value(row.get('code'))} {_display_value(row.get('path'))}:{row.get('line')}  ↑↓  f fix  a accept  s skip  q finish"
        )
        if fid in edits:
            _show_patch(edits[fid])
        key = _review_key()
        if key in ("q", ""):
            break
        if key == "up":
            cursor = max(0, cursor - 1)
            continue
        if key == "f" and fid not in edits:
            print("Manual repair required.")
            continue
        if key not in ("down", "s", "f", "a"):
            continue
        if key != "down":
            approved.discard(fid)
            accepted.discard(fid)
            if key == "f":
                approved.add(fid)
            if key == "a":
                accepted.add(fid)
        cursor += 1
    return [edits[k] for k in approved], accepted


def review_scan(args, result):
    """Only run in an explicit human terminal. No staged writes or test execution."""
    root = Path(args.root).resolve()
    changes = list(_proposals(root, result))
    selected = set()
    if args.triage:
        rows = [r for r in result["static_security"]["findings"] if r.get("finding_id")]
        changes, selected = _triage_rows(
            rows, {p["fid"]: p for p in changes if p["fid"]}
        )
    else:
        for change in changes:
            _show_patch(change)
    if not changes and not selected:
        print("No mechanical changes selected.")
        return False
    print(
        f"{len(changes)} edits · {len(selected)} acceptances. Enter to apply and recheck, any other key cancels."
    )
    if _review_key() not in ("\r", "\n"):
        return False
    baseline = _accept_selected(root, args, result, selected) if selected else None
    _apply_reviewed(root, changes, baseline)
    print("Rechecking. Use factory undo to restore the whole edit.")
    return True


def _print_file_policy(policy):
    if not policy:
        return
    print(
        f"File policy · {policy['total']} entries · {len(policy['leads'])} leads · {policy['gaps']} limited or skipped"
    )
    if checked := sum(row.get("records_checked", 0) for row in policy["files"]):
        print(f"  Data review · {checked} records checked locally · values omitted")
    for lead in policy["leads"][:8]:
        location = f" line {lead['line']}" if lead.get("line") else ""
        print(f"  Review {ascii(lead['path'])}{location} · {lead['message']}")
    if len(policy["leads"]) > 8:
        print("  Use --json for the complete list of review leads.")
    groups = {}
    for row in policy["files"]:
        if "reason_code" in row and row["handling"] != "python_lane":
            groups.setdefault(row["reason"], []).append(ascii(row["path"]))
    for reason, paths in groups.items():
        extra = f" (+{len(paths) - 4} more in --json)" if len(paths) > 4 else ""
        print(f"  {', '.join(paths[:4])}{extra} · {reason}")


def _print_staged_scope(result: dict) -> None:
    if scope := result.get("staged_scope"):
        print(
            f"Git index: {len(scope['captured'])} captured, {len(scope['excluded'])} excluded by size, "
            f"{len(scope.get('excluded_factory_paths', []))} reserved .factory paths skipped, "
            f"{len(scope['deleted_or_nonregular'])} deleted or nonregular; offline source checks."
        )
    _print_text_integrity(result.get("text_integrity"))


def _print_text_integrity(integrity):
    if not integrity:
        return
    counts = ", ".join(
        f"{kind} {row['checked']}/{row['matched']} checked, {row['failed']} failed"
        for kind, row in integrity["coverage"].items()
        if row["matched"]
    )
    if counts:
        print(f"integrity: {counts}. Syntax and text integrity only.")
    if integrity["unsupported_extensions"]:
        suffixes = ", ".join(map(ascii, integrity["unsupported_extensions"]))
        print(f"outside staged syntax checks: {suffixes}")
    if integrity["omitted_count"]:
        for gap in integrity.get("omitted", []):
            print(f"  {ascii(gap['path'])} · {gap['reason']}")


def _read_input(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _first_lap_init(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    result = first_lap.initialize_first_lap(
        workspace,
        mission=args.mission,
        journeys=args.journeys,
        holdouts=args.holdouts,
        overwrite=args.force,
    )
    return result, 0


def _first_lap_status(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    result = first_lap.first_lap_status(workspace)
    code = 0 if result.get("state") in {"INITIALIZED", "NOT_INITIALIZED"} else 1
    return result, code


def _first_lap_calibrate(
    args: Any, workspace: Path, first_lap: Any
) -> tuple[dict, int]:
    result = first_lap.verify_verifier_calibration(
        workspace, _read_input(args.input), strict=args.strict
    )
    code = 0 if result.get("state") == "CALIBRATED" else 1
    return result, code


def _first_lap_incident(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    payload = _read_input(args.input)
    result = first_lap.record_incident(workspace, payload)
    if args.promote:
        result = {
            "recorded": result,
            "promoted": first_lap.promote_incident(workspace, payload),
        }
    return result, 0


def _first_lap_promote(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    return first_lap.promote_incident(workspace, _read_input(args.input)), 0


def _first_lap_holdout(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    result = first_lap.verify_holdout_boundary(
        workspace, _read_input(args.input), strict=args.strict
    )
    code = 0 if result.get("state") == "VERIFIED" else 1
    return result, code


def _first_lap_observe(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    result = first_lap.verify_observed_first_lap(
        _read_input(args.input), strict=args.strict
    )
    code = 0 if result.get("state") == "OBSERVED" else 1
    return result, code


def _first_lap_failure(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    return (
        first_lap.classify_failure(
            args.kind,
            provider=args.provider,
            retry_after_seconds=args.retry_after,
            strict=args.strict,
        ),
        0,
    )


def _first_lap_verify(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    result = first_lap.verify_activation(
        workspace,
        calibration=_read_input(args.calibration),
        holdout=_read_input(args.holdout),
        observed=_read_input(args.observed),
        strict=args.strict,
        persist=args.persist,
    )
    code = 0 if result.get("state") == "READY" else 1
    return result, code


def _execute_first_lap_command(
    args: Any, workspace: Path, first_lap: Any
) -> tuple[dict, int]:
    handlers = {
        "init": _first_lap_init,
        "status": _first_lap_status,
        "calibrate": _first_lap_calibrate,
        "incident": _first_lap_incident,
        "promote": _first_lap_promote,
        "holdout": _first_lap_holdout,
        "observe": _first_lap_observe,
        "failure": _first_lap_failure,
    }
    handler = handlers.get(args.first_lap_cmd, _first_lap_verify)
    return handler(args, workspace, first_lap)


def _first_lap_error(exc: Exception) -> dict[str, Any]:
    return {
        "schema": "factory.first-lap.error.v1",
        "marker": "FIRST_LAP_BLOCKED",
        "code": getattr(exc, "code", "E_FIRST_LAP_INPUT"),
        "message": str(exc),
        "authority": "none",
    }


def _render_first_lap_success(result: dict[str, Any]) -> None:
    print(f"first lap: {result.get('marker', result.get('state', 'READY'))}")
    if result.get("paths"):
        for name, path in result["paths"].items():
            print(f"  {name}: {path}")
    if result.get("retry_allowed") is not None:
        print(f"retry allowed: {result['retry_allowed']}")


def _render_first_lap_result(args: Any, result: dict[str, Any], code: int) -> None:
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif code == 0:
        _render_first_lap_success(result)
    else:
        print(json.dumps(result, indent=2, sort_keys=True), file=sys.stderr)


def _print_oracle_hint(result: dict) -> None:
    """Tests scan cannot judge statically can be settled by running first-proof."""
    findings = (result.get("static_security") or {}).get("findings") or []
    unknown = [f for f in findings if f.get("code") == "QUALITY_UNKNOWN_TEST_ORACLE"]
    if not unknown:
        return
    first = unknown[0]
    print(
        f"tests    : {len(unknown)} with no assertion scan can recognize (QUALITY_UNKNOWN_TEST_ORACLE)."
        f" Prove whether {first.get('path', 'one')} (line {first.get('line', '?')}) can fail:"
        f" factory first-proof --test {first.get('path', '')}"
    )


def _print_scan_lane_blocks(result: dict) -> None:
    if result.get("fast_checks"):
        from .security_sensors.fast_checks import format_fast_checks

        for line in format_fast_checks(result["fast_checks"]):
            print(line)
    labels = {
        "python_ast_security": "Python security checks",
        "native_worker_execution": "Configured workers",
        "runtime_coverage": "Runtime coverage",
        "dependencies_and_supply_chain": "Dependencies and supply chain",
    }
    for lane in (result.get("deep_audit") or {}).get("lanes", []):
        if lane.get("state") == "BLOCKED":
            label = labels.get(lane["measurement_id"], lane["measurement_id"])
            print(
                f"blocking : {label}: {lane.get('next_action', 'Review this check.')}"
            )


_EVIDENCE_PURPOSES = {
    "candidate_inventory": "establish the source files in scope",
    "python_ast_security": "assess Python source",
    "native_worker_execution": "measure coverage with signed workers",
    "runtime_coverage": "measure executed statements and branches",
    "dependencies_and_supply_chain": "assess the declared dependencies",
    "non_python_security": "measure coverage for other languages",
    "pattern_and_guard_path_audit": "check required patterns and guard paths",
    "requirement_to_test_coverage": "link requirements to non-hollow tests",
    "documentation_integrity": "verify documentation against project evidence",
    "workflow_integrity": "verify the declared CI workflow",
}


def _print_scan_gaps(result: dict) -> None:
    """Explain missing evidence without implying that a rerun alone proves coverage."""
    deep = result.get("deep_audit")
    if not deep:
        print("not cov. : Test coverage receipt needed to measure executed code.")
        print(
            "not cov. : Worker receipts needed to establish language-specific coverage."
        )
        return
    for lane in deep.get("lanes", []):
        if lane.get("applicability_state") == "NOT_APPLICABLE":
            continue
        state = lane.get("measurement_state", lane.get("state"))
        if state not in {"NOT_MEASURED", "NOT_RUN", "INCOMPLETE", "REVIEW_REQUIRED"}:
            continue
        name = lane["measurement_id"]
        purpose = _EVIDENCE_PURPOSES.get(name, "verify " + name.replace("_", " "))
        need = "review" if state == "REVIEW_REQUIRED" else "evidence"
        print(f"not cov. : {name} needs {need} to {purpose}.")


def _print_scan_evidence_command(
    result: dict, root: str, max_files: int | None
) -> None:
    import os
    import shlex

    if result.get("staged_scope"):
        return
    deep = result.get("deep_audit")
    quoted_root = (
        "'" + root.replace("'", "''") + "'" if os.name == "nt" else shlex.quote(root)
    )
    command = f"factory scan --root {quoted_root} --deep"
    if max_files is not None:
        command += f" --max-files {max_files}"
    if deep is None:
        print(f"next     : Run applicable local evidence checks: {command}")
    elif any(
        lane.get("measurement_id") == "native_worker_execution"
        and lane.get("state") == "NOT_RUN"
        for lane in deep.get("lanes", [])
    ):
        print(
            f"next     : After configuring signed workers, run: {command} --worker-config .factory/native-worker-config.json"
        )


def _print_scan_next_actions(
    result: dict, finding_count: int, root: str, max_files: int | None
) -> None:
    if result["state"] == "INCOMPLETE":
        _print_scan_evidence_command(result, root, max_files)
        print("next     : Use --strict if automation requires complete evidence.")
    for action in result.get("next_actions", []):
        if not finding_count:
            action = action.replace(
                "Review every finding and unmeasured lane", "Review unmeasured lanes"
            )
            action = action.replace(
                "Review findings and worker coverage/challenge gaps",
                "Review worker coverage/challenge gaps",
            )
        print(f"next     : {action}")


def _precommit_configuration() -> str:
    return (
        "repos:\n  - repo: local\n    hooks:\n"
        "      - id: code-factory-scan\n        name: Code Factory staged scan (unmetered)\n"
        "        entry: factory scan --staged --sarif\n"
        "        language: system\n        pass_filenames: false\n"
        "        require_serial: true\n        types_or: [python]\n"
        "        stages: [pre-commit]\n"
        "      - id: factory-janitor-guard\n"
        "        name: The Janitor staged credential review\n"
        "        entry: factory ops janitor guard --staged --pre-commit\n"
        "        language: system\n"
        "        pass_filenames: false\n"
        "        require_serial: true\n"
        "        stages: [pre-commit]\n"
    )


def _print_scan_gate(gate: dict | None) -> None:
    if not gate:
        return
    why = f" ({', '.join(gate['reasons'])})" if gate["reasons"] else ""
    accepted = (
        f"; {gate['accepted']} accepted by {gate['baseline']['path']}"
        if gate["baseline"]
        else ""
    )
    expired = f", {gate['expired']} expired" if gate["expired"] else ""
    print(
        f"gate     : {gate['decision']}{why}; {gate['failing']} new finding(s) at "
        f"{gate['threshold']} or above{accepted}{expired}"
    )
