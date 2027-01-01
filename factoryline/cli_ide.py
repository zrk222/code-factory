"""Developer-facing First Proof diagnostics, supervised repair and IDE handshakes."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any
import ast
import os

from .protocol import _scan_findings


def add_parser(sub) -> None:
    """Register repair-sandbox and JetBrains handshake commands."""
    repair = sub.add_parser(
        "repair",
        help="inspect, explicitly approve, and verify an isolated candidate repair",
    )
    repair_sub = repair.add_subparsers(required=True, dest="repair_cmd")
    repair_scope = repair_sub.add_parser(
        "scope",
        help="seal explicit Change List paths and optional local handoff artifacts",
    )
    repair_scope.add_argument("--root", default=".")
    repair_scope.add_argument(
        "--change-list",
        required=True,
        help="native Change List label supplied by the IDE",
    )
    repair_scope.add_argument(
        "--changed",
        action="append",
        help="explicit workspace-relative Change List path; repeat as needed",
    )
    repair_scope.add_argument(
        "--audit-run-id",
        help="select findings from one paused or terminal native audit",
    )
    repair_scope.add_argument(
        "--finding-id",
        action="append",
        help="selected finding SHA-256; repeat with --audit-run-id",
    )
    repair_scope.add_argument(
        "--context-budget-bytes",
        type=int,
        default=262144,
        help="measured-byte threshold that recommends splitting an oversized agent context",
    )
    repair_scope.add_argument(
        "--out-dir",
        help="explicit workspace-contained directory for local scope artifacts",
    )
    repair_scope.add_argument("--json", action="store_true")
    repair_candidate = repair_sub.add_parser(
        "candidate",
        help="bind a textual Git patch to a current sealed scope without applying it",
    )
    repair_candidate.add_argument("--root", default=".")
    repair_candidate.add_argument(
        "--scope",
        required=True,
        help="workspace-contained factory.repair_scope.v1 JSON packet",
    )
    repair_candidate.add_argument(
        "--patch", required=True, help="workspace-contained textual Git candidate patch"
    )
    repair_candidate.add_argument(
        "--out-dir",
        help="explicit workspace-contained directory for local candidate artifacts",
    )
    repair_candidate.add_argument("--json", action="store_true")
    _add_repair_execution_parsers(repair_sub)
    lineage = repair_sub.add_parser(
        "trace", help="bind deep-audit runs, repair evidence, and exact rerun lineage"
    )
    lineage.add_argument("--run-id", action="append", required=True)
    lineage.add_argument("--approval-sha256")
    lineage.add_argument("--root", default=".")
    lineage.add_argument("--json", action="store_true")

    jetbrains = sub.add_parser(
        "jetbrains",
        help="join a sealed agent mission, Qodana or SonarQube SARIF, and non-hollow proof without provider execution",
    )
    jetbrains_sub = jetbrains.add_subparsers(required=True, dest="jetbrains_cmd")
    jetbrains_mission = jetbrains_sub.add_parser(
        "mission",
        help="render one Junie-compatible proof mission from a sealed repair scope",
    )
    jetbrains_mission.add_argument("--root", default=".")
    jetbrains_mission.add_argument("--scope", required=True)
    jetbrains_mission.add_argument("--changed", action="append", default=[])
    jetbrains_mission.add_argument("--json", action="store_true")
    jetbrains_handshake = jetbrains_sub.add_parser(
        "handshake",
        help="cross-check returned paths, analyzer SARIF, intent, and optional E2E proof",
    )
    jetbrains_handshake.add_argument("--root", default=".")
    jetbrains_handshake.add_argument("--scope", required=True)
    jetbrains_handshake.add_argument("--changed", action="append", required=True)
    analysis_input = jetbrains_handshake.add_mutually_exclusive_group(required=True)
    analysis_input.add_argument(
        "--analysis-sarif",
        help="workspace-local Qodana or SonarQube SARIF 2.1.0 report",
    )
    analysis_input.add_argument(
        "--qodana-sarif",
        help="compatibility alias for --analysis-sarif with provider qodana",
    )
    jetbrains_handshake.add_argument(
        "--analysis-provider", choices=["auto", "qodana", "sonarqube"], default="auto"
    )
    jetbrains_handshake.add_argument("--e2e-receipt")
    jetbrains_handshake.add_argument("--max-new-errors", type=int, default=0)
    jetbrains_handshake.add_argument("--max-new-warnings", type=int, default=0)
    jetbrains_handshake.add_argument(
        "--out", default=".factory/jetbrains-handshake/latest.json"
    )
    jetbrains_handshake.add_argument("--json", action="store_true")
    jetbrains_status = jetbrains_sub.add_parser(
        "status", help="read the latest hash-valid local JetBrains handshake receipt"
    )
    jetbrains_status.add_argument("--root", default=".")
    jetbrains_status.add_argument("--json", action="store_true")


def _add_repair_execution_parsers(sub) -> None:
    """Expose explicit one-patch approval, execution, revocation and stop commands."""
    approve = sub.add_parser(
        "approve", help="approve one exact candidate and container check contract"
    )
    approve.add_argument("--scope", required=True)
    approve.add_argument("--patch", required=True)
    approve.add_argument("--approved-by", required=True)
    approve.add_argument("--confirmation", required=True)
    approve.add_argument("--expires-at", required=True)
    approve.add_argument("--container-image", required=True)
    approve.add_argument("--container-digest", required=True)
    approve.add_argument(
        "--checks",
        required=True,
        help="workspace-contained JSON array of positive and negative argv checks",
    )
    approve.add_argument(
        "--checks-sha256",
        help="SHA256 of the exact checks file bytes reviewed by the operator",
    )
    approve.add_argument(
        "--audit-run-id",
        help="terminal deep-audit run whose candidate this repair resolves",
    )
    run = sub.add_parser(
        "run", help="consume approval once and verify a disposable-worktree repair"
    )
    run.add_argument("--approval", required=True)
    for name in ("revoke", "stop"):
        parser = sub.add_parser(name, help=f"{name} an explicitly approved repair")
        parser.add_argument("--approval-sha256", required=True)
        parser.add_argument("--requested-by", required=True)
        parser.add_argument("--reason", required=True)
    for parser in (approve, run, *[sub.choices[name] for name in ("revoke", "stop")]):
        parser.add_argument("--root", default=".")
        parser.add_argument("--json", action="store_true")


def run(a) -> int:
    """Dispatch repair commands with explicit authority or JetBrains proof work."""
    if a.cmd == "repair":
        return _run_repair(a)
    return _run_jetbrains(a)


def _run_repair(args) -> int:
    from . import repair_sandbox

    try:
        result = _execute_repair_command(args, repair_sandbox)
    except repair_sandbox.RepairSandboxError as exc:
        return _repair_error(args, exc)
    except ValueError as exc:
        return _repair_error(args, exc)
    _render_repair_result(args, result)
    if args.repair_cmd == "run" and result.get("status") != "VERIFIED":
        return 2
    if args.repair_cmd == "trace" and result.get("state") == "INCOMPLETE":
        return 2
    return 0


def _execute_repair_command(args, repair_sandbox):
    if args.repair_cmd == "trace":
        from .deep_audit import write_deep_audit_lineage

        return write_deep_audit_lineage(
            Path(args.root), args.run_id, approval_sha256=args.approval_sha256
        )
    if args.repair_cmd in {"approve", "run", "revoke", "stop"}:
        return _execute_approved_command(args, repair_sandbox)
    out_dir = Path(args.root) / args.out_dir if args.out_dir else None
    if args.repair_cmd == "scope":
        result = repair_sandbox.create_repair_scope(
            Path(args.root),
            args.change_list,
            args.changed,
            audit_run_id=args.audit_run_id,
            finding_ids=args.finding_id,
            context_budget_bytes=args.context_budget_bytes,
        )
        if args.out_dir:
            result["artifacts"] = repair_sandbox.write_repair_scope_artifacts(
                result, Path(args.root), out_dir
            )
        return result
    result = repair_sandbox.inspect_repair_candidate(
        Path(args.root), Path(args.scope), Path(args.patch)
    )
    if args.out_dir:
        result["artifacts"] = repair_sandbox.write_repair_candidate_artifacts(
            result, Path(args.root), out_dir
        )
    return result


def _load_repair_checks(root: Path, value: str, repair_sandbox, expected_sha256=None):
    """Read bounded local check data without granting execution authority."""
    try:
        workspace = root.resolve()
        path = (workspace / value).resolve()
        path.relative_to(workspace)
        if not path.is_file() or path.stat().st_size > 1_000_000:
            raise ValueError("checks must be an existing file of at most 1 MB")
        with path.open("rb") as stream:
            raw = stream.read(1_000_001)
        if len(raw) > 1_000_000:
            raise ValueError("checks exceed the input limit")
        if expected_sha256 is not None:
            if hashlib.sha256(raw).hexdigest() != expected_sha256:
                raise ValueError("checks changed after operator review")
        checks = json.loads(raw.decode("utf-8"))
        if not isinstance(checks, list):
            raise ValueError("checks must be a JSON array")
        return checks
    except (OSError, ValueError) as exc:
        raise repair_sandbox.RepairSandboxError(
            "REPAIR_CHECKS_INPUT_INVALID",
            "checks must be a bounded workspace-contained JSON array",
        ) from exc


def _execute_approved_command(args, repair_sandbox):
    """Route explicit operator commands to the sealed repair controller."""
    root = Path(args.root)
    if args.repair_cmd == "approve":
        return repair_sandbox.create_repair_approval(
            root,
            Path(args.scope),
            Path(args.patch),
            approved_by=args.approved_by,
            confirmation=args.confirmation,
            expires_at=args.expires_at,
            container_image=args.container_image,
            container_digest=args.container_digest,
            checks=_load_repair_checks(
                root, args.checks, repair_sandbox, args.checks_sha256
            ),
            audit_run_id=args.audit_run_id,
        )
    if args.repair_cmd == "run":
        return repair_sandbox.execute_approved_repair(root, Path(args.approval))
    if args.repair_cmd == "revoke":
        return repair_sandbox.revoke_repair_approval(
            root, args.approval_sha256, revoked_by=args.requested_by, reason=args.reason
        )
    return repair_sandbox.request_repair_stop(
        root, args.approval_sha256, requested_by=args.requested_by, reason=args.reason
    )


def _repair_error(args, exc) -> int:
    message = str(exc)
    if args.repair_cmd in {"approve", "run", "revoke", "stop"}:
        schema = "factory.repair_approval.error.v1"
        message = "repair command rejected; use the error code to correct the approval or inspect local attempt evidence"
    else:
        schema = (
            "factory.repair_scope.error.v1"
            if args.repair_cmd == "scope"
            else "factory.repair_candidate.error.v1"
        )
    marker = (
        "REPAIR_SANDBOX_PATH_REJECTED"
        if "PATH" in exc.code or exc.code == "REPAIR_CANDIDATE_OUT_OF_SCOPE"
        else "REPAIR_SANDBOX_INPUT_UNAVAILABLE"
    )
    payload = {
        "schema": schema,
        "marker": marker,
        "code": exc.code,
        "message": message,
    }
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if args.json
        else f"repair {args.repair_cmd} failed: {exc.code}: {message}",
        file=sys.stderr,
    )
    return 2


def _render_repair_result(args, result) -> None:
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    if args.repair_cmd in {"approve", "run", "revoke", "stop", "trace"}:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    print(f"factory repair {args.repair_cmd} (supervised, no patch apply)")
    print("=" * 54)
    if args.repair_cmd == "scope":
        print(f"scope       : {result['scope_id']}")
        print(f"changed path: {len(result['paths'])}")
        print(
            f"context     : {result['context_budget']['measured_bytes']} / {result['context_budget']['limit_bytes']} bytes ({result['context_budget']['decision']})"
        )
        print(
            "next        : external supervised candidate, independent verifier, human apply"
        )
    else:
        print(f"candidate   : {result['candidate_sha256']}")
        print(f"touched path: {len(result['touched_paths'])}")
        print("next        : independent verifier, then human diff review and apply")
    if result.get("artifacts"):
        print(f"packet      : {result['artifacts']['paths']['markdown']}")
    print(
        "authority   : no source modification, test execution, commit, merge, publication, deployment, credential, or network action"
    )


def _run_jetbrains(args) -> int:
    from . import jetbrains_handshake

    root = Path(args.root).resolve()
    try:
        payload = _jetbrains_payload(args, root, jetbrains_handshake)
    except (
        jetbrains_handshake.JetBrainsHandshakeError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        return _jetbrains_error(args, exc)
    _render_jetbrains_result(args, payload)
    return _jetbrains_exit_code(args, payload)


def _jetbrains_payload(args, root: Path, handshake):
    if args.jetbrains_cmd == "mission":
        return handshake.build_agent_proof_mission(
            root, Path(args.scope), args.changed or None
        )
    if args.jetbrains_cmd == "status":
        return handshake.jetbrains_handshake_projection(root)
    analysis_path = args.qodana_sarif or args.analysis_sarif
    analysis_provider = "qodana" if args.qodana_sarif else args.analysis_provider
    payload = handshake.evaluate_jetbrains_handshake(
        root,
        Path(args.scope),
        args.changed,
        Path(analysis_path),
        Path(args.e2e_receipt) if args.e2e_receipt else None,
        analysis_provider=analysis_provider,
        max_new_errors=args.max_new_errors,
        max_new_warnings=args.max_new_warnings,
    )
    handshake.write_jetbrains_handshake(root, payload, Path(args.out))
    return payload


def _jetbrains_error(args, exc) -> int:
    code = getattr(exc, "code", "JETBRAINS_HANDSHAKE_INPUT_INVALID")
    error = {
        "schema": "factory.jetbrains-proof-handshake.error.v1",
        "marker": "JETBRAINS_PROOF_HANDSHAKE_REFUSED",
        "code": code,
        "message": str(exc),
    }
    print(
        json.dumps(error, indent=2, sort_keys=True)
        if args.json
        else f"jetbrains {args.jetbrains_cmd} refused: {code}: {exc}",
        file=sys.stderr,
    )
    return 2


def _render_jetbrains_result(args, payload) -> None:
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if args.json
        else payload.get(
            "mission_text", payload.get("marker", "JETBRAINS_PROOF_HANDSHAKE_OK")
        )
    )


def _jetbrains_exit_code(args, payload) -> int:
    if (
        args.jetbrains_cmd == "handshake"
        and payload["verdict"] != "ready_for_human_review"
    ):
        return 1
    return 0


# First Proof diagnostics, CI summaries and assertion suggestions.
def _find_test_fn(source: str, func_part: str) -> Any:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    return next(
        (
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.FunctionDef) and n.name == func_part
        ),
        None,
    )


def _suggest_assertion_diff(
    workspace: Path, subject: dict[str, Any]
) -> dict[str, str] | None:
    """Suggest a concrete 1-line assertion for a missed First Proof test."""

    file_part, _, func_part = str(subject.get("test") or "").partition("::")
    fn_name = str(subject.get("function") or "").rsplit(":", 1)[-1].rsplit(".", 1)[-1]
    if not file_part or not func_part or not fn_name:
        return None
    test_path = (workspace / file_part).resolve()
    try:
        if not test_path.is_relative_to(workspace.resolve()) or not test_path.is_file():
            return None
        source = test_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    target_test = _find_test_fn(source, func_part)
    if target_test is None:
        return None
    lines = source.splitlines()
    mut = subject.get("mutation") or {}
    orig, broken = mut.get("original", "break"), mut.get("broken", "broken")
    for stmt in target_test.body:
        indent = lines[stmt.lineno - 1][
            : len(lines[stmt.lineno - 1]) - len(lines[stmt.lineno - 1].lstrip())
        ]
        if (
            isinstance(stmt, ast.Assign)
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.targets[0], ast.Name)
            and getattr(stmt.value.func, "id", None) == fn_name
        ):
            var = stmt.targets[0].id
            return {
                "file": file_part,
                "hint": f"Assert `{var}` equals the expected value affected by `{orig}` -> `{broken}`.",
                "diff": f"+{indent}assert {var} == <expected>  # catches {orig} -> {broken}",
            }
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = ast.get_source_segment(source, stmt.value)
            if call and fn_name in call:
                return {
                    "file": file_part,
                    "hint": f"Capture and assert the return value of `{call}` (catches `{orig}` -> `{broken}`).",
                    "diff": f"-{indent}{call}\n+{indent}assert {call} == <expected>",
                }
        upgrade = _assert_upgrade(source, lines, stmt, fn_name, orig, broken)
        if upgrade:
            return {"file": file_part, **upgrade}
    return None


def _assert_upgrade(
    source: str, lines: list[str], stmt: Any, fn_name: str, orig: str, broken: str
) -> dict[str, str] | None:
    """Strengthen an existing assert: check the value, or cross the changed branch."""

    line = lines[stmt.lineno - 1]
    indent = line[: len(line) - len(line.lstrip())]
    weak = _type_only_assertion(source, stmt, fn_name)
    if weak:
        return {
            "hint": f"Assert the value of `{weak}`, not only its type (catches `{orig}` -> `{broken}`).",
            "diff": f"-{line}\n+{indent}assert {weak} == <expected>",
        }
    if not isinstance(stmt, ast.Assert):
        return None
    test = stmt.test
    calls = [
        node
        for node in ast.walk(test)
        if isinstance(node, ast.Call)
        and fn_name
        in {getattr(node.func, "id", None), getattr(node.func, "attr", None)}
    ]
    if not calls:
        return None
    exact = (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq)
        and len(calls) == 1
        and calls[0] in (test.left, test.comparators[0])
    )
    if not exact:
        call = ast.get_source_segment(source, calls[0]) or f"{fn_name}(...)"
        return {
            "hint": f"Compare `{call}` with its exact expected value (catches `{orig}` -> `{broken}`).",
            "diff": f"-{line}\n+{indent}assert {call} == <expected>",
            "fix": f"compare `{call}` with its exact expected value",
        }
    return {
        "hint": (
            f"Your assertion uses inputs where `{orig}` and `{broken}` give the "
            f"same result. Add a case where `{orig}` changes the result."
        ),
        "diff": f"+{indent}assert {fn_name}(<input where {orig} changes the result>) == <expected>",
        "fix": f"add a case where `{orig}` changes the result",
    }


def _type_only_assertion(source: str, stmt: Any, fn_name: str) -> str | None:
    """Return the call inside ``assert isinstance(call, T)`` when it calls fn_name."""

    test = stmt.test if isinstance(stmt, ast.Assert) else None
    if not (
        isinstance(test, ast.Call)
        and getattr(test.func, "id", None) == "isinstance"
        and test.args
        and isinstance(test.args[0], ast.Call)
    ):
        return None
    call = ast.get_source_segment(source, test.args[0])
    return call if call and fn_name in call else None


_PROOF_TOOLS = {
    "JavaScript/TypeScript": ("node", "Node 22 and the factory extra"),
    "C": ("clang", "Clang and the platform C SDK"),
    "C++": ("clang++", "Clang++ and the platform C++ SDK"),
    "Go": ("go", "Go test"),
    "Java": ("mvn", "Maven Surefire"),
    "Kotlin": ("mvn", "Maven Surefire"),
    "PHP": ("phpunit", "PHPUnit"),
    "Ruby": ("ruby", "Minitest"),
    "Rust": ("cargo", "Cargo with a tracked Cargo.lock"),
    "Swift": ("swift", "SwiftPM XCTest"),
}


def _proof_routes(survey):
    import shutil

    counts = survey.get("other_language_test_files", {})
    for language, count in counts.items():
        tool, requirement = _PROOF_TOOLS[language]
        js = tool == "node"
        yield {
            "language": language,
            "file_hints": count,
            "status": "MANIFEST_REQUIRED",
            "command": "factory first-proof --"
            + ("typescript" if js else "native")
            + "-manifest PATH",
            "requires": requirement
            if js
            else f"Trusted Git snapshot and {requirement}",
            "tool": tool,
            "on_path": bool(shutil.which(tool)),
        }


def _show_proof_routes(survey, routes=None):
    for key, label in (
        ("omitted_python_files", "pytest files outside the search limit"),
        ("unreadable_directories", "unreadable directories"),
        ("unreadable_python_files", "unreadable Python test files"),
    ):
        if survey.get(key):
            print(f"  {survey[key]} {label}")
    if survey.get("other_language_test_files"):
        print(
            "Other test files detected by name. Review a trusted manifest before running:"
        )
        for route in routes if routes is not None else _proof_routes(survey):
            missing = "" if route["on_path"] else f", {route['tool']} missing from PATH"
            print(
                f"  {route['language']} ({route['file_hints']})  {route['command']}  [{route['requires']}{missing}]"
            )


def _write_first_proof_comment(
    args: Any,
    result: dict[str, Any] | None,
    since: str | None,
    skipped_reason: str | None = None,
) -> None:
    """Write the story-style pull-request comment when --comment-out is given."""
    target = getattr(args, "comment_out", None)
    if not target:
        return
    from .github_proof_review import render_first_proof_comment

    activation = (result or {}).get("activation") or {}
    subject = activation.get("subject") or {}
    suggestion = (
        _suggest_assertion_diff(Path(args.root).resolve(), subject)
        if activation.get("marker") == "HOLLOW_TEST_DETECTED"
        else None
    )
    body = render_first_proof_comment(
        result,
        since=since,
        suggestion=suggestion,
        share=not getattr(args, "no_share", False),
        skipped_reason=skipped_reason,
    )
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body, encoding="utf-8", newline="\n")


def _first_proof_repo_error(args: Any, exc: Exception) -> int | None:
    """Report a run that could not finish; None falls back to the sample."""
    code = getattr(exc, "code", "E_FIRST_PROOF_FAILED")
    since = getattr(args, "since", None)
    survey = getattr(exc, "discovery", {})
    if code == "E_FIRST_PROOF_INCOMPLETE":
        _write_first_proof_comment(args, None, since, skipped_reason=str(exc))
    if code == "E_FIRST_PROOF_NO_CHANGED_CANDIDATE":
        uncovered = getattr(exc, "uncovered", ())
        return _first_proof_nothing_changed(args, since, survey, uncovered)
    if args.json:
        error = {
            "schema": "factory.first-proof.error.v1",
            "code": code,
            "message": str(exc),
        }
        if survey:
            error.update(discovery=survey, routes=list(_proof_routes(survey)))
        print(json.dumps(error, indent=2, sort_keys=True), file=sys.stderr)
        return 2
    print(f"Could not run a proof on your tests ({code}): {exc}")
    _show_proof_routes(survey)
    if since or getattr(args, "test", None) or code in _NO_SAMPLE_CODES:
        return 2
    if survey.get("other_language_test_files"):
        return 2
    if code == "E_FIRST_PROOF_NO_CANDIDATE":
        for line in _no_candidate_lines(Path(args.root).resolve(), survey):
            print(line)
    print(
        "Showing the built-in sample instead, so you can see what a hollow test looks like."
    )
    print()
    return None


_NO_SAMPLE_CODES = {"E_FIRST_PROOF_INCOMPLETE", "E_FIRST_PROOF_NOT_RUNNABLE"}


def _first_proof_nothing_changed(
    args: Any, since: str | None, survey, uncovered=()
) -> int:
    message = f"No eligible pytest test covers a function changed since {since}."
    if uncovered:
        message = (
            f"UNCOVERED  {len(uncovered)} function(s) changed since {since}: no pytest"
            " file names them or their module: " + ", ".join(uncovered)
        )
    if survey.get("other_language_test_files"):
        message += " Other languages were not tested. Run factory first-proof --discover to see the available routes."
    if not args.json:
        _show_proof_routes(survey)
    print(
        json.dumps(
            {
                "schema": "factory.first-proof.skipped.v1",
                "status": "UNCOVERED" if uncovered else "NO_ELIGIBLE_TEST",
                "uncovered": list(uncovered),
                "message": message,
                "discovery": survey,
                "routes": list(_proof_routes(survey)),
            }
        )
        if args.json
        else message
    )
    _write_step_summary(["### Test check on this change", "", message])
    _write_first_proof_comment(
        args,
        None,
        since,
        skipped_reason=message
        if uncovered or survey.get("other_language_test_files")
        else None,
    )
    return 1 if uncovered and getattr(args, "strict", False) else 0


def _no_candidate_lines(root: Path, survey=None) -> list[str]:
    """Explain automatic pytest discovery separately from manifest-based proofs."""
    from .adoption import first_proof_survey

    survey = survey or first_proof_survey(root)
    lines = [
        f"Looked at {survey['python_tests']} pytest tests in {survey['python_test_files']} Python test files."
    ]
    if survey["no_repo_function_call"]:
        lines.append(
            f"  {survey['no_repo_function_call']} call no function imported from this repository."
        )
    if survey["function_not_breakable"]:
        lines.append(
            f"  {survey['function_not_breakable']} call only functions with nothing to change"
            " (no comparison, and/or, or return value) or longer than 120 lines."
        )
    for language, count in sorted(survey["other_language_test_files"].items()):
        lines.append(
            f"  {count} {language} test files: first-proof checks Python automatically. Use a reviewed manifest for this language."
        )
    lines.append(
        "A test qualifies when it calls a function defined in this repository, for example"
        " `from shop.pricing import total` and then `total(...)`."
    )
    return lines


def _step_summary_lines(activation: dict[str, Any], since: str | None) -> list[str]:
    subject = activation["subject"]
    mutation = subject["mutation"]
    where = f"`{subject['function']}`, line {mutation['line']}"
    change = f"`{mutation['original']}` → `{mutation['broken']}`"
    title = "### Test check on this change" if since else "### Test check"
    if activation["marker"] == "HOLLOW_TEST_DETECTED":
        verdict = (
            f"**Hollow test:** `{subject['test']}` still passes when {where}"
            f" is changed ({change}). Assert on the result to make it catch this."
        )
    else:
        verdict = f"`{subject['test']}` caught a break in {where} ({change})."
    lines = [title, "", verdict]
    if activation["marker"] == "HOLLOW_TEST_DETECTED":
        suggestion = _suggest_assertion_diff(Path(".").resolve(), subject)
        if suggestion:
            lines.extend(
                [
                    "",
                    f"Suggested fix in `{suggestion['file']}`:",
                    "```diff",
                    suggestion["diff"],
                    "```",
                ]
            )
    others = [row for row in activation["tried"] if row["test"] != subject["test"]]
    lines += [""] if others else []
    lines += [
        f"- `{row['test']}`: {row['outcome'].replace('_', ' ')}" for row in others
    ]
    return lines


def _write_step_summary(lines: list[str]) -> None:
    """Append to the GitHub Actions job summary when running in Actions."""

    path = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError:
        return


def _print_install_hint() -> None:
    """Tell uvx users how to keep the ``factory`` command the next steps use."""
    import shutil

    if shutil.which("factory") is None:
        print()
        print("To keep the factory command: uv tool install factoryline-code-factory")


def _print_repo_result(result: dict[str, Any]) -> None:
    activation = result["activation"]
    subject = activation["subject"]
    hollow = activation["marker"] == "HOLLOW_TEST_DETECTED"
    mutation = subject["mutation"]
    print()
    print(_outcome_label("hollow" if hollow else "caught") + subject["test"])
    print(
        f"{'':8}{subject['function']}, line {mutation['line']}:  "
        + _paint(f"{mutation['original']}  ->  {mutation['broken']}", "bold")
    )
    print(f"{'':8}{_verdict_line(activation)}")
    for row in activation["tried"]:
        if row["test"] != subject["test"]:
            print(_outcome_label(row["outcome"]) + row["test"] + _skip_reason(row))
    score = _break_score(activation["tried"])
    if score:
        print()
        print(_paint(score, "bold"))
    print()
    suggestion = None
    if hollow:
        root_hint = Path(result.get("proof_card", {}).get("root") or ".").resolve()
        suggestion = _suggest_assertion_diff(
            root_hint, subject
        ) or _suggest_assertion_diff(Path(".").resolve(), subject)
        if suggestion:
            print(_paint("Suggested assertion fix", "bold"))
            print(f"  {suggestion['hint']}")
            for diff_line in suggestion["diff"].splitlines():
                print(f"  {diff_line}")
            print()
    _print_repo_next(subject, hollow, (suggestion or {}).get("fix"))
    print(
        _paint(
            f"Card: {result['proof_card']['paths']['svg']} (no code, paths, or repository name on it)",
            "dim",
        )
    )


_LABELS = {"caught": ("CAUGHT", "green"), "hollow": ("MISSED", "red")}


def _outcome_label(outcome: str) -> str:
    word, style = _LABELS.get(outcome, ("SKIPPED", "dim"))
    return _paint(f"{word:<8}", style)


def _skip_reason(row: dict[str, Any]) -> str:
    if row["outcome"] in _LABELS:
        return ""
    return _paint(f"  ({row['outcome'].replace('_', ' ')})", "dim")


_STYLES = {"bold": "1", "dim": "2", "red": "1;31", "green": "1;32", "cyan": "36"}


def _paint(text: str, style: str) -> str:
    """ANSI colour for a person at a terminal; plain text everywhere else."""
    return f"\033[{_STYLES[style]}m{text}\033[0m" if _color_enabled() else text


def _color_enabled() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    tty = getattr(sys.stdout, "isatty", lambda: False)()
    return tty and os.environ.get("TERM") != "dumb" and _windows_vt_ok()


def _windows_vt_ok() -> bool:
    """Turn on ANSI handling in a Windows console; other systems already have it."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel = ctypes.windll.kernel32
        handle = kernel.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        kernel.GetConsoleMode(handle, ctypes.byref(mode))
        return bool(kernel.SetConsoleMode(handle, mode.value | 0x0004))
    except (AttributeError, OSError):
        return False


def _verdict_line(activation: dict[str, Any]) -> str:
    subject = activation["subject"]
    chosen = next((r for r in activation["tried"] if r["test"] == subject["test"]), {})
    if activation["marker"] != "HOLLOW_TEST_DETECTED":
        return "Your test caught the break."
    if chosen.get("test_has_assertion") is False:
        return (
            "Your test runs this line but has no assertion, so it cannot fail when it breaks.\n"
            + " " * 8
            + _paint(
                "factory scan calls this QUALITY_UNKNOWN_TEST_ORACLE; this run proves it.",
                "dim",
            )
        )
    return (
        "Your test runs this line and still passes when it is changed,"
        " so it does not check what this line does."
    )


def _break_score(tried: list[dict[str, Any]]) -> str:
    caught = sum(1 for row in tried if row.get("outcome") == "caught")
    hollow = sum(1 for row in tried if row.get("outcome") == "hollow")
    if caught + hollow < 2:
        return ""
    return f"Your tests caught {caught} of {caught + hollow} deliberate breaks."


def _print_repo_next(
    subject: dict[str, Any], hollow: bool, fix: str | None = None
) -> None:
    print(_paint("Next", "bold"))
    if hollow:
        function = subject["function"].rsplit(":", 1)[-1]
        fix = fix or f"assert on what {function}() returns"
        print(f"  Fix it:     in {subject['test']}, {fix}")
        _print_step("Re-check:", f"factory first-proof --test {subject['test']}")
    else:
        _print_step("Try another:", "factory first-proof --mine")
    _print_step("Every PR:", "factory first-proof --since origin/main")
    _print_step("Your code:", "factory scan --root .")
    _print_install_hint()


def _print_step(label: str, command: str) -> None:
    print(f"  {label:<11} " + _paint(command, "cyan"))


_BLOCKING_SEVERITIES = ("CRITICAL", "HIGH")
# Findings that mean "could not check", not "found a problem".
_UNJUDGED_RULES = {
    "SECURITY_AUDIT_INCOMPLETE",
    "SECURITY_SOURCE_TOO_LARGE",
    "SECURITY_SOURCE_UNREADABLE",
    "SECURITY_FINDING_CONSERVATION_FAILED",
}


def _scan_result_line(result: dict) -> tuple[str, str]:
    """One plain sentence a newcomer can act on, ahead of the evidence detail."""
    gate = result.get("gate") or {}
    accepted = {row.get("finding_id") for row in gate.get("accepted_findings", [])}
    rows = _scan_findings(result)
    findings = [r for r in rows if r.get("finding_id") not in accepted]
    unjudged = [r for r in findings if r.get("code") in _UNJUDGED_RULES]
    severities = [
        str(r.get("severity", "")).upper() for r in findings if r not in unjudged
    ]
    blocking = [s for s in _BLOCKING_SEVERITIES if s in severities]
    if gate.get("decision") == "FAIL":
        suffix = f"; {len(accepted)} accepted by the baseline" if accepted else ""
        count = _plural(gate["failing"], "new finding")
        return f"{count} at {gate['threshold']} or above{suffix}.", "red"
    fresh = sum(gate.get("new_counts", {}).values())
    if accepted and gate.get("decision") == "PASS" and fresh:
        return (
            f"{_plural(fresh, 'new finding')} below the {gate['threshold']} threshold; "
            f"{len(accepted)} accepted by the baseline.",
            "bold",
        )
    if blocking and gate.get("decision") not in {"BLOCKED", "PASS"}:
        count = sum(s in _BLOCKING_SEVERITIES for s in severities)
        detail = ", ".join(f"{severities.count(s)} {s}" for s in blocking)
        return f"{_plural(count, 'problem')} to fix before release ({detail}).", "red"
    blocked = result.get("state") in {"BLOCKED", "INVALID"}
    if (
        unjudged
        or gate.get("decision") == "BLOCKED"
        or (blocked and gate.get("decision") != "PASS")
    ):
        return "The scan could not check everything; see why below.", "red"
    from .security_sensors.fast_checks import launch_headline

    if launch := launch_headline(result.get("fast_checks")):
        return launch, "red"
    if accepted and not fresh:
        return f"No new problems; {len(accepted)} accepted by the baseline.", "green"
    if severities:
        return (
            f"No blocking problems; {_plural(len(severities), 'note')} below.",
            "bold",
        )
    coverage = result.get("static_security", {}).get("audit_coverage", {})
    coverage = coverage.get("python_ast_security", coverage)
    checked = _plural(coverage.get("files_audited", 0), "Python file")
    if result.get("source_partition"):
        return f"No problems in this partition ({checked}); scan the others.", "bold"
    if result.get("state") == "PASS" and result.get("verdict") == "PASS":
        return f"No problems found in {checked}.", "green"
    return f"No problems found in {checked} (static checks; coverage below).", "bold"


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'s' * (count != 1)}"
