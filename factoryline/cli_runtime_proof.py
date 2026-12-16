"""CLI boundary for admission, E2E, and reality-proof execution surfaces."""

from __future__ import annotations

import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any


def add_parser(sub: Any) -> None:
    """Register runtime-proof command families."""
    e2e = sub.add_parser("e2e", help="run a native proof-by-sabotage E2E command pair")
    e2e_sub = e2e.add_subparsers(required=True, dest="e2e_cmd")
    e2e_verify = e2e_sub.add_parser(
        "verify",
        help="run approved positive and negative argv commands without vendor access",
    )
    e2e_verify.add_argument("--root", default=".")
    e2e_verify.add_argument(
        "--manifest",
        required=True,
        help="workspace-contained factory.e2e_proof_manifest.v1 JSON path",
    )
    e2e_verify.add_argument(
        "--out-dir",
        help="explicit local directory for receipt, Mermaid, and captured output artifacts",
    )
    e2e_verify.add_argument("--json", action="store_true")

    reality = sub.add_parser(
        "reality",
        help="run one approved behavior promise through a supervised local proof pair",
    )
    reality_sub = reality.add_subparsers(required=True, dest="reality_cmd")
    reality_verify = reality_sub.add_parser(
        "verify",
        help="bind an approved happy and negative check to one product behavior",
    )
    reality_verify.add_argument("--root", default=".")
    reality_verify.add_argument(
        "--manifest",
        required=True,
        help="workspace-contained factory.reality-check-manifest.v1 JSON path",
    )
    reality_verify.add_argument(
        "--out-dir",
        help="explicit local directory for public receipt, Markdown, and Mermaid artifacts",
    )
    reality_verify.add_argument("--json", action="store_true")
    reality_inspect = reality_sub.add_parser(
        "inspect",
        help="validate declared positive and negative intent assertions without execution",
    )
    reality_inspect.add_argument("--root", default=".")
    reality_inspect.add_argument(
        "--manifest",
        required=True,
        help="workspace-contained factory.reality-check-manifest.v1 JSON path",
    )
    reality_inspect.add_argument("--json", action="store_true")

    admission = sub.add_parser(
        "admission", help="seal and revalidate a local external-run admission packet"
    )
    admission_sub = admission.add_subparsers(required=True, dest="admission_cmd")
    admission_prepare = admission_sub.add_parser(
        "prepare", help="seal one externally enforced run proposal without invoking it"
    )
    admission_prepare.add_argument("passport")
    admission_prepare.add_argument("request")
    admission_prepare.add_argument("--root", default=".")
    admission_prepare.add_argument("--out-dir")
    admission_prepare.add_argument(
        "--require-intake",
        action="store_true",
        help="require an authoritative intake-parameter binding before sealing admission",
    )
    admission_prepare.add_argument("--json", action="store_true")
    admission_verify = admission_sub.add_parser(
        "verify", help="revalidate one sealed packet before a harness consumes it"
    )
    admission_verify.add_argument("packet")
    admission_verify.add_argument("--root", default=".")
    admission_verify.add_argument("--json", action="store_true")


def add_loop_parser(sub: Any) -> None:
    """Register the Loop Passport CLI in the runtime-proof command module."""
    loop = sub.add_parser(
        "loop", help="create and verify portable governed-loop contracts"
    )
    commands = loop.add_subparsers(required=True, dest="loop_cmd")
    init = commands.add_parser(
        "init", help="write a conservative Loop Passport manifest"
    )
    init.add_argument("loop_id")
    init.add_argument("--owner", required=True)
    init.add_argument("--root", default=".")
    init.add_argument("--force", action="store_true")
    init.add_argument("--json", action="store_true")
    validate = commands.add_parser(
        "validate", help="validate a Loop Passport manifest fail closed"
    )
    validate.add_argument("manifest")
    validate.add_argument("--json", action="store_true")
    passport = commands.add_parser(
        "passport", help="write a hash-bound Loop Passport and Mermaid graph"
    )
    passport.add_argument("manifest")
    passport.add_argument("--root", default=".")
    passport.add_argument("--json", action="store_true")
    verify = commands.add_parser(
        "verify", help="verify a Loop Passport and its manifest binding"
    )
    verify.add_argument("passport")
    verify.add_argument("--json", action="store_true")
    budget = commands.add_parser(
        "budget", help="write a fail-closed receipt for supplied loop usage"
    )
    budget.add_argument("manifest")
    budget.add_argument("usage")
    budget.add_argument("--root", default=".")
    budget.add_argument("--json", action="store_true")
    runtime = commands.add_parser(
        "runtime", help="reserve, settle, and inspect runtime budget actions"
    )
    add_loop_runtime_parser(runtime)


def add_loop_runtime_parser(parser: Any) -> None:
    """Register one consolidated Loop runtime command family."""
    commands = parser.add_subparsers(required=True, dest="loop_runtime_cmd")
    for name, help_text in (
        ("session", "create or resume a durable budget session"),
        ("admit", "reserve one action before running it"),
        ("settle", "reconcile an admitted action with measured usage"),
        ("status", "show settled plus reserved runtime usage"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("passport")
        command.add_argument("--run-id", required=True)
        command.add_argument("--root", default=".")
        command.add_argument("--json", action="store_true")
        if name in {"admit", "settle"}:
            command.add_argument(
                "--values", required=True, help="JSON file with all four usage values"
            )
            command.add_argument("--action-id", required=True)


def run_loop_runtime(args: Any) -> int:
    """Run one local Loop budget operation and print its actionable receipt."""
    try:
        result, code = _loop_runtime_action(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        result = {
            "schema": "factory.loop.runtime.v1",
            "status": "INCOMPLETE",
            "next_action": "Correct the input and retry without changing the recorded budget.",
            "error": str(exc),
        }
        code = 1
    return _print_loop_runtime(args, result, code)


def _loop_runtime_action(args: Any) -> tuple[dict[str, Any], int]:
    from .loop_passport import (
        admit_budget_action,
        budget_session_status,
        settle_budget_action,
        start_budget_session,
    )

    if args.loop_runtime_cmd == "session":
        result = start_budget_session(Path(args.root), Path(args.passport), args.run_id)
        return result, 0 if result["status"] == "ACTIVE" else 1
    if args.loop_runtime_cmd == "status":
        result = budget_session_status(
            Path(args.root), Path(args.passport), args.run_id
        )
        return result, 0 if result["status"] in {"ACTIVE", "BUDGET_EXCEEDED"} else 1
    values = json.loads(
        Path(args.values).read_text(encoding="utf-8-sig"), parse_float=Decimal
    )
    if args.loop_runtime_cmd == "admit":
        result = admit_budget_action(
            Path(args.root), Path(args.passport), args.run_id, args.action_id, values
        )
        return result, 0 if result["status"] == "ADMITTED" else 1
    result = settle_budget_action(
        Path(args.root), Path(args.passport), args.run_id, args.action_id, values
    )
    return result, 0 if result["status"] == "SETTLED" else 1


def _print_loop_runtime(args: Any, result: dict[str, Any], code: int) -> int:
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"Loop runtime: {result.get('status', 'INCOMPLETE')}")
        print(f"  next: {result.get('next_action', 'Inspect the receipt.')}")
        if result.get("path"):
            print(f"  ledger: {result['path']}")
        if result.get("error"):
            print(
                f"  detail: {result['error']}", file=sys.stderr if code else sys.stdout
            )
    return code


def _run_admission(args: Any) -> int:
    from .run_admission import AdmissionError, prepare_admission, verify_admission

    try:
        if args.admission_cmd == "prepare":
            result = prepare_admission(
                Path(args.root),
                Path(args.passport),
                Path(args.request),
                Path(args.out_dir) if args.out_dir else None,
                require_intake=args.require_intake,
            )
            code = 0
        else:
            result = verify_admission(Path(args.root), Path(args.packet))
            code = 0 if result["verdict"] == "READY" else 1
    except AdmissionError as exc:
        result = {
            "schema": "factory.run-admission.error.v1",
            "code": exc.code,
            "message": str(exc),
        }
        code = 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif code == 0:
        print(f"admission: {result.get('marker', result.get('verdict'))}")
    else:
        print(json.dumps(result, indent=2, sort_keys=True), file=sys.stderr)
    return code


def _run_e2e(args: Any) -> int:
    from .e2e_proof import (
        E2EProofError,
        public_e2e_proof_receipt,
        verify_e2e_proof,
        write_e2e_proof_artifacts,
    )

    workspace = Path(args.root).resolve()
    manifest = Path(args.manifest)
    if not manifest.is_absolute():
        manifest = workspace / manifest
    try:
        receipt = verify_e2e_proof(workspace, manifest)
        artifacts = (
            write_e2e_proof_artifacts(receipt, Path(args.out_dir))
            if args.out_dir
            else None
        )
    except E2EProofError as exc:
        error = {
            "schema": "factory.e2e_proof.error.v1",
            "marker": exc.code,
            "code": exc.code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"e2e proof failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    public = public_e2e_proof_receipt(receipt)
    if args.json:
        output = {"receipt": public}
        if artifacts:
            output["artifacts"] = artifacts
        print(json.dumps(output, indent=2, sort_keys=True))
    else:
        _print_e2e_summary(public, artifacts)
    return 0 if public["ok"] else 1


def _print_e2e_summary(
    public: dict[str, Any], artifacts: dict[str, Any] | None
) -> None:
    print("factory e2e verify")
    print("=" * 44)
    print(f"proof id : {public['manifest']['id']}")
    print(
        f"result   : {public['marker']} ({'passing' if public['ok'] else 'non-passing'})"
    )
    for label in ("positive", "negative"):
        command = public["commands"][label]
        print(f"{label:8} : {command['status']} / exit {command['exit_code']}")
    print(
        "authority: caller-approved local test execution only; no release, deployment, credential, or egress enforcement"
    )
    if artifacts:
        print(f"packet   : {artifacts['paths']['markdown']}")


def _run_reality(args: Any) -> int:
    from .reality_check import (
        RealityCheckError,
        inspect_reality_intent,
        run_reality_check,
        write_reality_check_artifacts,
    )

    workspace = Path(args.root).resolve()
    manifest = Path(args.manifest)
    if not manifest.is_absolute():
        manifest = workspace / manifest
    try:
        if args.reality_cmd == "inspect":
            inspection = inspect_reality_intent(workspace, manifest)
            _print_reality_inspection(inspection, args.json)
            return 0
        receipt = run_reality_check(workspace, manifest)
        artifacts = (
            write_reality_check_artifacts(receipt, Path(args.out_dir))
            if args.out_dir
            else None
        )
    except RealityCheckError as exc:
        error = {
            "schema": "factory.reality-check.error.v1",
            "marker": exc.code,
            "code": exc.code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"reality check failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    _print_reality_result(receipt, artifacts, args.json)
    return 0 if receipt["ok"] else 1


def _print_reality_inspection(inspection: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(inspection, indent=2, sort_keys=True))
        return
    print("factory reality inspect")
    print("=" * 44)
    print(f"promise  : {inspection['manifest']['behavior']['promise']}")
    print(
        f"coverage : {len(inspection['positive_assertion_ids'])} positive / {len(inspection['negative_assertion_ids'])} negative assertions"
    )
    print("execution: locked; this only validates the declared intent contract")


def _print_reality_result(
    receipt: dict[str, Any], artifacts: dict[str, Any] | None, as_json: bool
) -> None:
    if as_json:
        output = {"receipt": receipt}
        if artifacts:
            output["artifacts"] = artifacts
        print(json.dumps(output, indent=2, sort_keys=True))
        return
    print("factory reality verify")
    print("=" * 44)
    print(f"promise  : {receipt['manifest']['behavior']['promise']}")
    print(
        f"result   : {receipt['marker']} ({'passing' if receipt['ok'] else 'non-passing'})"
    )
    print(
        "authority: caller-approved local test execution only; no repair, merge, release, deployment, credential, or egress enforcement"
    )
    if artifacts:
        print(f"packet   : {artifacts['markdown']}")


def run(args: Any) -> int:
    """Execute one runtime-proof command after parser selection."""
    if args.cmd == "admission":
        return _run_admission(args)
    if args.cmd == "e2e":
        return _run_e2e(args)
    return _run_reality(args)


def _first_proof_preflight(args: Any) -> int | None:
    """Reject a missing --root; run on the caller's tests when asked."""
    if not Path(args.root).is_dir():
        print(
            f"first-proof: {args.root} is not a folder; nothing was created.",
            file=sys.stderr,
        )
        return 2
    wants_repo = any(getattr(args, name, None) for name in ("mine", "since", "test"))
    return _run_first_proof_on_repo(args) if wants_repo else None


def _open_t3_thread(args: Any) -> int:
    """Open the installed read-only watcher from the current T3 project action."""
    import os
    import subprocess
    import sysconfig

    required = (
        "T3CODE_THREAD_ID",
        "CF_T3_ENVIRONMENT_ID",
        "CF_T3_URL",
        "CF_T3_SESSION_FILE",
    )
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        print("Open a T3 terminal and configure " + ", ".join(missing), file=sys.stderr)
        return 2
    script = (
        Path(sysconfig.get_path("data"))
        / "share/code-factory/t3/t3_checkpoint_projection.mjs"
    )
    factory = Path(sysconfig.get_path("scripts")) / (
        "factory.exe" if os.name == "nt" else "factory"
    )
    if not script.is_file() or not factory.is_file():
        print(
            "Install the Code Factory wheel on the T3 host to open missions.",
            file=sys.stderr,
        )
        return 2
    command = [
        "node",
        str(script),
        "--current-thread",
        "--mission",
        "--environment-id",
        os.environ["CF_T3_ENVIRONMENT_ID"],
        "--url",
        os.environ["CF_T3_URL"],
        "--session-file",
        os.environ["CF_T3_SESSION_FILE"],
        "--worktree",
        str(Path(args.root).resolve()),
        "--factory",
        str(factory),
    ]
    if not args.json:
        command.append("--summary")
    if args.checkpoint_store:
        command.extend(["--checkpoint-store", str(args.checkpoint_store)])
    try:
        return subprocess.run(command, timeout=60, check=False).returncode
    except (OSError, subprocess.TimeoutExpired):
        print(
            "Check Node and the local T3 connection. No mission was verified.",
            file=sys.stderr,
        )
        return 2


def _first_proof_checkpoint(args: Any) -> int:
    from .adoption import AdoptionError, t3_checkpoint_first_proof, t3_current_mission
    from .e2e_proof import E2EProofError

    path = args.t3_checkpoint
    if (
        args.current_mission
        and not path
        and not any(
            (
                args.since,
                args.test,
                args.mine,
                args.out_dir,
                args.python,
                args.checkpoint_status,
                args.require_strict_spec,
            )
        )
    ):
        return _open_t3_thread(args)
    if not path or args.since or args.test or args.mine or args.out_dir:
        print(
            "Use --t3-checkpoint without --since, --test, --mine or --out-dir.",
            file=sys.stderr,
        )
        return 2
    require_spec = getattr(args, "require_strict_spec", False)
    if any(
        getattr(args, name, None) for name in ("typescript_manifest", "native_manifest")
    ) and any((args.python, args.current_mission, args.checkpoint_mission)):
        print(
            "Select one reviewed manifest without Python or mission flags.",
            file=sys.stderr,
        )
        return 2
    if require_spec and not args.checkpoint_mission:
        print("--require-strict-spec requires --checkpoint-mission.", file=sys.stderr)
        return 2
    store = args.checkpoint_store or Path.home() / ".factoryline" / "t3-checkpoints"
    try:
        if args.current_mission or args.checkpoint_mission is not None:
            mission = t3_current_mission(
                Path(args.root),
                path,
                store,
                feature=args.checkpoint_mission,
                require_strict_spec=require_spec,
            )
            print(
                json.dumps(mission, indent=2) if args.json else _mission_text(mission)
            )
            return 0
        receipt = t3_checkpoint_first_proof(
            Path(args.root),
            path,
            store,
            python=args.python,
            status_only=args.checkpoint_status,
            typescript_manifest=getattr(args, "typescript_manifest", None),
            native_manifest=getattr(args, "native_manifest", None),
        )
    except (
        AdoptionError,
        E2EProofError,
        OSError,
        UnicodeError,
        ValueError,
        KeyError,
    ) as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "schema": "factory.t3-first-proof.v1",
                        "status": "BLOCKED",
                        "message": str(exc),
                    }
                )
            )
        else:
            print(
                f"First Proof BLOCKED ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· {exc}",
                file=sys.stderr,
            )
        return 2
    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        checkpoint = receipt["checkpoint"]
        print(
            f"First Proof {receipt['status']} ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· run {checkpoint['run_id']} ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· checkpoint {checkpoint['checkpoint_id']}"
        )
    return 0


def _mission_text(mission: dict) -> str:
    feedback = mission["feedback"]
    return (
        f"Mission {mission['feature'] or 'unbound'} ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· {feedback['status']}\n"
        f"{feedback['next_human_action']}"
    )


def _first_proof_typescript(args: Any) -> int:
    """Report a reviewed ForgeLine proof in human and machine modes."""
    from .adoption import AdoptionError, run_first_proof_typescript

    if any(
        getattr(args, name, None)
        for name in (
            "mine",
            "test",
            "since",
            "python",
            "t3_checkpoint",
            "checkpoint_store",
            "checkpoint_status",
            "checkpoint_mission",
            "current_mission",
            "require_strict_spec",
        )
    ):
        return _proof_usage_error(
            args, "--typescript-manifest is a separate First Proof selection"
        )
    try:
        result = run_first_proof_typescript(
            Path(args.root),
            args.typescript_manifest,
            out_dir=Path(args.out_dir) if args.out_dir else None,
        )
    except ImportError:
        return _proof_usage_error(
            args,
            "JavaScript and TypeScript proof needs the Code Factory [factory] extra.",
        )
    except (AdoptionError, KeyError, OSError, TypeError, ValueError) as exc:
        message = (
            str(exc)
            if isinstance(exc, AdoptionError)
            else "Check the workspace and reviewed mutant manifest."
        )
        return _proof_usage_error(args, message)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"JavaScript or TypeScript proof: {result['status']}. Evidence {result['receipt_path']}"
        )
    return {"CAUGHT": 0, "MISSED": 1, "BLOCKED": 2}[result["status"]]


def _first_proof_native(args: Any) -> int:
    """Run a hash-bound native-language mutation proof from a reviewed manifest."""
    from .e2e_proof import E2EProofError, run_native_first_proof

    if any(
        getattr(args, name, None)
        for name in (
            "mine",
            "test",
            "since",
            "python",
            "typescript_manifest",
            "checkpoint_status",
            "checkpoint_store",
            "current_mission",
            "checkpoint_mission",
            "require_strict_spec",
        )
    ):
        return _proof_usage_error(
            args, "--native-manifest is a separate First Proof selection"
        )
    try:
        result = run_native_first_proof(
            Path(args.root),
            args.native_manifest,
            out_dir=Path(args.out_dir) if args.out_dir else None,
        )
    except (E2EProofError, OSError, TypeError, ValueError) as exc:
        return _proof_usage_error(
            args,
            f"Native First Proof BLOCKED ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· {exc}",
        )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        reason = (
            f" ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· {result['reason']}"
            if result["reason"]
            else ""
        )
        print(
            f"Native First Proof {result['status']}{reason} ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· "
            f"evidence {result['receipt_path']}"
        )
    return {"CAUGHT": 0, "MISSED": 1, "INCOMPLETE": 2}.get(result["status"], 2)


def _agent_hooks_payload() -> dict[str, Any]:
    return {
        "schema": "factory.agent-hooks.v1",
        "command": "factory first-proof --since HEAD",
        "claude_code": {
            "path": ".claude/settings.json",
            "config": {
                "hooks": {
                    "PostToolUse": [
                        {
                            "matcher": "Edit|Write",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "factory first-proof --since HEAD",
                                }
                            ],
                        }
                    ]
                }
            },
        },
        "cursor": {
            "path": ".cursor/hooks.json",
            "config": {
                "version": 1,
                "hooks": {
                    "afterFileEdit": [{"command": "factory first-proof --since HEAD"}]
                },
            },
        },
        "codex": {
            "path": "AGENTS.md / post-edit task",
            "command": "factory first-proof --since HEAD",
        },
        "t3_code": {
            "path": "t3.json",
            "command": "factory first-proof --since HEAD --t3-checkpoint .factory/t3-checkpoint.json",
        },
        "pre_commit": {
            "repo": "https://github.com/zrk222/code-factory",
            "hooks": [
                "code-factory-scan",
                "code-factory-janitor",
                "code-factory-first-proof",
            ],
        },
    }


def _find_test_fn(source: str, func_part: str) -> Any:
    import ast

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
    import ast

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
    import ast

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
    import ast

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
    "PHP": ("php", "PHPUnit"),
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


def _show_proof_routes(survey):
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
        for route in _proof_routes(survey):
            missing = "" if route["on_path"] else f", {route['tool']} missing from PATH"
            print(
                f"  {route['language']} ({route['file_hints']})  {route['command']}  [{route['requires']}{missing}]"
            )


def _discover_proof(args):
    from .adoption import first_proof_survey

    if any(
        getattr(args, flag, None)
        for flag in (
            "mine",
            "since",
            "test",
            "print_hooks",
            "python",
            "native_manifest",
            "typescript_manifest",
            "t3_checkpoint",
            "checkpoint_status",
            "checkpoint_store",
            "current_mission",
            "checkpoint_mission",
            "require_strict_spec",
            "comment_out",
            "out_dir",
        )
    ):
        return _proof_usage_error(
            args, "Use --discover with --root and optional --json only."
        )
    root = Path(args.root).resolve()
    if not root.is_dir():
        return _proof_usage_error(
            args, "Choose an existing project folder with --root."
        )
    survey = first_proof_survey(root)
    packet = {
        "schema": "factory.first-proof.discovery.v1",
        "executed": False,
        "discovery": survey,
        "routes": list(_proof_routes(survey)),
    }
    if args.json:
        print(json.dumps(packet, sort_keys=True))
    else:
        print(
            f"Python test files inspected: {survey['python_test_files']}. No tests ran."
        )
        if survey["python_test_files"]:
            print("  Python  factory first-proof --mine")
        _show_proof_routes(survey)
    return 0


def _proof_usage_error(args, message):
    error = {
        "schema": "factory.first-proof.error.v1",
        "code": "E_FIRST_PROOF_SELECTION",
        "message": message,
    }
    print(json.dumps(error) if args.json else message, file=sys.stderr)
    return 2


def _print_proof_hooks(args):
    payload = _agent_hooks_payload()
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print("Post-edit agent hooks (runs `factory first-proof --since HEAD`):")
        print(
            f"  Claude Code (.claude/settings.json): {json.dumps(payload['claude_code']['config'])}"
        )
        print(
            f"  Cursor      (.cursor/hooks.json)   : {json.dumps(payload['cursor']['config'])}"
        )
        print(f"  Codex       (post-edit)            : {payload['codex']['command']}")
        print(f"  T3 Code     (t3.json)              : {payload['t3_code']['command']}")
        print(
            "  pre-commit  (.pre-commit-hooks.yaml): code-factory-scan, code-factory-janitor, code-factory-first-proof"
        )
    return 0


def _run_first_proof(args: Any) -> int:
    if getattr(args, "discover", False):
        return _discover_proof(args)
    if getattr(args, "print_hooks", False):
        return _print_proof_hooks(args)
    if getattr(args, "native_manifest", None) and not getattr(
        args, "t3_checkpoint", None
    ):
        return _first_proof_native(args)
    if getattr(args, "typescript_manifest", None) and not getattr(
        args, "t3_checkpoint", None
    ):
        return _first_proof_typescript(args)
    if any(
        getattr(args, flag, None)
        for flag in (
            "t3_checkpoint",
            "checkpoint_status",
            "checkpoint_store",
            "current_mission",
            "checkpoint_mission",
            "require_strict_spec",
        )
    ):
        return _first_proof_checkpoint(args)
    from .adoption import (
        FIRST_PROOF_ASSERTION,
        FIRST_PROOF_DEMO_HEADLINE,
        FIRST_PROOF_MUTATION,
        FIRST_PROOF_ORIGINAL,
        FIRST_PROOF_STRONG_ASSERTION,
        AdoptionError,
        run_first_proof,
    )
    from .e2e_proof import E2EProofError

    code = _first_proof_preflight(args)
    if code is not None:
        return code
    if not args.json:
        print(
            FIRST_PROOF_DEMO_HEADLINE,
            flush=True,
        )
    try:
        result = run_first_proof(
            Path(args.root).resolve(),
            out_dir=Path(args.out_dir) if args.out_dir else None,
        )
    except (AdoptionError, E2EProofError, OSError) as exc:
        error = {
            "schema": "factory.first-proof.error.v1",
            "code": getattr(exc, "code", "E_FIRST_PROOF_FAILED"),
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"first proof failed: {error['code']}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("The feature broke. The test still passed.")
        print()
        print(f"{'Original: free shipping on $50+':<36} | Broken: never free")
        print(f"{FIRST_PROOF_ORIGINAL:<36} | {FIRST_PROOF_MUTATION}")
        print(f"{'Weak test passed':<36} | Weak test passed")
        print(f"{'Strong test passed':<36} | Strong test failed")
        print()
        print(f"Weak:   {FIRST_PROOF_ASSERTION}")
        print(f"Strong: {FIRST_PROOF_STRONG_ASSERTION}")
        print()
        print(f"Open or share the card: {result['proof_card']['paths']['svg']}")
        print(f"Sample evidence: {result['activation_path']}")
        print("Try it on one of your own tests: factory first-proof --mine")
        print("Scan your code: factory scan --root . --static-only")
    return 2 if getattr(args, "mine", False) else 0


def _run_first_proof_on_repo(args: Any) -> int | None:
    """Run the proof on the caller's tests; None means fall back to the sample."""
    from .adoption import AdoptionError
    from .e2e_proof import E2EProofError
    from .adoption import run_first_proof_on_repo

    since = getattr(args, "since", None)
    if not args.json:
        note = (
            "" if getattr(args, "from_entry", False) else " Your files are not changed."
        )
        print(
            _paint(
                "Looking for a pytest test to run against a deliberately broken copy."
                + note,
                "dim",
            ),
            flush=True,
        )
    try:
        result = run_first_proof_on_repo(
            Path(args.root).resolve(),
            python=getattr(args, "python", None),
            out_dir=Path(args.out_dir) if args.out_dir else None,
            since=since,
            test=getattr(args, "test", None),
        )
    except (AdoptionError, E2EProofError, OSError) as exc:
        return _first_proof_repo_error(args, exc)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_repo_result(result)
        _show_proof_routes(result.get("discovery", {}))
    _write_step_summary(_step_summary_lines(result["activation"], since))
    _write_first_proof_comment(args, result, since)
    hollow = result["activation"].get("marker") == "HOLLOW_TEST_DETECTED"
    return 1 if hollow and getattr(args, "strict", False) else 0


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
    change = f"`{mutation['original']}` ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ `{mutation['broken']}`"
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
    import os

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
    import os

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


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'s' * (count != 1)}"
