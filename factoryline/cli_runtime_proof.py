"""CLI boundary for admission, E2E, and reality-proof execution surfaces."""

from __future__ import annotations

import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

from .cli_ide import (
    _proof_routes,
    _show_proof_routes,
    _write_first_proof_comment,
    _first_proof_repo_error,
    _step_summary_lines,
    _write_step_summary,
    _print_repo_result,
    _paint,
)
import os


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
    """Open the installed T3 reader or an explicitly requested repair."""
    import subprocess
    import sysconfig

    required = (
        "T3CODE_THREAD_ID",
        "CF_T3_ENVIRONMENT_ID",
        "CF_T3_URL",
        "CF_T3_SESSION_FILE",
    )
    repair = getattr(args, "repair_thread", False)
    if repair:
        required += ("CF_T3_REPAIR_HOME",)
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
        "--repair" if repair else "--mission",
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
    if repair:
        command.extend(["--notify-home", os.environ["CF_T3_REPAIR_HOME"]])
    elif not args.json:
        command.append("--summary")
    if args.checkpoint_store:
        command.extend(["--checkpoint-store", str(args.checkpoint_store)])
    try:
        return subprocess.run(
            command, timeout=540 if repair else 60, check=False
        ).returncode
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
            recheck_node=args.recheck_node,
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
                f"First Proof BLOCKED · {exc}",
                file=sys.stderr,
            )
        return 2
    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        checkpoint = receipt["checkpoint"]
        print(
            f"First Proof {receipt['status']} · run {checkpoint['run_id']} · checkpoint {checkpoint['checkpoint_id']}"
        )
    return 0


def _mission_text(mission: dict) -> str:
    feedback = mission["feedback"]
    return (
        f"Mission {mission['feature'] or 'unbound'} · {feedback['status']}\n"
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
            f"Native First Proof BLOCKED · {exc}",
        )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        reason = f" · {result['reason']}" if result["reason"] else ""
        print(
            f"Native First Proof {result['status']}{reason} · "
            f"evidence {result['receipt_path']}"
        )
    return {"CAUGHT": 0, "MISSED": 1, "INCOMPLETE": 2}.get(result["status"], 2)


def _claude_live_hooks():
    """Keep project setup and the Live plugin on the same synchronous lifecycle."""
    hooks = {}
    for event, action, timeout in (
        ("SessionStart", "claude-start", 10),
        ("UserPromptSubmit", "claude-prompt", 25),
        ("PreToolUse", "claude-pre-tool", 60),
        ("PostToolUse", "claude-post-tool", 10),
        ("Stop", "stop-gate --strict", 30),
    ):
        command = dict(
            type="command", command="factory agent " + action, timeout=timeout
        )
        if event == "PreToolUse":
            command["onFailure"] = "block"
        group = {"hooks": [command]}
        if event == "PostToolUse":
            group["matcher"] = "^(Bash|PowerShell)$"
        hooks[event] = [group]
    return hooks


def _agent_hooks_payload(*, post_edit=True) -> dict[str, Any]:
    proof = "factory first-proof --since HEAD"

    def hook(command):
        return {"type": "command", "command": command}

    claude = _claude_live_hooks()
    if post_edit:
        claude["PostToolUse"].append(
            {"matcher": "^(Edit|Write|MultiEdit|NotebookEdit)$", "hooks": [hook(proof)]}
        )
    pre = "factory agent host-hook --host {} --event pre-tool"
    cursor = {
        "preToolUse": [{"command": pre.format("cursor")}],
        "afterFileEdit": [{"command": proof}],
    }
    codex = {"PreToolUse": [{"hooks": [hook(pre.format("codex"))]}]}
    return {
        "schema": "factory.agent-hooks.v1",
        "command": proof,
        "claude_code": {"path": ".claude/settings.json", "config": {"hooks": claude}},
        "cursor": {
            "path": ".cursor/hooks.json",
            "config": {"version": 1, "hooks": cursor},
        },
        "codex": {
            "path": ".codex/hooks.json",
            "config": {"hooks": codex},
            "command": proof,
        },
        "t3_code": {
            "path": "t3.json",
            "command": proof + " --t3-checkpoint .factory/t3-checkpoint.json",
            "provider_pre_tool": {
                "claude_code": ".claude/settings.json",
                "codex": ".codex/hooks.json",
                "opencode": ".opencode/plugins/factoryline.js",
            },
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


def _review_candidates(root, routes):
    """Only suggest fixed filenames. Discovery cannot authorize or run commands."""
    from .adoption import _reviewed_typescript_mutant
    from .e2e_proof import read_native_manifest
    from .repo_coordination import workspace_path_without_links
    from .runtime_audit_process import bounded_file_sha256

    by_language = {r["language"].lower(): r for r in routes}
    if "javascript/typescript" in by_language:
        try:
            path = workspace_path_without_links(root, Path("mutant.json"))
            if path.is_file():
                _, raw = bounded_file_sha256(path, 64_000, include_bytes=True)
                data = json.loads(raw.decode("utf-8"))
                if isinstance(data, dict):
                    _reviewed_typescript_mutant(root, data)
                    workspace_path_without_links(root, Path(data["mutants"][0]["path"]))
                    by_language["javascript/typescript"]["command"] = (
                        "factory first-proof --typescript-manifest mutant.json"
                    )
        except (OSError, ValueError, RecursionError):
            pass  # Keep the generic route for invalid or untrusted candidates.
    if by_language.keys() == {"javascript/typescript"}:
        return
    try:
        _, data = read_native_manifest(root, Path("review.json"))
    except (OSError, ValueError, RecursionError):
        return
    language = data["language"]
    if route := by_language.get("c++" if language == "cpp" else language):
        route["command"] = "factory first-proof --native-manifest review.json"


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
    routes = list(_proof_routes(survey))
    if routes:
        _review_candidates(root, routes)
    packet = {
        "schema": "factory.first-proof.discovery.v1",
        "executed": False,
        "discovery": survey,
        "routes": routes,
    }
    if args.json:
        print(json.dumps(packet, sort_keys=True))
    else:
        print(
            f"Python test files inspected: {survey['python_test_files']}. No tests ran."
        )
        if survey["python_test_files"]:
            print("  Python  factory first-proof --mine")
        _show_proof_routes(survey, routes)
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
        print("Pre-tool guards and post-edit First Proof:")
        print(
            f"  Claude Code (.claude/settings.json): {json.dumps(payload['claude_code']['config'])}"
        )
        print(
            f"  Cursor      (.cursor/hooks.json)   : {json.dumps(payload['cursor']['config'])}"
        )
        print(
            f"  Codex       (.codex/hooks.json)    : {json.dumps(payload['codex']['config'])}"
        )
        print(f"  Codex       (post-edit)            : {payload['codex']['command']}")
        print(
            f"  T3 Code     (provider pre-tool)    : {json.dumps(payload['t3_code']['provider_pre_tool'])}"
        )
        print(f"  T3 Code     (t3.json)              : {payload['t3_code']['command']}")
        print(
            "  pre-commit  (.pre-commit-hooks.yaml): code-factory-scan, code-factory-janitor, code-factory-first-proof"
        )
    return 0


def _thread_action(args):
    if getattr(args, "discover", False) and not getattr(args, "repair_thread", False):
        return _discover_proof(args)
    if getattr(args, "repair_thread", False):
        flags = (
            "mine since test t3_checkpoint checkpoint_status json native_manifest "
            "typescript_manifest python discover print_hooks out_dir require_strict_spec "
            "repair_oracle intent_sha256 auto_accept trust_tests comment_out strict"
        )
        if any(getattr(args, k, None) for k in flags.split()):
            print(
                "Run --repair-thread alone in the trusted T3 worktree.", file=sys.stderr
            )
            return 2
        return _open_t3_thread(args)
    if getattr(args, "recheck_node", None) is not None and not args.t3_checkpoint:
        return 2
    return None


def _run_first_proof(args: Any) -> int:
    if (action := _thread_action(args)) is not None:
        return action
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
        print("MISSED (built-in sample). The feature broke. The test still passed.")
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
    return 2 if getattr(args, "mine", False) else 1


def _run_first_proof_on_repo(args: Any) -> int | None:
    """Run the proof on the caller's tests; None means fall back to the sample."""
    from .adoption import AdoptionError, run_first_proof_on_repo
    from .e2e_proof import E2EProofError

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
    return {"TEST_CAUGHT_BREAK": 0, "HOLLOW_TEST_DETECTED": 1}.get(
        result["activation"].get("marker"), 2
    )
