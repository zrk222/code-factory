"""Bounded, lazily loaded control-plane and policy-controls CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

COMMAND_GROUP = "controls"
OWNER = "control-plane-maintainers"


def _add_identity(parser: Any, *, default_role: str) -> None:
    parser.add_argument("--db", required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument(
        "--roles", default=default_role, help="comma-separated local roles"
    )


def add_parser(sub: Any) -> None:
    """Register control-plane and policy controls without loading their engines."""
    control = sub.add_parser(
        "control", help="manage local tenant-scoped evidence and approvals"
    )
    control_sub = control.add_subparsers(required=True, dest="control_cmd")
    control_init = control_sub.add_parser(
        "init", help="create a local evidence database"
    )
    control_init.add_argument("--db", required=True)
    control_serve = control_sub.add_parser(
        "serve", help="serve the local REST adapter for integration testing"
    )
    control_serve.add_argument("--db", required=True)
    control_serve.add_argument("--host", default="127.0.0.1")
    control_serve.add_argument("--port", type=int, default=8765)
    evidence_put = control_sub.add_parser(
        "evidence-put", help="store immutable tenant-scoped evidence"
    )
    evidence_put.add_argument("payload")
    evidence_put.add_argument("--evidence-id")
    _add_identity(evidence_put, default_role="operator")
    evidence_get = control_sub.add_parser(
        "evidence-get", help="read one evidence record"
    )
    evidence_get.add_argument("evidence_id")
    _add_identity(evidence_get, default_role="viewer")
    evidence_list = control_sub.add_parser(
        "evidence-list", help="list evidence for one tenant"
    )
    _add_identity(evidence_list, default_role="viewer")
    approval_request = control_sub.add_parser(
        "approval-request", help="request independent human approval"
    )
    approval_request.add_argument("evidence_id")
    approval_request.add_argument("--reason", required=True)
    _add_identity(approval_request, default_role="operator")
    approval_decide = control_sub.add_parser(
        "approval-decide", help="approve or reject a pending request"
    )
    approval_decide.add_argument("approval_id")
    approval_decide.add_argument(
        "--decision", required=True, choices=["approved", "rejected"]
    )
    approval_decide.add_argument("--reason", required=True)
    _add_identity(approval_decide, default_role="approver")
    audit_verify = control_sub.add_parser(
        "audit-verify", help="verify the tenant audit hash chain"
    )
    _add_identity(audit_verify, default_role="viewer")

    controls = sub.add_parser(
        "controls",
        help="evaluate versioned policy packs and evidence without release authority",
    )
    controls_sub = controls.add_subparsers(required=True, dest="controls_cmd")
    manifest = controls_sub.add_parser(
        "manifest", help="resolve a policy pack and inherited controls"
    )
    manifest.add_argument("--root", default=".")
    manifest.add_argument("--policy", default="controls/policy-pack.json")
    manifest.add_argument("--json", action="store_true")
    evaluate = controls_sub.add_parser(
        "evaluate", help="evaluate supplied immutable receipts for an event"
    )
    evaluate.add_argument("--root", default=".")
    evaluate.add_argument("--policy", default="controls/policy-pack.json")
    evaluate.add_argument(
        "--event-kind",
        choices=["working_tree", "merge", "agent_action", "deployment"],
        default="working_tree",
    )
    evaluate.add_argument("--actor", default="local")
    evaluate.add_argument("--commit")
    evaluate.add_argument("--changed", action="append", default=[])
    evaluate.add_argument("--evidence", action="append", default=[])
    evaluate.add_argument("--exception", action="append", default=[])
    evaluate.add_argument(
        "--baseline", help="workspace-relative baseline evaluation JSON"
    )
    evaluate.add_argument("--out")
    evaluate.add_argument("--json", action="store_true")
    exception = controls_sub.add_parser(
        "exception", help="create an expiry-bound, separately approved exception"
    )
    exception.add_argument("control_id")
    exception.add_argument("--root", default=".")
    exception.add_argument("--policy", default="controls/policy-pack.json")
    exception.add_argument("--owner", required=True)
    exception.add_argument("--reason", required=True)
    exception.add_argument("--scope", required=True)
    exception.add_argument("--ttl-days", required=True, type=int)
    exception.add_argument("--evidence", required=True)
    exception.add_argument("--author", required=True)
    exception.add_argument("--approver", required=True)
    exception.add_argument("--out", required=True)
    exception.add_argument("--json", action="store_true")
    dossier = controls_sub.add_parser(
        "dossier", help="write JSON, Markdown, and Mermaid review artifacts"
    )
    dossier.add_argument("evaluation")
    dossier.add_argument("--root", default=".")
    dossier.add_argument("--out-dir", default=".factory/controls/dossiers")
    dossier.add_argument("--json", action="store_true")
    fleet = controls_sub.add_parser(
        "fleet", help="show policy coverage or scheduled local staged checks"
    )
    fleet.add_argument("--root", default=".")
    fleet.add_argument("--manifest", default="controls/fleet.json")
    fleet_mode = fleet.add_mutually_exclusive_group()
    fleet_mode.add_argument(
        "--check", action="store_true", help="run local staged checks in risk order"
    )
    fleet_mode.add_argument(
        "--history",
        action="store_true",
        help="read authenticated fleet throughput history",
    )
    fleet_mode.add_argument(
        "--dashboard",
        action="store_true",
        help="read cross-repository activity and ranked next actions",
    )
    fleet.add_argument(
        "--resume",
        action="store_true",
        help="checkpoint and resume authenticated staged checks",
    )
    fleet.add_argument(
        "--state-key",
        help="path outside the fleet workspace containing 32 random bytes",
    )
    fleet.add_argument(
        "--budget",
        type=int,
        help="shared staged check deadline in seconds (default: 30)",
    )
    fleet.add_argument(
        "--workers", type=int, help="staged check concurrency cap (default: 4)"
    )
    fleet.add_argument("--json", action="store_true")
    projection = controls_sub.add_parser(
        "projection", help="read the bounded Graph Ops controls projection"
    )
    projection.add_argument("--root", default=".")
    projection.add_argument("--json", action="store_true")


def _control_init(args: Any, store_type: Any) -> dict[str, Any]:
    store_type(Path(args.db))
    return {
        "schema": "factory.control-plane.v1",
        "verdict": "READY",
        "db": str(Path(args.db).resolve()),
    }


def _control_serve(args: Any) -> int:
    from wsgiref.simple_server import make_server
    from .control_api import create_app

    print(f"factory control API listening on http://{args.host}:{args.port}")
    make_server(args.host, args.port, create_app(Path(args.db))).serve_forever()
    return 0


def _control_operation(args: Any, store: Any, principal: Any) -> dict[str, Any]:
    if args.control_cmd == "evidence-put":
        payload = json.loads(Path(args.payload).read_text(encoding="utf-8"))
        return store.put(principal, payload, evidence_id=args.evidence_id)
    if args.control_cmd == "evidence-get":
        return store.get(principal, args.tenant, args.evidence_id)
    if args.control_cmd == "evidence-list":
        return {
            "schema": "factory.evidence.list.v1",
            "tenant_id": args.tenant,
            "records": store.list(principal, args.tenant),
        }
    if args.control_cmd == "approval-request":
        return store.request_approval(
            principal, args.tenant, args.evidence_id, args.reason
        )
    if args.control_cmd == "approval-decide":
        return store.decide_approval(
            principal, args.tenant, args.approval_id, args.decision, args.reason
        )
    return store.verify_audit(principal, args.tenant)


def _dispatch_control(args: Any, store_type: Any, principal_factory: Any) -> Any:
    if args.control_cmd == "init":
        return _control_init(args, store_type)
    if args.control_cmd == "serve":
        return _control_serve(args)
    store = store_type(Path(args.db))
    principal = principal_factory(args.subject, args.tenant, args.roles.split(","))
    return _control_operation(args, store, principal)


def _control_error(exc: Exception) -> dict[str, Any]:
    return {
        "schema": "factory.control-plane.result.v1",
        "verdict": "ERROR",
        "error": {
            "code": getattr(exc, "code", "E_INPUT"),
            "message": getattr(exc, "message", str(exc)),
        },
    }


def _run_control(args: Any) -> int:
    from .control_plane import ControlPlaneError, EvidenceStore, principal_from_args

    try:
        result = _dispatch_control(args, EvidenceStore, principal_from_args)
    except (ControlPlaneError, json.JSONDecodeError, OSError) as exc:
        print(json.dumps(_control_error(exc), indent=2))
        return 1
    if args.control_cmd == "serve":
        return 0
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.control_cmd == "audit-verify":
        return 0 if result["valid"] else 1
    return 0


def _controls_manifest(root: Path, args: Any, api: Any) -> tuple[dict[str, Any], int]:
    return api.load_policy_pack(root, args.policy), 0


def _controls_evaluate(root: Path, args: Any, api: Any) -> tuple[dict[str, Any], int]:
    baseline = (
        json.loads((root / args.baseline).read_text(encoding="utf-8"))
        if args.baseline
        else None
    )
    evaluation = api.evaluate_controls(
        root,
        args.policy,
        evidence_paths=args.evidence,
        exception_paths=args.exception,
        baseline=baseline,
        event={
            "kind": args.event_kind,
            "actor": args.actor,
            "commit": args.commit,
            "changed_paths": args.changed,
        },
    )
    stored = api.write_control_evaluation(root, evaluation, args.out)
    result = {
        "evaluation": evaluation,
        "receipt": {"path": stored["path"], "sha256": stored["sha256"]},
    }
    code = 0 if evaluation["decision"] == "READY_FOR_HUMAN_REVIEW" else 1
    return result, code


def _controls_exception(root: Path, args: Any, api: Any) -> tuple[dict[str, Any], int]:
    result = api.create_exception(
        root,
        args.policy,
        args.control_id,
        owner=args.owner,
        reason=args.reason,
        scope=args.scope,
        ttl_days=args.ttl_days,
        evidence_path=args.evidence,
        author=args.author,
        approver=args.approver,
        out=args.out,
    )
    return result, 0


def _controls_dossier(root: Path, args: Any, api: Any) -> tuple[dict[str, Any], int]:
    evaluation_path = (
        (root / args.evaluation).resolve()
        if not Path(args.evaluation).is_absolute()
        else Path(args.evaluation)
    )
    evaluation = json.loads(evaluation_path.read_text(encoding="utf-8"))
    return api.write_controls_dossier(root, evaluation, args.out_dir), 0


def _controls_fleet(root: Path, args: Any, api: Any) -> tuple[dict[str, Any], int]:
    if args.dashboard:
        if args.resume or args.budget is not None or args.workers is not None:
            raise api.ControlsError(
                "E_FLEET_STATE", "--dashboard accepts no execution options"
            )
        return api.fleet_dashboard(root, args.manifest, state_key=args.state_key), 0
    if args.history:
        if (
            not args.state_key
            or args.resume
            or args.budget is not None
            or args.workers is not None
        ):
            raise api.ControlsError(
                "E_FLEET_STATE",
                "use --history with --state-key and no execution options",
            )
        return api.fleet_history(root, args.manifest, args.state_key), 0
    if args.resume != bool(args.state_key) or (args.resume and not args.check):
        raise api.ControlsError(
            "E_FLEET_STATE", "use --resume and --state-key together with --check"
        )
    if args.check:
        bounds = {
            key: getattr(args, key)
            for key in ("budget", "workers")
            if getattr(args, key) is not None
        }
        result = api.fleet_check(
            root, args.manifest, state_key=args.state_key, **bounds
        )
        complete = all(
            item["verdict"] in {"PASS", "WARN", "NO_CHANGES"}
            for item in result["repositories"]
        )
        return result, 0 if complete else 1
    if args.budget is not None or args.workers is not None:
        raise api.ControlsError(
            "E_FLEET_BUDGET", "--budget and --workers require --check"
        )
    result = api.fleet_coverage(root, args.manifest)
    complete = all(not item["missing_baseline"] for item in result["repositories"])
    return result, 0 if complete else 1


def _controls_projection(
    root: Path, _args: Any, api: Any
) -> tuple[dict[str, Any], int]:
    result = api.continuous_controls_projection(root)
    return result, 0 if result["invalid_count"] == 0 else 1


def _dispatch_controls(root: Path, args: Any, api: Any) -> tuple[dict[str, Any], int]:
    handler = {
        "manifest": _controls_manifest,
        "evaluate": _controls_evaluate,
        "exception": _controls_exception,
        "dossier": _controls_dossier,
        "fleet": _controls_fleet,
    }.get(args.controls_cmd, _controls_projection)
    return handler(root, args, api)


def _controls_summary(args: Any, result: dict[str, Any]) -> str:
    if args.controls_cmd == "manifest":
        return f"policy {result['pack_id']}@{result['version']}: {result['status']} ({len(result['controls'])} controls)"
    if args.controls_cmd == "evaluate":
        return f"controls: {result['evaluation']['decision']} ({result['receipt']['path']})"
    if args.controls_cmd == "dossier":
        return f"controls dossier: {result['directory']}"
    if args.controls_cmd == "fleet":
        if args.dashboard:
            return _fleet_dashboard_summary(result)
        if args.history:
            return "\n".join(
                [
                    f"Fleet history ({result['checkpointed']} checkpointed)",
                    *(_fleet_throughput(item) for item in result["history"]),
                ]
            )
        if args.check:
            return _fleet_check_summary(result)
        return f"fleet coverage: {len(result['repositories'])} repositories"
    return f"controls projection: {result['evaluation_count']} evaluations"


def _fleet_dashboard_summary(result: dict[str, Any]) -> str:
    lines = [
        f"Fleet dashboard ({result['repository_count']} repositories)",
        f"Observed live bricks: {result['running_bricks_observed']} running, {result['attention_bricks_observed']} need attention",
        f"Activity unavailable: {result['activity_unavailable']} repositories",
        f"Historical checkpoints: {result['checkpoint_source']}",
    ]
    for row in result["repositories"]:
        lines.append(
            f"  {row['risk']:<8} {row['id']}: {row['next_action']} (last checkpoint: {row['last_checkpoint_verdict'] or 'unknown'})"
        )
    return "\n".join(lines)


def _fleet_check_summary(result: dict[str, Any]) -> str:
    rows = result["repositories"]
    lines = [
        f"Fleet staged checks ({len(rows)} repositories, {result['workers']} workers)"
    ]
    for row in rows:
        evidence = (
            row.get("receipt_sha256") or row.get("error_code") or row["change_sha256"]
        )
        lines.append(f"  {row['risk']:<8} {row['verdict']:<11} {row['id']}  {evidence}")
    lines.append(f"Report SHA-256 {result['report_sha256']}")
    if "queue" in result:
        lines.append(_fleet_throughput(result["queue"]))
    return "\n".join(lines)


def _fleet_throughput(row: dict[str, Any]) -> str:
    return f"{row.get('finished_at', '').strip()} {row['fresh']} checked, {row['reused']} reused, {row['failed']} failed in {row['elapsed_ms']} ms".strip()


def _emit_controls_result(args: Any, result: dict[str, Any], code: int) -> None:
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif code == 0 or result.get("schema") == "factory.control-fleet-check.v1":
        print(_controls_summary(args, result))
    else:
        print(
            json.dumps(result, indent=2, sort_keys=True), file=__import__("sys").stderr
        )


def _controls_error(exc: Exception) -> dict[str, Any]:
    return {
        "schema": "factory.continuous-controls.result.v1",
        "verdict": "ERROR",
        "error": {"code": getattr(exc, "code", "E_INPUT"), "message": str(exc)},
    }


def _run_controls(args: Any) -> int:
    from . import CodedRuntimeError
    from . import continuous_controls as api

    try:
        result, code = _dispatch_controls(Path(args.root).resolve(), args, api)
    except (api.ControlsError, CodedRuntimeError, OSError, ValueError) as exc:
        result = _controls_error(exc)
        code = 1
    _emit_controls_result(args, result, code)
    return code


def run(args: Any) -> int:
    """Dispatch control-plane and policy-control commands lazily."""
    if args.cmd == "control":
        return _run_control(args)
    return _run_controls(args)
