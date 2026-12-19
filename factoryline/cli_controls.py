"""Bounded, lazily loaded control-plane and policy-controls CLI."""

from __future__ import annotations

import hmac
import json
import math
import re
import time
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
        "control",
        help="manage local tenant-scoped evidence and approvals (controls evaluates policy packs)",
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
        help="evaluate versioned policy packs and evidence without release authority (control stores the evidence)",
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
    fleet_mode.add_argument(
        "--submit", metavar="REPOSITORY", help="admit a fixed staged verification job"
    )
    fleet_mode.add_argument(
        "--service-status",
        action="store_true",
        help="read tenant job status and retained results",
    )
    fleet_mode.add_argument(
        "--work-once", action="store_true", help="verify one eligible local job"
    )
    fleet_mode.add_argument(
        "--cancel", metavar="JOB_ID", help="cancel one subscriber's interest"
    )
    fleet_mode.add_argument(
        "--serve-for",
        type=int,
        metavar="SECONDS",
        help="claim work for 1–3600 seconds, finishing the last lease",
    )
    fleet.add_argument(
        "--live-summary",
        action="store_true",
        help="share tenant totals only with the local Live pane",
    )
    fleet.add_argument("--tenant", help="local operator tenant identifier")
    fleet.add_argument("--subscriber", help="local result subscription identifier")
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
    except (
        ControlPlaneError,
        json.JSONDecodeError,
        UnicodeDecodeError,
        OSError,
    ) as exc:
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
    if (
        args.submit
        or args.service_status
        or args.work_once
        or args.cancel
        or args.serve_for is not None
    ):
        return _fleet_service(root, args, api)
    if args.tenant or args.subscriber or args.live_summary:
        raise api.ControlsError(
            "E_FLEET_ACTION", "tenant and subscriber require service mode"
        )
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


def _fleet_service(root, args, api):
    if args.resume or args.budget is not None or args.workers is not None:
        raise api.ControlsError("E_FLEET_BUDGET", "service bounds are fixed")
    if args.serve_for is not None:
        return _serve_for(root, args, api), 0
    action = (
        "submit"
        if args.submit
        else "cancel"
        if args.cancel
        else "work-once"
        if args.work_once
        else "status"
    )
    result = fleet_service(
        root,
        args.manifest,
        tenant=args.tenant,
        state_key=args.state_key,
        action=action,
        repository=args.submit,
        subscriber=args.subscriber,
        job_id=args.cancel,
        live_summary=args.live_summary,
    )
    return result, 0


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
    if result.get("schema") == "factory.fleet-service.v1":
        return json.dumps(result, indent=2, sort_keys=True)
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


_SERVICE_BUDGET = 30
_SERVICE_LEASE = 60
_SERVICE_SCHEMA = "factory.fleet-service.v1"


def _service_scope(root, fleet_path, tenant, state_key):
    from .continuous_controls import (
        _fleet_queue_paths,
        _fleet_read,
        _load_json,
        _require,
        _rooted,
        _sha,
        _sha_bytes,
    )

    from .repo_coordination import workspace_path_without_links

    _require(
        bool(re.fullmatch(r"[A-Za-z0-9._-]{1,64}", tenant or "")),
        "E_FLEET_TENANT",
        "choose a valid local tenant identifier",
    )
    workspace = Path(root).resolve()
    _, key, fleet_id = _fleet_queue_paths(workspace, fleet_path, state_key)
    manifest = _rooted(workspace, fleet_path)
    policy = _load_json(manifest, data=_fleet_read(manifest, 1024 * 1024)).get(
        "service_tenants", {}
    )
    _require(
        isinstance(policy, dict) and len(policy) <= 100,
        "E_FLEET_TENANT",
        "invalid service tenant policy",
    )
    digest = _sha_bytes(key)
    _require(
        hmac.compare_digest(str(policy.get(tenant, "")), digest)
        and list(policy.values()).count(digest) == 1,
        "E_FLEET_TENANT",
        "operator key is not authorized for this tenant",
    )
    queue_id = _sha([fleet_id, tenant])
    path = workspace_path_without_links(
        workspace, Path(f".factory/controls/service/{queue_id}.json"), missing=True
    )
    return workspace, path, key, queue_id


def _service_inputs(workspace, fleet_path, repository, deadline):
    from .continuous_controls import (
        _check_fleet_manifest,
        _fleet_input_digest,
        _fleet_manifest,
        _fleet_queue_runtime,
        _require,
        _rooted,
        _sha,
    )

    from .repo_coordination import _check_snapshot

    _, projects, manifest = _fleet_manifest(workspace, fleet_path)
    project = next((row for row in projects if row["id"] == repository), None)
    _require(
        project is not None,
        "E_FLEET_REPOSITORY",
        "repository is not in the trusted fleet manifest",
    )
    identity = _fleet_queue_runtime(workspace, fleet_path, deadline, manifest)
    directory = _rooted(workspace, project["path"])
    snapshot = _check_snapshot(directory, deadline, None, False)
    digest = _fleet_input_digest(directory, project, snapshot, deadline)
    _check_fleet_manifest(workspace, fleet_path, manifest)
    return project, _sha([identity, digest]), digest


def _service_live(root, state, enabled):
    if enabled:
        from .live_activity import save_fleet_snapshot

        save_fleet_snapshot(root, list(_service_jobs(state).values()))


def _serve_for(root, args, api):
    if not 1 <= args.serve_for <= 3600 or args.subscriber:
        raise api.ControlsError(
            "E_FLEET_BUDGET", "Require 1–3600 seconds and no subscriber"
        )
    deadline = time.monotonic() + args.serve_for
    count = 0
    while time.monotonic() < deadline:
        jobs = fleet_service(
            root,
            args.manifest,
            tenant=args.tenant,
            state_key=args.state_key,
            action="work-once",
            live_summary=args.live_summary,
        )["jobs"]
        if jobs:
            count += 1
        if not jobs:
            time.sleep(max(0, min(2, deadline - time.monotonic())))
    rows = fleet_service(
        root,
        args.manifest,
        tenant=args.tenant,
        state_key=args.state_key,
        action="status",
        live_summary=args.live_summary,
    )
    return dict(rows, processed=count)


def _service_jobs(state):
    return state["rows"]


def _service_job_view(job):
    if job["status"] == "running" and job["lease"]["expires_at"] <= time.time():
        job = dict(job, status="lease_expired")
    return {
        key: job[key]
        for key in (
            "id",
            "repository",
            "risk",
            "status",
            "submitted_at",
            "input_sha256",
            "queue_ms",
            "run_ms",
            "result",
        )
    } | {"subscriber_count": len(job["subscribers"])}


def _service_result(jobs):
    return {
        "schema": _SERVICE_SCHEMA,
        "jobs": [_service_job_view(job) for job in jobs],
        "release_approval": False,
        "claim_boundary": "Retained staged-check results bind submitted inputs; currentness requires resubmission.",
    }


def _service_subscriber(subscriber):
    from .continuous_controls import _require

    _require(
        bool(re.fullmatch(r"[A-Za-z0-9._-]{1,64}", subscriber or "")),
        "E_FLEET_SUBSCRIBER",
        "choose a valid local subscriber identifier",
    )


def _service_submit(state, queue_id, repository, subscriber, inputs):
    from .continuous_controls import _require, _sha

    _service_subscriber(subscriber)
    project, identity, _ = inputs
    jobs = _service_jobs(state)
    job_id = _sha([queue_id, identity])
    prior = jobs.get(job_id)
    _admit_service(jobs, prior, subscriber)
    if prior is None:
        jobs[job_id] = {
            "id": job_id,
            "repository": repository,
            "risk": project["risk"],
            "input_sha256": identity,
            "status": "queued",
            "submitted_at": time.time(),
            "subscribers": [],
            "lease": None,
            "queue_ms": None,
            "run_ms": None,
            "result": None,
        }
    job = jobs[job_id]
    _require(
        len(job["subscribers"]) < 64 or subscriber in job["subscribers"],
        "E_FLEET_BACKPRESSURE",
        "job subscriber capacity reached",
    )
    if subscriber not in job["subscribers"]:
        job["subscribers"].append(subscriber)
    if job["status"] in {"cancelled", "retryable"}:
        job.update(
            status="queued",
            submitted_at=time.time(),
            queue_ms=None,
            lease=None,
            result=None,
            run_ms=None,
        )
    return job


def _service_cancel(state, job_id, subscriber):
    from .continuous_controls import _require

    _service_subscriber(subscriber)
    job = _service_jobs(state).get(job_id)
    _require(job is not None, "E_FLEET_JOB", "unknown job in this tenant")
    if subscriber in job["subscribers"]:
        job["subscribers"].remove(subscriber)
    if not job["subscribers"] and job["status"] in {"queued", "running"}:
        job.update(status="cancelled", lease=None)
    return job


def _service_claim(state):
    from .continuous_controls import SEVERITIES

    from uuid import uuid4

    now = time.time()
    jobs = _service_jobs(state).values()
    eligible = [
        job
        for job in jobs
        if job["status"] == "queued"
        or (job["status"] == "running" and job["lease"]["expires_at"] <= now)
    ]
    if not eligible:
        return None
    job = min(
        eligible,
        key=lambda row: (
            -(SEVERITIES[row["risk"]] + max(0, now - row["submitted_at"]) / 30),
            row["submitted_at"],
            row["id"],
        ),
    )
    job.update(
        status="running",
        lease={"token": uuid4().hex, "expires_at": now + _SERVICE_LEASE},
        queue_ms=round(max(0, now - job["submitted_at"]) * 1000),
    )
    return job


def _service_execute(workspace, fleet_path, job):
    from .continuous_controls import _fleet_check_project, _require

    deadline = math.nextafter(time.monotonic() + _SERVICE_BUDGET, time.monotonic())
    started = time.monotonic()
    try:
        project, identity, digest = _service_inputs(
            workspace, fleet_path, job["repository"], deadline
        )
        _require(
            identity == job["input_sha256"], "E_FLEET_INPUT_DRIFT", "job inputs changed"
        )
        row = _fleet_check_project(workspace, deadline, project, {})
        _require(
            row.get("input_sha256") == digest,
            "E_FLEET_INPUT_DRIFT",
            "result input differs from job",
        )
        _require(
            _service_inputs(workspace, fleet_path, job["repository"], deadline)[1]
            == identity,
            "E_FLEET_INPUT_DRIFT",
            "job inputs changed during verification",
        )
        result = {
            key: row[key]
            for key in ("verdict", "receipt_sha256", "error_code")
            if key in row
        }
    except (ValueError, OSError, KeyError, TypeError):
        result = {"verdict": "INCOMPLETE", "error_code": "E_FLEET_SERVICE_INCOMPLETE"}
    return result, round((time.monotonic() - started) * 1000)


def _service_finish(state, claim, result, run_ms):
    job = _service_jobs(state)[claim["id"]]
    if (
        job["status"] != "running"
        or job["lease"] != claim["lease"]
        or job["lease"]["expires_at"] <= time.time()
    ):
        return job
    job.update(
        status="retryable" if result["verdict"] == "INCOMPLETE" else "completed",
        result=result,
        run_ms=run_ms,
        lease=None,
    )
    return job


def _service_work(workspace, fleet_path, path, key, queue_id, live_summary=False):
    from .continuous_controls import (
        _fleet_queue_load,
        _fleet_queue_lock,
        _fleet_queue_save,
    )

    # A fleet-wide OS lock bounds local workers across tenant queues and releases on death.
    with _fleet_queue_lock(path.parent / "worker.lock"):
        with _fleet_queue_lock(path.with_suffix(".lock")):
            state = _fleet_queue_load(path, key, queue_id)
            claim = _service_claim(state)
            if claim is None:
                return _service_result([])
            _fleet_queue_save(path, key, state)
            _service_live(workspace, state, live_summary)
        result, run_ms = _service_execute(workspace, fleet_path, claim)
        with _fleet_queue_lock(path.with_suffix(".lock")):
            state = _fleet_queue_load(path, key, queue_id)
            job = _service_finish(state, claim, result, run_ms)
            _fleet_queue_save(path, key, state)
            _service_live(workspace, state, live_summary)
            return _service_result([job])


def fleet_service(
    root,
    fleet_path,
    *,
    tenant,
    state_key,
    action,
    repository=None,
    subscriber=None,
    job_id=None,
    live_summary=False,
):
    """Local operator-key-scoped queue. Job records contain only bounded verification metadata."""
    from .continuous_controls import (
        _fleet_queue_load,
        _fleet_queue_lock,
        _fleet_queue_save,
        _require,
    )

    _require(state_key is not None, "E_FLEET_STATE", "external operator key required")
    workspace, path, key, queue_id = _service_scope(root, fleet_path, tenant, state_key)
    if action == "work-once":
        return _service_work(workspace, fleet_path, path, key, queue_id, live_summary)
    inputs = (
        _service_inputs(
            workspace, fleet_path, repository, time.monotonic() + _SERVICE_BUDGET
        )
        if action == "submit"
        else None
    )
    with _fleet_queue_lock(path.with_suffix(".lock")):
        state = _fleet_queue_load(path, key, queue_id)
        if action == "status":
            _service_live(workspace, state, live_summary)
            jobs = _service_jobs(state).values()
            if subscriber:
                _service_subscriber(subscriber)
                jobs = [job for job in jobs if subscriber in job["subscribers"]]
            return _service_result(jobs)
        if action == "submit":
            job = _service_submit(state, queue_id, repository, subscriber, inputs)
        else:
            _require(action == "cancel", "E_FLEET_ACTION", "unknown service action")
            job = _service_cancel(state, job_id, subscriber)
        _fleet_queue_save(path, key, state)
        _service_live(workspace, state, live_summary)
        return _service_result([job])


def _admit_service(jobs, prior, subscriber):
    from .continuous_controls import _require

    if prior and prior["status"] == "completed":
        return
    active = [job for job in jobs.values() if job["status"] in {"queued", "running"}]
    resuming = prior is None or prior["status"] in {"cancelled", "retryable"}
    if resuming:
        _require(
            len(active) < 16, "E_FLEET_BACKPRESSURE", "tenant queue capacity reached"
        )
    subscribers = set(prior["subscribers"]) if prior and resuming else set()
    if not prior or subscriber not in prior["subscribers"]:
        subscribers.add(subscriber)
    for name in subscribers:
        used = sum(name in row["subscribers"] for row in active)
        _require(used < 8, "E_FLEET_BACKPRESSURE", "subscriber has eight active jobs")
    if prior is None and len(jobs) >= 100:
        _retire_service_job(jobs)


def _retire_service_job(jobs):
    from .continuous_controls import _require

    idle = [
        row
        for row in jobs.values()
        if not row["subscribers"]
        and row["status"] in ("completed", "cancelled", "retryable")
    ]
    _require(
        idle,
        "E_FLEET_BACKPRESSURE",
        "Cancel retained subscriptions before adding more jobs",
    )
    del jobs[min(idle, key=lambda row: row["submitted_at"])["id"]]
