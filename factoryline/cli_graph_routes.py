"""CLI parsers and handlers for graph, gauntlet, team-pilot, and plan verify."""

from __future__ import annotations

import json
import sys
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from typing import Any

_UNHANDLED = object()


@lru_cache(maxsize=64)
def _lazy(module: str, symbol: str):
    return getattr(import_module(f".{module}", __package__), symbol)


def add_gauntlet_parser(sub: Any) -> None:
    """Register `factory gauntlet`."""
    gauntlet = sub.add_parser(
        "gauntlet",
        help="draft, compile, admit, run, and verify a supervised proof-of-survival batch",
    )
    gauntlet_sub = gauntlet.add_subparsers(required=True, dest="gauntlet_cmd")
    gauntlet_draft = gauntlet_sub.add_parser(
        "draft",
        help="statically propose inert promise and E2E drafts from repository structure",
    )
    gauntlet_draft.add_argument("--root", default=".")
    gauntlet_draft.add_argument("--source-id", required=True)
    gauntlet_draft.add_argument("--json", action="store_true")
    gauntlet_plan = gauntlet_sub.add_parser(
        "plan",
        help="compile declared promise sabotages from human-written E2E manifests without execution",
    )
    gauntlet_plan.add_argument("--root", default=".")
    gauntlet_plan.add_argument(
        "--source",
        required=True,
        help="workspace-contained factory.gauntlet-source.v1 JSON path",
    )
    gauntlet_plan.add_argument(
        "--out", help="optional workspace-contained proposal output path"
    )
    gauntlet_plan.add_argument("--json", action="store_true")
    gauntlet_admit = gauntlet_sub.add_parser(
        "admit", help="seal one named, expiring admission for an exact current proposal"
    )
    gauntlet_admit.add_argument(
        "proposal", help="workspace-contained factory.gauntlet-proposal.v1 JSON path"
    )
    gauntlet_admit.add_argument("--root", default=".")
    gauntlet_admit.add_argument("--approved-by", required=True)
    gauntlet_admit.add_argument("--rationale", required=True)
    gauntlet_admit.add_argument(
        "--confirmation",
        required=True,
        help="exact confirmation phrase shown by the proposal source id",
    )
    gauntlet_admit.add_argument("--valid-for-minutes", type=int, default=30)
    gauntlet_admit.add_argument(
        "--out", help="optional workspace-contained admission output path"
    )
    gauntlet_admit.add_argument("--json", action="store_true")
    gauntlet_run = gauntlet_sub.add_parser(
        "run", help="run only one current, named-admitted local E2E sabotage batch"
    )
    gauntlet_run.add_argument(
        "proposal", help="workspace-contained factory.gauntlet-proposal.v1 JSON path"
    )
    gauntlet_run.add_argument("--root", default=".")
    gauntlet_run.add_argument(
        "--admission",
        help="workspace-contained factory.gauntlet-admission.v1 JSON path",
    )
    gauntlet_run.add_argument(
        "--out", help="optional workspace-contained Survival Card output path"
    )
    gauntlet_run.add_argument("--json", action="store_true")
    gauntlet_card = gauntlet_sub.add_parser(
        "card",
        help="verify, challenge, or optionally DSSE-seal an existing Survival Card",
    )
    gauntlet_card_sub = gauntlet_card.add_subparsers(
        required=True, dest="gauntlet_card_cmd"
    )
    gauntlet_card_verify = gauntlet_card_sub.add_parser(
        "verify", help="verify one card offline and optionally its exact DSSE binding"
    )
    gauntlet_card_verify.add_argument("card")
    gauntlet_card_verify.add_argument("--envelope")
    gauntlet_card_verify.add_argument("--trust-root")
    gauntlet_card_verify.add_argument("--json", action="store_true")
    gauntlet_card_challenge = gauntlet_card_sub.add_parser(
        "challenge",
        help="prove the card verifier rejects a changed summary without editing the card",
    )
    gauntlet_card_challenge.add_argument("card")
    gauntlet_card_challenge.add_argument("--json", action="store_true")
    gauntlet_card_seal = gauntlet_card_sub.add_parser(
        "seal", help="optionally bind one card to a Receipt v2 DSSE envelope"
    )
    gauntlet_card_seal.add_argument("card")
    gauntlet_card_seal.add_argument("--private-key", required=True)
    gauntlet_card_seal.add_argument("--keyid", required=True)
    gauntlet_card_seal.add_argument("--identity", required=True)
    gauntlet_card_seal.add_argument("--issuer", required=True)
    gauntlet_card_seal.add_argument("--tenant", default="local")
    gauntlet_card_seal.add_argument("--out", required=True)
    gauntlet_card_seal.add_argument("--json", action="store_true")
    gauntlet_status_parser = gauntlet_sub.add_parser(
        "status", help="read local Survival Card facts without execution"
    )
    gauntlet_status_parser.add_argument("--root", default=".")
    gauntlet_status_parser.add_argument("--source-id")
    gauntlet_status_parser.add_argument("--json", action="store_true")


def add_team_pilot_parser(sub: Any) -> None:
    """Register `factory team-pilot`."""
    team_pilot = sub.add_parser(
        "team-pilot",
        help="validate customer-managed Team Pilot readiness without commercial activation",
    )
    team_pilot_sub = team_pilot.add_subparsers(required=True, dest="team_pilot_cmd")
    team_pilot_readiness = team_pilot_sub.add_parser(
        "readiness",
        help="hash-bind selected-partner and operating evidence for owner review",
    )
    team_pilot_readiness.add_argument("--root", default=".")
    team_pilot_readiness.add_argument(
        "--manifest",
        required=True,
        help="workspace-contained factory.team-pilot-launch.v1 JSON path",
    )
    team_pilot_readiness.add_argument(
        "--out-dir",
        help="explicit local directory for public receipt, Markdown, and Mermaid artifacts",
    )
    team_pilot_readiness.add_argument("--json", action="store_true")
    team_pilot_verify = team_pilot_sub.add_parser(
        "verify", help="verify a hash-bound Team Pilot readiness receipt"
    )
    team_pilot_verify.add_argument("receipt")
    team_pilot_verify.add_argument("--json", action="store_true")


def add_graph_parser(sub: Any) -> None:
    """Register `factory graph`."""
    s = sub.add_parser("graph", help="inspect bounded, read-only Factory graph views")
    graph_sub = s.add_subparsers(required=True, dest="graph_cmd")
    graph_ops = graph_sub.add_parser(
        "ops", help="compile the unified local Graph Ops result without writes"
    )
    graph_ops.add_argument("--root", default=".")
    graph_ops.add_argument("--json", action="store_true")
    graph_ops.add_argument(
        "--mermaid", action="store_true", help="print the bounded Mermaid projection"
    )
    graph_impact = graph_sub.add_parser(
        "impact",
        help="map changed paths to explicit bound proof inputs without execution",
    )
    graph_impact.add_argument("--root", default=".")
    graph_impact.add_argument(
        "--changed",
        action="append",
        required=True,
        help="workspace-relative changed path; repeat as needed",
    )
    graph_impact.add_argument("--json", action="store_true")
    graph_portfolio = graph_sub.add_parser(
        "portfolio",
        help="compile a deterministic structural work proposal without execution",
    )
    graph_portfolio.add_argument("--root", default=".")
    graph_portfolio.add_argument(
        "--durations",
        help="JSON object mapping every dependency node id to supplied positive wall milliseconds",
    )
    graph_portfolio.add_argument("--json", action="store_true")
    graph_lineage = graph_sub.add_parser(
        "lineage-verify", help="verify one hash-sealed semantic graph lineage receipt"
    )
    graph_lineage.add_argument("lineage")
    graph_lineage.add_argument(
        "--candidate-sha256",
        help="require this candidate digest in the lineage receipt",
    )
    graph_lineage.add_argument("--json", action="store_true")
    graph_seal = graph_sub.add_parser(
        "lineage-seal",
        help="validate step objects and atomically write a hash-sealed lineage receipt",
    )
    graph_seal.add_argument("--run-id", required=True)
    graph_seal.add_argument("--graph-id", required=True)
    graph_seal.add_argument("--steps", required=True)
    graph_seal.add_argument("--out", required=True)
    graph_seal.add_argument(
        "--candidate-sha256", help="bind the sealed lineage to a candidate digest"
    )
    graph_seal.add_argument("--json", action="store_true")
    graph_mission = graph_sub.add_parser(
        "lineage-mission",
        help="export a verified native mission event chain as sealed lineage",
    )
    graph_mission.add_argument("mission")
    graph_mission.add_argument("--root", default=".")
    graph_mission.add_argument("--run-id", required=True)
    graph_mission.add_argument("--out", required=True)
    graph_mission.add_argument(
        "--candidate-sha256", help="bind the exported lineage to a candidate digest"
    )
    graph_mission.add_argument("--json", action="store_true")
    graph_continuity = graph_sub.add_parser(
        "lineage-continuity",
        help="verify one candidate across Oracle, deep-audit, and graph lineage evidence",
    )
    graph_continuity.add_argument("manifest")
    graph_continuity.add_argument("--root", default=".")
    graph_continuity.add_argument("--json", action="store_true")
    graph_forensic = graph_sub.add_parser(
        "forensics",
        help="compare verified graph runs and preview a bounded recovery fork",
    )
    graph_forensic.add_argument("--baseline", required=True)
    graph_forensic.add_argument("--candidate", required=True)
    graph_forensic.add_argument("--json", action="store_true")
    graph_forensic.add_argument("--mermaid", action="store_true")


def _gauntlet_workspace_path(workspace: Path, value: str | None) -> Path | None:
    if value is None:
        return None
    candidate = Path(value)
    return candidate if candidate.is_absolute() else workspace / candidate


def _gauntlet_card_action(a) -> tuple[dict, int]:
    if a.gauntlet_card_cmd == "verify":
        payload = _lazy("gauntlet", "verify_survival_card")(
            Path(a.card),
            envelope_path=Path(a.envelope) if a.envelope else None,
            trust_root_path=Path(a.trust_root) if a.trust_root else None,
        )
        return payload, 0
    if a.gauntlet_card_cmd == "challenge":
        payload = _lazy("gauntlet", "challenge_survival_card")(Path(a.card))
        return payload, 0 if payload["ok"] else 1
    payload = _lazy("gauntlet", "seal_survival_card")(
        Path(a.card),
        private_key_path=Path(a.private_key),
        keyid=a.keyid,
        identity=a.identity,
        issuer=a.issuer,
        tenant_id=a.tenant,
        out=Path(a.out),
    )
    return payload, 0


def _gauntlet_action(a, workspace: Path) -> tuple[dict, int]:
    if a.gauntlet_cmd == "draft":
        return _lazy("gauntlet_draft", "draft_gauntlet")(workspace, a.source_id), 0
    if a.gauntlet_cmd == "plan":
        proposal = _lazy("gauntlet", "compile_gauntlet_proposal")(
            workspace, _gauntlet_workspace_path(workspace, a.source)
        )
        written = _lazy("gauntlet", "write_gauntlet_proposal")(
            workspace, proposal, _gauntlet_workspace_path(workspace, a.out)
        )
        return {"proposal": proposal, "path": str(written)}, 0
    if a.gauntlet_cmd == "admit":
        payload = _lazy("gauntlet", "admit_gauntlet")(
            workspace,
            _gauntlet_workspace_path(workspace, a.proposal),
            approved_by=a.approved_by,
            rationale=a.rationale,
            confirmation=a.confirmation,
            valid_for_minutes=a.valid_for_minutes,
            out=_gauntlet_workspace_path(workspace, a.out),
        )
        return payload, 0
    if a.gauntlet_cmd == "run":
        payload = _lazy("gauntlet", "run_gauntlet")(
            workspace,
            _gauntlet_workspace_path(workspace, a.proposal),
            _gauntlet_workspace_path(workspace, a.admission),
            _gauntlet_workspace_path(workspace, a.out),
        )
        return payload, 0 if payload["card"]["ok"] else 1
    if a.gauntlet_cmd == "status":
        return _lazy("gauntlet", "gauntlet_status")(workspace, a.source_id), 0
    return _gauntlet_card_action(a)


def _gauntlet_text(a, payload: dict) -> None:
    print("factory gauntlet")
    print("=" * 44)
    if a.gauntlet_cmd == "draft":
        print(f"draft    : {payload['path']}")
        print(f"promises : {payload['draft']['facts']['cli_entrypoint_count']}")
        print(
            "authority: static DRAFT only; no command execution, approval, admission, repair, or release"
        )
        return
    if a.gauntlet_cmd == "run":
        card = payload["card"]
        print(f"result   : {card['marker']}")
        print(
            f"survived : {card['summary']['survived_count']}/{card['summary']['case_count']}"
        )
        print(f"unproven : {card['summary']['unproven_promise_count']}")
        print(
            "authority: exact admitted local E2E execution only; no repair, merge, release, deployment, signing, credentials, or connectors"
        )
        print(f"card     : {payload['path']}")
        return
    if a.gauntlet_cmd == "plan":
        print(f"proposal : {payload['path']}")
        print("authority: planning only; no command execution or admission")
        return
    if a.gauntlet_cmd == "admit":
        print(f"admission: {payload['path']}")
        print(f"expires  : {payload['expires_at']}")
        print("authority: named one-batch admission only; no command executed")
        return
    if a.gauntlet_cmd == "status":
        print(f"cards    : {len(payload['entries'])}")
        print("authority: local read-only status")
        return
    print(f"marker   : {payload['marker']}")
    print("authority: offline card validation or explicit optional signing only")


def _run_gauntlet(a) -> int:
    workspace = Path(getattr(a, "root", ".")).resolve()
    try:
        payload, code = _gauntlet_action(a, workspace)
    except (
        _lazy("gauntlet", "GauntletError"),
        _lazy("gauntlet_draft", "GauntletDraftError"),
    ) as exc:
        error = {
            "schema": "factory.gauntlet.error.v1",
            "marker": exc.code,
            "code": exc.code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if getattr(a, "json", False)
            else f"gauntlet failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if getattr(a, "json", False):
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        _gauntlet_text(a, payload)
    return code


def _run_team_pilot(a) -> int:
    try:
        if a.team_pilot_cmd == "verify":
            receipt = json.loads(Path(a.receipt).read_text(encoding="utf-8"))
            result = _lazy("team_pilot", "validate_team_pilot_receipt")(receipt)
            if a.json:
                print(json.dumps({"receipt": result}, indent=2, sort_keys=True))
            else:
                print("factory team-pilot verify")
                print("=" * 44)
                print(f"pilot    : {result['manifest']['pilot_id']}")
                print(f"result   : {result['marker']}")
                print(
                    "authority: owner review only; no contract, payment, entitlement, Marketplace, deployment, or service activation"
                )
            return 0
        workspace = Path(a.root).resolve()
        manifest = Path(a.manifest)
        if not manifest.is_absolute():
            manifest = workspace / manifest
        receipt = _lazy("team_pilot", "evaluate_team_pilot_readiness")(
            workspace, manifest
        )
        artifacts = (
            _lazy("team_pilot", "write_team_pilot_artifacts")(receipt, Path(a.out_dir))
            if a.out_dir
            else None
        )
    except (
        _lazy("team_pilot", "TeamPilotError"),
        UnicodeDecodeError,
        json.JSONDecodeError,
        OSError,
    ) as exc:
        error_type = _lazy("team_pilot", "TeamPilotError")
        code = (
            exc.code if isinstance(exc, error_type) else "E_TEAM_PILOT_RECEIPT_INVALID"
        )
        error = {
            "schema": "factory.team-pilot.error.v1",
            "marker": code,
            "code": code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if a.json
            else f"team pilot failed: {code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if a.json:
        output = {"receipt": receipt}
        if artifacts:
            output["artifacts"] = artifacts
        print(json.dumps(output, indent=2, sort_keys=True))
    else:
        print("factory team-pilot readiness")
        print("=" * 44)
        print(f"pilot    : {receipt['manifest']['pilot_id']}")
        print(f"partners : {receipt['manifest']['partner_count']} / 3")
        print(f"result   : {receipt['marker']}")
        print(
            "authority: owner review only; no contract, payment, entitlement, Marketplace, deployment, or service activation"
        )
        if artifacts:
            print(f"packet   : {artifacts['paths']['markdown']}")
    return 0


def run_plan_verify(a) -> int:
    """Run `factory plan verify`."""
    try:
        review = _lazy("plan_proof_review", "review_plan_proof")(
            Path(a.root),
            Path(a.plan),
            base=a.base,
            changed=a.changed or None,
        )
        if a.out_dir:
            review["artifacts"] = _lazy(
                "plan_proof_review", "write_plan_proof_review_artifacts"
            )(review, Path(a.out_dir))
    except (
        _lazy("change_review", "ChangeReviewError"),
        _lazy("plan_proof_review", "PlanProofReviewError"),
    ) as exc:
        error = {
            "schema": "factory.plan_proof_review.error.v1",
            "marker": getattr(exc, "code", "PLAN_TO_PROOF_PLAN_INVALID"),
            "code": getattr(exc, "code", "PLAN_TO_PROOF_PLAN_INVALID"),
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if a.json
            else f"plan proof review failed: {error['code']}: {exc}",
            file=sys.stderr,
        )
        return 2
    if a.json:
        print(json.dumps(review, indent=2, sort_keys=True))
    else:
        print("factory plan verify (analysis only)")
        print("=" * 44)
        print(
            f"plan         : {review['plan']['provider']}/{review['plan']['plan_id']}"
        )
        print(f"changed paths: {len(review['changed_paths'])}")
        print(
            f"proof debt   : {review['proof_debt']['count']} ({review['proof_debt']['state']})"
        )
        print(f"next action  : {review['next_action']['action']}")
        if review.get("artifacts"):
            print(f"packet       : {review['artifacts']['paths']['markdown']}")
        print(
            "authority    : no execution, approval, merge, publication, deployment, or credential access"
        )
    return 0


def _graph_error(schema: str, exc: Exception, code: str | None = None) -> int:
    print(
        json.dumps(
            {
                "schema": schema,
                "code": code or getattr(exc, "code", "E_GRAPH_LINEAGE"),
                "message": str(exc),
            },
            indent=2,
        ),
        file=sys.stderr,
    )
    return 2


def _graph_lineage_continuity(a) -> int:
    try:
        payload = _lazy("assembly", "verify_candidate_lineage")(
            Path(a.root), Path(a.manifest)
        )
    except _lazy("assembly", "CandidateLineageError") as exc:
        return _graph_error("factory.candidate-lineage-error.v1", exc)
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if a.json
        else "candidate lineage: verified (review only)"
    )
    return 0


def _graph_lineage_mission(a) -> int:
    try:
        payload = _lazy("graph_forensics", "seal_mission_graph_lineage")(
            Path(a.mission), Path(a.root), a.run_id, Path(a.out), a.candidate_sha256
        )
    except (_lazy("graph_lineage", "GraphForensicsError"), ValueError) as exc:
        code = getattr(exc, "code", "GRAPH_LINEAGE_HISTORY_INVALID")
        return _graph_error("factory.graph-lineage.error.v1", exc, code)
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if a.json
        else f"exported mission lineage: {payload['path']}"
    )
    return 0


def _graph_lineage_seal(a) -> int:
    try:
        payload = _lazy("graph_lineage", "seal_graph_lineage")(
            a.run_id, a.graph_id, Path(a.steps), Path(a.out), a.candidate_sha256
        )
    except _lazy("graph_lineage", "GraphForensicsError") as exc:
        return _graph_error("factory.graph-lineage.error.v1", exc)
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if a.json
        else f"sealed graph lineage: {payload['path']}"
    )
    return 0


def _graph_lineage_verify(a) -> int:
    try:
        payload = _lazy("graph_lineage", "verify_graph_lineage")(
            Path(a.lineage), a.candidate_sha256
        )
    except _lazy("graph_lineage", "GraphForensicsError") as exc:
        return _graph_error("factory.graph-lineage.error.v1", exc)
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"graph lineage: {'valid' if payload['valid'] else 'invalid'}")
        for error in payload["errors"]:
            print(f"- {error}")
    return 0 if payload["valid"] else 1


def _graph_forensics(a) -> int:
    try:
        payload = _lazy("graph_lineage", "graph_forensics")(
            Path(a.baseline), Path(a.candidate)
        )
    except _lazy("graph_lineage", "GraphForensicsError") as exc:
        return _graph_error("factory.graph-forensics.error.v1", exc)
    if a.mermaid:
        print(payload["mermaid"])
    elif a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        divergence = payload["divergence"]
        print("factory graph forensics (read-only)")
        print("=" * 44)
        print(
            f"first divergence: {divergence['candidate_node'] if divergence else 'none'}"
        )
        print(f"anomalies       : {len(payload['anomalies'])}")
        print(f"recovery        : {payload['recovery_plan']['action']}")
    return 0


def _graph_impact(a, graph_ops_impact) -> int:
    try:
        payload = graph_ops_impact(Path(a.root), a.changed)
    except ValueError as exc:
        return _graph_error(
            "factory.graph-impact.error.v1", exc, "CHANGED_PATH_INVALID"
        )
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory graph impact (read-only)")
        print("=" * 44)
        print(f"matched proofs  : {len(payload['matched_proofs'])}")
        print(f"rerun proofs    : {len(payload['rerun_proofs'])}")
        print(f"verified current: {len(payload['verified_current_proofs'])}")
        if payload["unmatched_changed_paths"]:
            print("unmatched paths : " + ", ".join(payload["unmatched_changed_paths"]))
    return 0


def _graph_portfolio(a, graph_ops_snapshot) -> int:
    durations = None
    if a.durations:
        try:
            durations = json.loads(Path(a.durations).read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            return _graph_error(
                "factory.graph-portfolio.error.v1", exc, "DURATION_INPUT_INVALID"
            )
    payload = _lazy("graph_portfolio", "graph_portfolio_plan")(
        graph_ops_snapshot(Path(a.root)), durations
    )
    payload = {**payload, "cli_marker": "GRAPH_PORTFOLIO_CLI_READ_ONLY"}
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory graph portfolio (read-only)")
        print("=" * 44)
        print(f"verdict      : {payload['verdict']}")
        print(f"critical path: {' -> '.join(payload['critical_path']) or 'none'}")
        print(f"work items   : {len(payload['workset'])}")
        print(f"parallel wave: {len(payload.get('parallel_waves', []))}")
    return 0 if payload["verdict"] == "READY" else 1


def _graph_snapshot(a, graph_ops_snapshot) -> int:
    snapshot = graph_ops_snapshot(Path(a.root))
    if a.mermaid:
        print(snapshot["mermaid"])
        return 0
    payload = {**snapshot, "cli_marker": "GRAPH_OPS_CLI_READ_ONLY"}
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory graph ops (read-only)")
        print("=" * 44)
        print(f"nodes       : {snapshot['facts']['node_count']}")
        print(f"edges       : {snapshot['facts']['edge_count']}")
        print(f"complete    : {snapshot['complete']}")
        print(f"next action : {snapshot['recommendation']['action']}")
        print(f"reason      : {snapshot['recommendation']['reason']}")
    return 0


def _run_graph(a) -> int:
    graph_ops_impact = _lazy("graph_ops", "graph_ops_impact")
    graph_ops_snapshot = _lazy("graph_ops", "graph_ops_snapshot")
    handlers = {
        "lineage-continuity": _graph_lineage_continuity,
        "lineage-mission": _graph_lineage_mission,
        "lineage-seal": _graph_lineage_seal,
        "lineage-verify": _graph_lineage_verify,
        "forensics": _graph_forensics,
        "impact": lambda: _graph_impact(a, graph_ops_impact),
        "portfolio": lambda: _graph_portfolio(a, graph_ops_snapshot),
    }
    handler = handlers.get(a.graph_cmd)
    if handler is not None:
        return handler() if a.graph_cmd in {"impact", "portfolio"} else handler(a)
    return _graph_snapshot(a, graph_ops_snapshot)


_ROUTES = {
    "gauntlet": _run_gauntlet,
    "team-pilot": _run_team_pilot,
    "graph": _run_graph,
}


def run(a: Any, p: Any = None):
    """Dispatch graph, gauntlet, and team-pilot commands."""
    handler = _ROUTES.get(a.cmd)
    return handler(a) if handler is not None else _UNHANDLED
