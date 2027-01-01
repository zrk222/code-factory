"""Bounded, lazily loaded domain and mission-control CLI."""

from __future__ import annotations

import json
import sys
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from typing import Any
import hashlib
import re
from . import CodedError

COMMAND_GROUP = "domain"
OWNER = "domain-control-maintainers"


def add_parser(sub: Any) -> None:
    """Register ontology and mission-control readers without loading engines."""
    ontology = sub.add_parser(
        "ontology",
        help="validate an explicitly human-approved domain vocabulary without inferring or mutating intent",
    )
    ontology_sub = ontology.add_subparsers(required=True, dest="ontology_cmd")
    template = ontology_sub.add_parser(
        "template", help="render a domain-ontology template"
    )
    template.add_argument("--json", action="store_true")
    validate = ontology_sub.add_parser(
        "validate",
        help="fail closed when referenced concepts are not in the approved ontology",
    )
    validate.add_argument("--root", default=".")
    validate.add_argument(
        "--ontology",
        required=True,
        help="workspace-relative factory.domain-ontology.v1 JSON",
    )
    validate.add_argument(
        "--concept",
        required=True,
        action="append",
        help="referenced domain concept id; repeat as needed",
    )
    validate.add_argument("--json", action="store_true")

    mission = sub.add_parser(
        "mission-control",
        help="read one unified, zero-authority human and agent evidence status",
    )
    mission_sub = mission.add_subparsers(required=True, dest="mission_control_cmd")
    status = mission_sub.add_parser(
        "status", help="read local mission-control facts without granting authority"
    )
    status.add_argument("--root", default=".")
    status.add_argument(
        "--json",
        action="store_true",
        help="accepted for compatibility; output is always JSON",
    )
    profile = mission_sub.add_parser(
        "profile", help="measure local evidence readers with body-free fingerprints"
    )
    profile.add_argument("--root", default=".")
    profile.add_argument("--json", action="store_true")

    current = sub.add_parser(
        "status", help="show local activity, Assembly progress and the next action"
    )
    current.add_argument("--root", default=".")
    current.add_argument("--json", action="store_true")


def _run_ontology(args: Any) -> int:
    root = Path(getattr(args, "root", ".")).resolve()
    try:
        result = (
            domain_ontology_template()
            if args.ontology_cmd == "template"
            else validate_domain_ontology(root, Path(args.ontology), args.concept)
        )
        code = (
            0
            if args.ontology_cmd == "template"
            or result.get("marker") == "ONTOLOGY_READY"
            else 1
        )
    except (
        DomainOntologyError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.domain-ontology.error.v1",
            "marker": "ONTOLOGY_INPUT_REJECTED",
            "code": getattr(exc, "code", "E_ONTOLOGY_SCHEMA"),
            "message": str(exc),
        }
        code = 2
    print(
        json.dumps(result, indent=2, sort_keys=True),
        file=sys.stderr if code else sys.stdout,
    )
    return code


# Live already ranks these first; the daily action cannot see them.
_URGENT_STEPS = {
    "ASK_HUMAN": "A build is waiting for your decision",
    "REVIEW_FAILURE": "Review the last failed run",
    "REVIEW_ASSEMBLY": "Review the stopped build",
    "CHECK_RUN_STATE": "Check a run that stopped early",
    "INSPECT_LAST_CHECK": "Inspect the gaps in the last check",
}


def workspace_status(root: Path) -> dict[str, Any]:
    """Join the save audit, Assembly and next action. Reads only; approves nothing."""
    live = import_module(".live_activity", __package__)
    audit = import_module(".receipt_index", __package__)
    control = import_module(".mission_control_status", __package__)
    return {
        "schema": "factory.status.v1",
        "root": str(root),
        "activity": live.workspace_focus(root),
        "auto_audit": audit.auto_audit_status(root),
        "assembly": live._assembly_view(root) or {"available": False, "status": "NONE"},
        "daily_action": control.read_daily_action(root),
        "authority": "read only; status is not a check, approval or release decision",
    }


def _run_status(args: Any) -> int:
    root = Path(args.root)
    if not root.is_dir():
        print(f"factory status: {root} is not a folder.", file=sys.stderr)
        return 2
    view = workspace_status(root.resolve())
    if args.json:
        billing = import_module(".enterprise_enforcement", __package__)
        package = import_module(__package__)
        try:
            view["commercial"] = billing.commercial_status(
                now=package.utc_now(), version=package.__version__
            )
        except (
            OSError,
            ValueError,
            billing.CommercialUsageError,
            billing.CommercialEntitlementError,
        ) as exc:
            view["commercial"] = {"state": "UNAVAILABLE", "error": type(exc).__name__}
        print(json.dumps(view, indent=2, sort_keys=True))
        return 0
    assembly, action = view["assembly"], view["daily_action"]
    step = action["primary_action"]
    build = str(assembly.get("status") or "unknown").replace("_", " ").lower()
    if assembly.get("feature"):
        build = f"{assembly['feature']} {build}"
    evidence = (
        action["evidence_state"].removeprefix("evidence_").replace("_", " ").lower()
    )
    audit = action["audit_state"].replace("_", " ").lower()
    print(f"Code Factory: {root.resolve().name}")
    print(f"activity : {view['activity']['situation'].replace('_', ' ').lower()}")
    print(f"save audit: {view['auto_audit']['state'].lower()}")
    print(f"assembly : {build}")
    print(f"evidence : {evidence}; audit {audit}")
    urgent = _URGENT_STEPS.get(view["activity"]["next_action"])
    print(f"next     : {urgent or step['label']}")
    if urgent:
        print("run      : factory live --attach --root .")
    elif step.get("command"):
        print(f"run      : {step['command']}")
    return 0


def _run_mission(args: Any) -> int:
    from .mission_control_status import mission_control_profile, mission_control_status

    reader = (
        mission_control_profile
        if args.mission_control_cmd == "profile"
        else mission_control_status
    )
    result = reader(Path(args.root).resolve())
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


# Domain workflow dispatch stays in this adapter so the root CLI only routes commands.
_UNHANDLED = object()


@lru_cache(maxsize=256)
def _lazy_import(module: str, symbol: str):
    """Load workflow implementation symbols only when their command runs."""
    relative = f".{module}" if module else "."
    return getattr(import_module(relative, __package__), symbol)


def add_intake_parsers(sub, always_json: str) -> None:
    """Register intake previews, plan handoff and source-bound decision commands."""
    intake = sub.add_parser(
        "intake",
        help="resolve framework, intent, and acceptance evidence before mission creation",
    )
    intake_sub = intake.add_subparsers(dest="intake_cmd", required=True)
    intake_plan = intake_sub.add_parser(
        "plan",
        allow_abbrev=False,
        help="preview Intake Grill or hand an explicitly approved Codex plan to CF",
    )
    intake_plan.add_argument("prd")
    intake_plan.add_argument("--root", default=".")
    intake_plan.add_argument(
        "--packet", help="workspace JSON draft or - for standard input"
    )
    intake_plan.add_argument(
        "--approved-by", help="named human who confirmed this exact packet"
    )
    intake_plan.add_argument(
        "--approve-sha256", help="reviewed packet digest, required to record"
    )
    intake_plan.add_argument("--json", action="store_true", help=always_json)
    intake_grill = intake_sub.add_parser(
        "grill", help="write a source-bound framework and intent decision worksheet"
    )
    intake_grill.add_argument("prd")
    intake_grill.add_argument("--root", default=".")
    intake_grill.add_argument("--project")
    intake_grill.add_argument("--out")
    intake_grill.add_argument("--force", action="store_true")
    intake_grill.add_argument("--json", action="store_true")
    intake_confirm = intake_sub.add_parser(
        "confirm", help="bind named human framework, intent, and acceptance decisions"
    )
    intake_confirm.add_argument("intake")
    intake_confirm.add_argument("--root", default=".")
    intake_confirm.add_argument("--framework", required=True)
    intake_confirm.add_argument("--intent", required=True)
    intake_confirm.add_argument("--acceptance", required=True)
    intake_confirm.add_argument(
        "--external-effects", required=True, choices=("local_only", "human_controlled")
    )
    intake_confirm.add_argument("--approved-by", required=True)
    intake_confirm.add_argument("--rationale", required=True)
    intake_confirm.add_argument("--re-evaluate-when")
    intake_confirm.add_argument("--out")
    intake_confirm.add_argument("--force", action="store_true")
    intake_confirm.add_argument("--json", action="store_true")
    intake_verify = intake_sub.add_parser(
        "verify", help="verify an intake worksheet or confirmation"
    )
    intake_verify.add_argument("receipt")
    intake_verify.add_argument("--root", default=".")
    intake_verify.add_argument("--confirmation", action="store_true")
    intake_verify.add_argument("--json", action="store_true")
    intake_read = intake_sub.add_parser(
        "status", help="read local intake confirmation status"
    )
    intake_read.add_argument("--root", default=".")
    intake_read.add_argument("--prd")
    intake_read.add_argument("--json", action="store_true", help=always_json)
    intake_parameters = intake_sub.add_parser(
        "parameters",
        aliases=("params",),
        help="seal or verify bounded intake operating parameters",
    )
    intake_parameters_sub = intake_parameters.add_subparsers(
        dest="intake_parameters_cmd", required=True
    )
    intake_parameters_seal = intake_parameters_sub.add_parser(
        "seal", help="seal a confirmation-bound intake parameter envelope"
    )
    intake_parameters_seal.add_argument("request")
    intake_parameters_seal.add_argument("--root", default=".")
    intake_parameters_seal.add_argument("--out")
    intake_parameters_seal.add_argument("--force", action="store_true")
    intake_parameters_seal.add_argument("--json", action="store_true")
    intake_parameters_verify = intake_parameters_sub.add_parser(
        "verify", help="verify a sealed intake parameter envelope"
    )
    intake_parameters_verify.add_argument("receipt")
    intake_parameters_verify.add_argument("--root", default=".")
    intake_parameters_verify.add_argument("--json", action="store_true")
    intake_parameters_read = intake_parameters_sub.add_parser(
        "status", help="read intake parameter envelope status"
    )
    intake_parameters_read.add_argument("--root", default=".")
    intake_parameters_read.add_argument("--json", action="store_true")


def add_prd_intent_parsers(sub) -> None:
    """Register explicit PRD compilation and signed sealing commands."""
    draft = sub.add_parser("intent", help="compile named PRD assertions")
    draft.add_argument("prd")
    draft.add_argument("--assertions", required=True)
    draft.add_argument("--previous")
    seal = sub.add_parser("seal-intent", help="seal a PRD with a signed human approval")
    seal.add_argument("draft")
    seal.add_argument("--approval", required=True)
    seal.add_argument("--signer", required=True)
    seal.add_argument("--issuer", required=True)
    seal.add_argument("--out", required=True)
    for parser in (draft, seal):
        parser.add_argument("--root", default=".")
        parser.add_argument("--json", action="store_true")


def _prd_intent_action(args):
    root = Path(args.root)
    if args.prd_cmd == "intent":
        return _lazy_import("prd_grill", "write_prd_intent")(
            root,
            Path(args.prd),
            Path(args.assertions),
            Path(args.previous) if args.previous else None,
        )
    return _lazy_import("oracle_firewall", "seal_prd_intent")(
        root,
        Path(args.draft),
        Path(args.approval),
        Path(args.out),
        signer=args.signer,
        issuer=args.issuer,
    )


def _workflow_action_01(a):
    if a.cmd == "prd" and a.prd_cmd in {"intent", "seal-intent"}:
        return _prd_intent_action(a)
    if a.cmd == "prd" and a.prd_cmd == "grill":
        result = _lazy_import("prd_grill", "grill_prd")(
            Path(a.prd),
            Path(a.root),
            a.mode,
            a.project,
            Path(a.out) if a.out else None,
            a.confirm,
            a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_02(a):
    if a.cmd == "prd" and a.prd_cmd == "verify":
        result = _lazy_import("prd_grill", "verify_prd_grill")(Path(a.receipt))
        return result
    return _UNHANDLED


def _workflow_action_03(a):
    if a.cmd == "intake" and a.intake_cmd == "grill":
        result = _lazy_import("intake_grill", "grill_intake")(
            Path(a.prd),
            Path(a.root),
            a.project,
            Path(a.out) if a.out else None,
            a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_04(a):
    if a.cmd == "intake" and a.intake_cmd == "confirm":
        result = _lazy_import("intake_grill", "confirm_intake")(
            Path(a.root),
            Path(a.intake),
            a.framework,
            a.intent,
            a.acceptance,
            a.external_effects,
            a.approved_by,
            a.rationale,
            a.re_evaluate_when,
            Path(a.out) if a.out else None,
            a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_05(a):
    if a.cmd == "intake" and a.intake_cmd == "verify":
        result = (
            _lazy_import("intake_grill", "verify_intake_confirmation")(
                Path(a.root), Path(a.receipt)
            )
            if a.confirmation
            else _lazy_import("intake_grill", "verify_intake_grill")(
                Path(a.root), Path(a.receipt)
            )
        )
        return result
    return _UNHANDLED


def _workflow_action_06(a):
    if (
        a.cmd == "intake"
        and a.intake_cmd in {"parameters", "params"}
        and a.intake_parameters_cmd == "seal"
    ):
        result = _lazy_import("intake_parameters", "seal_intake_parameters")(
            Path(a.root),
            Path(a.request),
            Path(a.out) if a.out else None,
            a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_07(a):
    if (
        a.cmd == "intake"
        and a.intake_cmd in {"parameters", "params"}
        and a.intake_parameters_cmd == "verify"
    ):
        result = _lazy_import("intake_parameters", "verify_intake_parameters")(
            Path(a.root), Path(a.receipt)
        )
        return result
    return _UNHANDLED


def _workflow_action_08(a):
    if a.cmd == "intake" and a.intake_cmd in {"parameters", "params"}:
        result = _lazy_import("intake_parameters", "intake_parameters_status")(
            Path(a.root)
        )
        return result
    return _UNHANDLED


def _workflow_action_09(a):
    if a.cmd == "intake" and a.intake_cmd == "plan":
        return _lazy_import("plan_proof_review", "codex_intake")(
            Path(a.root), Path(a.prd), a.packet, a.approved_by, a.approve_sha256
        )
    if a.cmd == "intake":
        result = _lazy_import("intake_grill", "intake_status")(
            Path(a.root), Path(a.prd) if a.prd else None
        )
        return result
    return _UNHANDLED


def _workflow_action_10(a):
    if a.cmd == "agent":
        from .cli_agent import run as run_agent

        result = run_agent(a)
        return result
    return _UNHANDLED


def _workflow_action_11(a):
    if a.cmd == "langgraph" and a.langgraph_cmd == "doctor":
        result = _lazy_import("mission_graph", "langgraph_doctor")()
        return result
    return _UNHANDLED


def _workflow_action_12(a):
    if a.cmd == "langgraph" and a.langgraph_cmd == "init":
        result = _lazy_import("mission_graph", "init_mission_graph")(
            Path(a.mission), Path(a.root)
        )
        return result
    return _UNHANDLED


def _workflow_action_13(a):
    if a.cmd == "langgraph" and a.langgraph_cmd == "status":
        result = _lazy_import("mission_graph", "mission_graph_status")(
            Path(a.mission), Path(a.root)
        )
        return result
    return _UNHANDLED


def _workflow_action_14(a):
    if a.cmd == "langgraph" and a.langgraph_cmd == "history":
        if getattr(a, "factory_job", False):
            from .mission_graph import MissionGraphError
            from .revenueforge import RevenueForgeError
            from .specforge_promotion import _local_factory_mission_timeline

            try:
                return _local_factory_mission_timeline(
                    Path(a.root), Path(a.mission), after=a.after
                )
            except RevenueForgeError as exc:
                raise MissionGraphError(exc.code, str(exc)) from exc
        result = _lazy_import("mission_graph", "mission_graph_history")(
            Path(a.mission), Path(a.root)
        )
        return result
    return _UNHANDLED


def _workflow_action_15(a):
    if a.cmd == "langgraph" and a.langgraph_cmd == "verify":
        result = _lazy_import("mission_graph", "verify_mission_graph")(
            Path(a.mission), Path(a.root)
        )
        return result
    return _UNHANDLED


def _workflow_action_16(a):
    if a.cmd == "langgraph" and a.langgraph_cmd == "export":
        result = _lazy_import("mission_graph", "export_mission_graph")(
            Path(a.mission), Path(a.root)
        )
        return result
    return _UNHANDLED


def _workflow_action_17(a):
    if a.cmd == "langgraph" and a.langgraph_cmd == "replay-verify":
        result = _lazy_import("langgraph_assurance", "verify_langgraph_resume_parity")(
            Path(a.root),
            a.reference,
            a.resumed,
            out=a.out,
        )
        return result
    return _UNHANDLED


def _workflow_action_18(a):
    if a.cmd == "langgraph":
        payload = (
            json.loads(Path(a.payload).read_text(encoding="utf-8")) if a.payload else {}
        )
        if not isinstance(payload, dict):
            raise _lazy_import("mission_graph", "MissionGraphError")(
                "MISSION_GRAPH_EVENT_INVALID",
                "payload file must contain one JSON object",
            )
        result = _lazy_import("mission_graph", "apply_mission_event")(
            Path(a.mission),
            Path(a.root),
            a.event,
            a.actor,
            a.role,
            a.idempotency_key,
            Path(a.receipt),
            payload,
        )
        return result
    return _UNHANDLED


def _workflow_action_19(a):
    if a.cmd == "provider" and a.provider_cmd == "init":
        config = json.loads(Path(a.config).read_text(encoding="utf-8"))
        if not isinstance(config, dict):
            raise _lazy_import("provider_router", "ProviderRouterError")(
                "PROVIDER_POLICY_INVALID", "config must contain one JSON object"
            )
        result = _lazy_import("provider_router", "create_provider_policy")(
            Path(a.root),
            config.get("owner", ""),
            config.get("providers", []),
            config.get("allowed_ides", []),
            config.get("max_cost_usd"),
            config.get("quality_floor", "balanced"),
            config.get("routing_bias", 50),
            a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_20(a):
    if a.cmd == "provider" and a.provider_cmd == "verify":
        result = _lazy_import("provider_router", "verify_provider_policy")(
            Path(a.policy)
        )
        return result
    return _UNHANDLED


def _workflow_action_21(a):
    if a.cmd == "provider" and a.provider_cmd == "doctor":
        result = _lazy_import("provider_router", "provider_doctor")(Path(a.policy))
        return result
    return _UNHANDLED


def _workflow_action_22(a):
    if a.cmd == "provider":
        result = _lazy_import("provider_router", "route_provider")(
            Path(a.policy),
            Path(a.mission),
            Path(a.root),
            a.ide,
            a.risk,
            a.preferred_provider,
            a.preferred_model,
            a.cache_provider,
            a.cache_model,
            a.projected_tokens,
            a.projected_cost_usd,
            a.latency_budget_ms,
            a.required_capability,
            a.privacy_class,
            a.output_contract,
        )
        return result
    return _UNHANDLED


def _workflow_action_23(a):
    if a.cmd == "migration" and a.migration_cmd == "assess":
        result = _lazy_import("migration", "assess_migration_readiness")(
            Path(a.manifest), Path(a.root), force=a.force
        )
        return result
    return _UNHANDLED


def _workflow_action_24(a):
    if a.cmd == "migration":
        result = _lazy_import("migration", "verify_migration_readiness")(
            Path(a.receipt)
        )
        return result
    return _UNHANDLED


def _workflow_action_25(a):
    if a.cmd == "context" and a.context_cmd == "build":
        result = _lazy_import("migration", "build_repository_context")(
            Path(a.root), force=a.force
        )
        return result
    return _UNHANDLED


def _workflow_action_26(a):
    if a.cmd == "context":
        result = _lazy_import("migration", "verify_repository_context")(Path(a.receipt))
        return result
    return _UNHANDLED


def _workflow_action_27(a):
    if a.cmd == "product" and a.product_cmd == "compile":
        result = _lazy_import("product_missions", "compile_product_prd")(
            Path(a.prd),
            Path(a.root),
            a.project,
            a.force,
            Path(a.intake) if a.intake else None,
        )
        return result
    return _UNHANDLED


def _workflow_action_28(a):
    if a.cmd == "product" and a.product_cmd == "verify":
        result = _lazy_import("product_missions", "verify_product_graph")(Path(a.graph))
        return result
    return _UNHANDLED


def _workflow_action_29(a):
    if a.cmd == "product":
        result = _lazy_import("product_missions", "plan_value_slices")(
            Path(a.graph), Path(a.root), a.max_requirements, a.force
        )
        return result
    return _UNHANDLED


def _workflow_action_30(a):
    if (
        a.cmd == "mission"
        and a.mission_cmd == "proof-delta"
        and a.mission_delta_cmd == "create"
    ):
        result = _lazy_import("proof_delta", "create_proof_delta")(
            Path(a.root),
            Path(a.mission),
            Path(a.prior_candidate),
            Path(a.repair_candidate),
            Path(a.failure),
            a.criterion,
            Path(a.out),
        )
        return result
    return _UNHANDLED


def _workflow_action_31(a):
    if (
        a.cmd == "mission"
        and a.mission_cmd == "proof-delta"
        and a.mission_delta_cmd == "verify"
    ):
        result = _lazy_import("proof_delta", "verify_proof_delta")(
            Path(a.root), Path(a.receipt)
        )
        return result
    return _UNHANDLED


def _workflow_action_32(a):
    if a.cmd == "mission" and a.mission_cmd == "proof-delta":
        result = _lazy_import("proof_delta", "proof_delta_status")(
            Path(a.root), a.mission_id
        )
        return result
    return _UNHANDLED


def _workflow_action_33(a):
    if a.cmd == "mission" and a.mission_cmd == "create":
        result = _lazy_import("product_missions", "create_mission")(
            Path(a.slices),
            a.slice_id,
            Path(a.root),
            a.owner,
            a.executor,
            a.force,
            a.max_iterations,
            a.max_wall_seconds,
            a.max_tokens,
            a.max_cost_usd,
            Path(a.readiness) if a.readiness else None,
            a.require_intake,
        )
        return result
    return _UNHANDLED


def _workflow_action_34(a):
    if a.cmd == "mission" and a.mission_cmd == "verify":
        result = _lazy_import("product_missions", "verify_mission")(Path(a.mission))
        return result
    return _UNHANDLED


def _workflow_action_35(a):
    if a.cmd == "mission" and a.mission_cmd == "close":
        result = _lazy_import("product_missions", "close_mission")(
            Path(a.mission), Path(a.validation), Path(a.root), force=a.force
        )
        return result
    return _UNHANDLED


def _workflow_action_36(a):
    if a.cmd == "mission" and a.mission_cmd == "verify-completion":
        result = _lazy_import("product_missions", "verify_mission_completion")(
            Path(a.completion)
        )
        return result
    return _UNHANDLED


def _workflow_action_37(a):
    if a.cmd == "mission" and a.mission_cmd == "execute-repair":
        return _lazy_import("product_missions", "execute_mission_repair")(
            Path(a.binding),
            Path(a.repair_approval),
            Path(a.root),
            owner=a.owner,
        )
    if a.cmd == "mission" and a.mission_cmd == "verify-candidate":
        return _lazy_import("product_missions", "verify_mission_candidate")(
            Path(a.binding), Path(a.root), owner=a.owner
        )
    if a.cmd == "mission" and a.mission_cmd == "bind-candidate":
        return _lazy_import("product_missions", "bind_mission_candidate")(
            Path(a.mission),
            Path(a.decision),
            Path(a.root),
            owner=a.owner,
            declaration=_lazy_import("product_missions", "_load_json")(
                Path(a.declaration), "factory.mission.candidate-declaration.v1"
            ),
        )
    if a.cmd == "mission":
        result = _lazy_import("product_missions", "decide_mission")(
            Path(a.mission),
            Path(a.root),
            owner=a.owner,
            decision=a.decision,
            rationale=a.rationale,
            force=a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_38(a):
    if a.cmd == "opinion" and a.opinion_cmd == "init":
        result = _lazy_import("signal_loop", "init_opinion_dock")(
            Path(a.root), a.owner, force=a.force
        )
        return result
    return _UNHANDLED


def _workflow_action_39(a):
    if a.cmd == "opinion" and a.opinion_cmd == "verify":
        result = _lazy_import("signal_loop", "verify_opinion_dock")(Path(a.dock))
        return result
    return _UNHANDLED


def _workflow_action_40(a):
    if a.cmd == "opinion":
        rule = json.loads(Path(a.rule_file).read_text(encoding="utf-8"))
        result = _lazy_import("signal_loop", "correct_opinion_dock")(
            Path(a.dock), a.owner, rule, a.rationale
        )
        return result
    return _UNHANDLED


def _workflow_action_41(a):
    if a.cmd == "signal" and a.signal_cmd == "capture":
        body = (
            a.body
            if a.body is not None
            else Path(a.body_file).read_text(encoding="utf-8")
        )
        result = _lazy_import("signal_loop", "capture_signal")(
            Path(a.root),
            source=a.source,
            title=a.title,
            body=body,
            authorization=a.authorization,
            severity=a.severity,
            external_id=a.external_id,
            url=a.url,
            observed_at=a.observed_at,
            hypotheses=a.hypothesis,
            requirements=a.requirement,
            outcomes=a.outcome,
            acceptance=a.acceptance,
        )
        return result
    return _UNHANDLED


def _workflow_action_42(a):
    if a.cmd == "signal" and a.signal_cmd == "triage":
        result = _lazy_import("signal_loop", "triage_signal")(
            Path(a.signal), Path(a.dock), Path(a.root), force=a.force
        )
        return result
    return _UNHANDLED


def _workflow_action_43(a):
    if a.cmd == "signal" and a.signal_cmd == "decide":
        result = _lazy_import("signal_loop", "decide_triage")(
            Path(a.triage),
            Path(a.root),
            owner=a.owner,
            decision=a.decision,
            rationale=a.rationale,
            override_block=a.override_block,
            force=a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_44(a):
    if a.cmd == "signal" and a.signal_cmd == "feedback":
        result = _lazy_import("signal_loop", "capture_outcome_feedback")(
            Path(a.root),
            mission_id=a.mission_id,
            metric=a.metric,
            observed=a.observed,
            target=a.target,
            evidence_path=Path(a.evidence),
        )
        return result
    return _UNHANDLED


def _workflow_action_45(a):
    if a.cmd == "signal":
        result = _lazy_import("signal_loop", "promote_signal")(
            Path(a.decision), Path(a.root), project=a.project, force=a.force
        )
        return result
    return _UNHANDLED


def _workflow_action_46(a):
    if a.cmd == "learning" and a.learning_cmd == "init":
        milestones = json.loads(Path(a.milestones).read_text(encoding="utf-8"))
        result = _lazy_import("learning_loop", "init_learning_task")(
            Path(a.root),
            a.task_id,
            a.owner,
            a.objective,
            milestones,
            force=a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_47(a):
    if a.cmd == "learning" and a.learning_cmd == "packet":
        result = _lazy_import("learning_loop", "build_fresh_worker_packet")(
            Path(a.task), a.milestone, a.worker, force=a.force
        )
        return result
    return _UNHANDLED


def _workflow_action_48(a):
    if a.cmd == "learning" and a.learning_cmd == "propose":
        instructions = json.loads(Path(a.instructions).read_text(encoding="utf-8"))
        result = _lazy_import("learning_loop", "propose_instruction_candidate")(
            Path(a.task),
            Path(a.root),
            a.milestone,
            a.worker,
            Path(a.outcome),
            instructions,
            forensic_packet_path=Path(a.forensic_packet) if a.forensic_packet else None,
            force=a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_49(a):
    if a.cmd == "learning" and a.learning_cmd == "validate":
        results = json.loads(Path(a.results).read_text(encoding="utf-8"))
        result = _lazy_import("learning_loop", "validate_instruction_candidate")(
            Path(a.candidate),
            Path(a.root),
            a.validator,
            results,
            force=a.force,
            observer_trust_root=(
                Path(a.observer_trust_root) if a.observer_trust_root else None
            ),
        )
        return result
    return _UNHANDLED


def _workflow_action_50(a):
    if a.cmd == "learning" and a.learning_cmd == "experiment":
        space = json.loads(Path(a.space).read_text(encoding="utf-8"))
        result = _lazy_import("learning_loop", "plan_learning_experiment")(
            Path(a.task),
            space,
            variant=a.variant,
            max_resource=a.max_resource,
            grace_period=a.grace_period,
            reduction_factor=a.reduction_factor,
            max_concurrent=a.max_concurrent,
            samples=a.samples,
            force=a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_51(a):
    if a.cmd == "learning":
        if a.restore:
            if not a.task or a.validation:
                raise ValueError(
                    "learning promote --restore requires --task and no validation positional"
                )
            result = _lazy_import("learning_loop", "restore_instruction_promotion")(
                Path(a.task), a.owner, a.restore
            )
        else:
            if not a.validation or a.task:
                raise ValueError(
                    "learning promote requires a validation positional; --task is only used with --restore"
                )
            result = _lazy_import("learning_loop", "promote_instruction_candidate")(
                Path(a.validation), a.owner, force=a.force
            )
        return result
    return _UNHANDLED


def _workflow_action_52(a):
    if a.cmd == "pr":
        result = _lazy_import("product_missions", "draft_pr")(
            Path(a.mission),
            Path(a.root),
            [Path(item) for item in a.evidence],
            a.force,
        )
        return result
    return _UNHANDLED


def _workflow_action_53(a):
    if a.cmd == "outcome" and (a.outcome_cmd == "record"):
        result = _lazy_import("product_missions", "record_outcome")(
            Path(a.mission),
            Path(a.root),
            a.metric,
            a.value,
            a.target,
            a.evidence_class,
            a.source,
            a.notes,
        )
        return result
    return _UNHANDLED


def _workflow_outcome_summary(a):
    if a.cmd != "outcome":
        return _UNHANDLED
    result = _lazy_import("product_missions", "outcome_summary")(
        Path(a.root), a.mission_id
    )
    return result


_WORKFLOW_ACTIONS = {
    "prd": (
        _workflow_action_01,
        _workflow_action_02,
    ),
    "intake": (
        _workflow_action_03,
        _workflow_action_04,
        _workflow_action_05,
        _workflow_action_06,
        _workflow_action_07,
        _workflow_action_08,
        _workflow_action_09,
    ),
    "agent": (_workflow_action_10,),
    "langgraph": (
        _workflow_action_11,
        _workflow_action_12,
        _workflow_action_13,
        _workflow_action_14,
        _workflow_action_15,
        _workflow_action_16,
        _workflow_action_17,
        _workflow_action_18,
    ),
    "provider": (
        _workflow_action_19,
        _workflow_action_20,
        _workflow_action_21,
        _workflow_action_22,
    ),
    "migration": (
        _workflow_action_23,
        _workflow_action_24,
    ),
    "context": (
        _workflow_action_25,
        _workflow_action_26,
    ),
    "product": (
        _workflow_action_27,
        _workflow_action_28,
        _workflow_action_29,
    ),
    "mission": (
        _workflow_action_30,
        _workflow_action_31,
        _workflow_action_32,
        _workflow_action_33,
        _workflow_action_34,
        _workflow_action_35,
        _workflow_action_36,
        _workflow_action_37,
    ),
    "opinion": (
        _workflow_action_38,
        _workflow_action_39,
        _workflow_action_40,
    ),
    "signal": (
        _workflow_action_41,
        _workflow_action_42,
        _workflow_action_43,
        _workflow_action_44,
        _workflow_action_45,
    ),
    "learning": (
        _workflow_action_46,
        _workflow_action_47,
        _workflow_action_48,
        _workflow_action_49,
        _workflow_action_50,
        _workflow_action_51,
    ),
    "pr": (_workflow_action_52,),
    "outcome": (
        _workflow_action_53,
        _workflow_outcome_summary,
    ),
}


def _workflow_result(a):
    for handler in _WORKFLOW_ACTIONS.get(a.cmd, ()):
        result = handler(a)
        if result is not _UNHANDLED:
            return result
    return _UNHANDLED


def _workflow_domain_error(exc):
    message = getattr(exc, "message", str(exc))
    print(
        json.dumps(
            {
                "schema": "factory.workflow_error.v1",
                "status": "failed",
                "code": exc.code,
                "message": message,
                "marker": getattr(exc, "marker", "WORKFLOW_REJECTED"),
                "failure": getattr(
                    exc,
                    "guidance",
                    _lazy_import("failure_guidance", "explain_failure")(
                        exc.code, message
                    ),
                ),
            },
            indent=2,
        ),
        file=sys.stderr,
    )
    return 1


def _workflow_input_error(exc):
    print(
        json.dumps(
            {
                "schema": "factory.workflow_error.v1",
                "status": "failed",
                "code": "E_INPUT",
                "message": str(exc),
                "failure": _lazy_import("failure_guidance", "explain_failure")(
                    "E_INPUT", str(exc)
                ),
            },
            indent=2,
        ),
        file=sys.stderr,
    )
    return 1


def _is_product_verification(a) -> bool:
    return a.cmd == "product" and a.product_cmd == "verify"


def _is_mission_verification(a) -> bool:
    return a.cmd == "mission" and (
        a.mission_cmd in {"verify", "verify-completion", "verify-candidate"}
        or (a.mission_cmd == "proof-delta" and a.mission_delta_cmd == "verify")
    )


def _is_langgraph_verification(a) -> bool:
    return a.cmd == "langgraph" and a.langgraph_cmd in {"verify", "replay-verify"}


def _is_agent_verification(a) -> bool:
    return a.cmd == "agent" and a.agent_cmd in {
        "contract",
        "attestation",
        "route-audit",
        "card-audit",
        "prove",
    }


def _is_intake_verification(a) -> bool:
    return (
        a.cmd == "intake"
        and a.intake_cmd in {"parameters", "params"}
        and a.intake_parameters_cmd == "verify"
    )


def _workflow_verification(a) -> bool:
    if a.cmd == "prd" and a.prd_cmd == "intent":
        return True
    checks = (
        _is_product_verification,
        _is_mission_verification,
        _is_langgraph_verification,
        _is_agent_verification,
        _is_intake_verification,
    )
    return any(check(a) for check in checks) or (
        a.cmd in {"opinion", "provider"} and getattr(a, f"{a.cmd}_cmd") == "verify"
    )


def _workflow_output(a, result):
    if a.cmd == "langgraph" and a.langgraph_cmd == "replay-verify" and a.mermaid:
        print(result["mermaid"])
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    return (
        0
        if not _workflow_verification(a)
        else (0 if result.get("valid", result.get("verdict") == "VERIFIED") else 1)
    )


def run_workflow_family(a):
    """Dispatch workflow commands and normalize domain failures for the CLI."""
    try:
        result = _workflow_result(a)
    except (
        _lazy_import("product_missions", "ProductMissionError"),
        _lazy_import("oracle_firewall", "OracleFirewallError"),
        _lazy_import("intake_parameters", "IntakeParametersError"),
        _lazy_import("signal_loop", "SignalLoopError"),
        _lazy_import("learning_loop", "LearningLoopError"),
        _lazy_import("migration", "MigrationError"),
        _lazy_import("mission_graph", "MissionGraphError"),
        _lazy_import("proof_delta", "ProofDeltaError"),
        _lazy_import("provider_router", "ProviderRouterError"),
        _lazy_import("agent_contract", "AgentContractError"),
        _lazy_import("agentic_control", "AgenticControlError"),
        _lazy_import("langgraph_assurance", "LangGraphAssuranceError"),
        _lazy_import("repair_sandbox", "RepairSandboxError"),
    ) as exc:
        return _workflow_domain_error(exc)
    except (OSError, json.JSONDecodeError) as exc:
        return _workflow_input_error(exc)
    return _workflow_output(a, result)


def run(args: Any) -> int:
    """Dispatch domain commands with lazy imports."""
    if args.cmd == "status":
        return _run_status(args)
    return _run_ontology(args) if args.cmd == "ontology" else _run_mission(args)


# Consolidated from factoryline/domain_ontology.py
SCHEMA = "factory.domain-ontology.v1"
REPORT_SCHEMA = "factory.domain-ontology-report.v1"
_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,95}$")
_RELATIONS = {"depends_on", "forbids", "maps_to", "produces", "requires"}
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


class DomainOntologyError(CodedError):
    pass


def _sha(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


def _read_ontology_value(root: Path, source: Path) -> dict[str, Any]:
    relative = str(source).replace("\\", "/")
    candidate = (root / relative).resolve()
    try:
        candidate.relative_to(root.resolve())
        value = json.loads(candidate.read_text(encoding="utf-8"))
    except (ValueError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DomainOntologyError(
            "E_ONTOLOGY_SCHEMA",
            "ontology must be readable UTF-8 JSON below the workspace",
        ) from exc
    return value


def _valid_concept_identity(item: object, identifiers: set[str]) -> bool:
    if not isinstance(item, dict) or set(item) != {
        "id",
        "definition",
        "owner",
        "invariants",
    }:
        return False
    identifier = item["id"]
    owner = item["owner"]
    return (
        isinstance(identifier, str)
        and _ID.fullmatch(identifier) is not None
        and identifier not in identifiers
        and isinstance(owner, str)
        and _ID.fullmatch(owner) is not None
    )


def _valid_concept_definition(item: dict[str, Any]) -> bool:
    definition = item["definition"]
    return (
        isinstance(definition, str)
        and bool(definition.strip())
        and len(definition) <= 400
    )


def _valid_concept_invariants(item: dict[str, Any]) -> bool:
    invariants = item["invariants"]
    return (
        isinstance(invariants, list)
        and len(invariants) <= 16
        and all(
            isinstance(rule, str) and bool(rule.strip()) and len(rule) <= 240
            for rule in invariants
        )
    )


def _normalize_concept(
    item: object, index: int, identifiers: set[str]
) -> dict[str, Any]:
    if (
        not _valid_concept_identity(item, identifiers)
        or not _valid_concept_definition(item)
        or not _valid_concept_invariants(item)
    ):
        raise DomainOntologyError("E_ONTOLOGY_SCHEMA", f"concepts[{index}] is invalid")
    assert isinstance(item, dict)
    identifiers.add(item["id"])
    return {
        "id": item["id"],
        "definition": item["definition"].strip(),
        "owner": item["owner"],
        "invariants": sorted(item["invariants"]),
    }


def _normalize_relationship(
    item: object, index: int, identifiers: set[str]
) -> dict[str, str]:
    if not isinstance(item, dict) or set(item) != {"subject", "predicate", "object"}:
        raise DomainOntologyError(
            "E_ONTOLOGY_SCHEMA", f"relationships[{index}] is invalid"
        )
    if item["subject"] not in identifiers or item["object"] not in identifiers:
        raise DomainOntologyError(
            "E_ONTOLOGY_SCHEMA", f"relationships[{index}] is invalid"
        )
    if item["predicate"] not in _RELATIONS:
        raise DomainOntologyError(
            "E_ONTOLOGY_SCHEMA", f"relationships[{index}] is invalid"
        )
    return {
        "subject": item["subject"],
        "predicate": item["predicate"],
        "object": item["object"],
    }


def _ontology_parts(value: object) -> tuple[str, list[Any], list[Any]]:
    if (
        not isinstance(value, dict)
        or set(value) != {"schema", "id", "concepts", "relationships"}
        or value.get("schema") != SCHEMA
    ):
        raise DomainOntologyError(
            "E_ONTOLOGY_SCHEMA", f"ontology must use exact {SCHEMA} fields"
        )
    ontology_id = value["id"]
    if not isinstance(ontology_id, str) or not _ID.fullmatch(ontology_id):
        raise DomainOntologyError("E_ONTOLOGY_SCHEMA", "ontology id must be safe")
    concepts = value["concepts"]
    if not isinstance(concepts, list) or not 1 <= len(concepts) <= 128:
        raise DomainOntologyError(
            "E_ONTOLOGY_SCHEMA", "concepts must contain 1-128 entries"
        )
    relationships = value["relationships"]
    if not isinstance(relationships, list) or len(relationships) > 256:
        raise DomainOntologyError(
            "E_ONTOLOGY_SCHEMA", "relationships must contain at most 256 entries"
        )
    return ontology_id, concepts, relationships


def _load(root: Path, source: Path) -> dict[str, Any]:
    ontology_id, concepts, relations = _ontology_parts(
        _read_ontology_value(root, source)
    )
    normalized = []
    identifiers = set()
    for index, item in enumerate(concepts):
        normalized.append(_normalize_concept(item, index, identifiers))
    normalized_relations = []
    for index, item in enumerate(relations):
        normalized_relations.append(_normalize_relationship(item, index, identifiers))
    return {
        "id": ontology_id,
        "concepts": sorted(normalized, key=lambda item: item["id"]),
        "relationships": sorted(
            normalized_relations,
            key=lambda item: (item["subject"], item["predicate"], item["object"]),
        ),
    }


def validate_domain_ontology(
    root: Path, source: Path, referenced_concepts: list[str]
) -> dict[str, Any]:
    """Validate only explicitly human-approved concepts referenced by a workflow."""
    ontology = _load(Path(root).resolve(), source)
    if (
        not referenced_concepts
        or len(referenced_concepts) > 64
        or any(
            not isinstance(item, str) or not _ID.fullmatch(item)
            for item in referenced_concepts
        )
    ):
        raise DomainOntologyError(
            "E_ONTOLOGY_SCHEMA", "referenced concepts must contain 1-64 safe ids"
        )
    known = {item["id"] for item in ontology["concepts"]}
    unknown = sorted(set(referenced_concepts) - known)
    core = {
        "schema": REPORT_SCHEMA,
        "marker": "ONTOLOGY_READY"
        if not unknown
        else "ONTOLOGY_UNKNOWN_CONCEPT_BLOCKED",
        "ontology": {"id": ontology["id"], "sha256": _sha(ontology)},
        "referenced_concepts": sorted(set(referenced_concepts)),
        "unknown_concepts": unknown,
        "authority": dict(AUTHORITY),
        "claim_boundary": "A reviewed vocabulary check only. It does not infer a domain model, change an intent contract, or authorize work.",
    }
    return {**core, "report_sha256": _sha(core)}


def domain_ontology_template() -> dict[str, Any]:
    """Return a secret-free template for a small human-owned domain vocabulary."""
    return {
        "schema": "factory.domain-ontology-template.v1",
        "ontology_schema": SCHEMA,
        "authority": dict(AUTHORITY),
        "claim_boundary": "Template only. A human must define and approve every concept and invariant before it constrains review.",
        "ontology": {
            "schema": SCHEMA,
            "id": "replace-with-domain",
            "concepts": [
                {
                    "id": "entitlement",
                    "definition": "The currently permitted product capability for one subject and tenant.",
                    "owner": "billing",
                    "invariants": [
                        "A revoked entitlement must not allow paid capability access."
                    ],
                },
                {
                    "id": "refund",
                    "definition": "A financial reversal that may require entitlement revocation.",
                    "owner": "billing",
                    "invariants": [
                        "A refund is not itself proof that access was revoked."
                    ],
                },
            ],
            "relationships": [
                {"subject": "refund", "predicate": "requires", "object": "entitlement"}
            ],
        },
    }
