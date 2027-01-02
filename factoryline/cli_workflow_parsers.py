"""Parser registrations for workflow-family commands dispatched by cli_domain."""

from __future__ import annotations

from functools import lru_cache
from importlib import import_module
from typing import Any

from .cli_domain import add_intake_parsers, add_prd_intent_parsers

_ALWAYS_JSON = "accepted for compatibility; output is always JSON"


@lru_cache(maxsize=32)
def _lazy(module: str, symbol: str):
    return getattr(import_module(f".{module}", __package__), symbol)


def _add_product_and_prd(sub: Any) -> None:
    product = sub.add_parser(
        "product",
        help="compile a PRD into a deterministic Product Graph and value slices",
    )
    product_sub = product.add_subparsers(dest="product_cmd", required=True)
    product_compile = product_sub.add_parser(
        "compile", help="compile and gap-check a UTF-8 PRD"
    )
    product_compile.add_argument("prd")
    product_compile.add_argument("--root", default=".")
    product_compile.add_argument("--project")
    product_compile.add_argument(
        "--intake", help="verified source-bound intake confirmation to bind"
    )
    product_compile.add_argument("--force", action="store_true")
    product_compile.add_argument("--json", action="store_true")
    product_verify = product_sub.add_parser(
        "verify", help="verify Product Graph and captured PRD hashes"
    )
    product_verify.add_argument("graph")
    product_verify.add_argument("--json", action="store_true")
    product_slices = product_sub.add_parser(
        "slices", help="compile complete requirement coverage into bounded value slices"
    )
    product_slices.add_argument("graph")
    product_slices.add_argument("--root", default=".")
    product_slices.add_argument("--max-requirements", type=int, default=3)
    product_slices.add_argument("--force", action="store_true")
    product_slices.add_argument("--json", action="store_true")

    prd = sub.add_parser(
        "prd", help="clarify a PRD before optimization and product compilation"
    )
    prd_sub = prd.add_subparsers(dest="prd_cmd", required=True)
    prd_grill = prd_sub.add_parser(
        "grill", help="write a bounded local PRD clarification frontier"
    )
    prd_grill.add_argument("prd")
    prd_grill.add_argument("--root", default=".")
    prd_grill.add_argument("--mode", default="quick", choices=("quick", "deep"))
    prd_grill.add_argument("--project")
    prd_grill.add_argument("--out")
    prd_grill.add_argument("--confirm", action="store_true")
    prd_grill.add_argument("--force", action="store_true")
    prd_grill.add_argument("--json", action="store_true")
    add_prd_intent_parsers(prd_sub)
    prd_verify = prd_sub.add_parser(
        "verify", help="verify a source-bound PRD Grill receipt"
    )
    prd_verify.add_argument("receipt")
    prd_verify.add_argument("--json", action="store_true")

    add_intake_parsers(sub, _ALWAYS_JSON)


def _add_mission(sub: Any) -> None:
    mission = sub.add_parser(
        "mission", help="create or verify a supervised, passport-bound value mission"
    )
    mission_sub = mission.add_subparsers(dest="mission_cmd", required=True)
    mission_create = mission_sub.add_parser(
        "create", help="bind one value slice to a bounded mission"
    )
    mission_create.add_argument("slices")
    mission_create.add_argument("slice_id")
    mission_create.add_argument("--root", default=".")
    mission_create.add_argument("--owner", required=True)
    mission_create.add_argument(
        "--executor",
        default="manual",
        choices=sorted(_lazy("product_missions", "EXECUTORS")),
    )
    mission_create.add_argument("--max-iterations", type=int)
    mission_create.add_argument("--max-wall-seconds", type=int)
    mission_create.add_argument("--max-tokens", type=int)
    mission_create.add_argument("--max-cost-usd", type=float)
    mission_create.add_argument(
        "--readiness", help="verified migration readiness receipt to bind"
    )
    mission_create.add_argument(
        "--require-intake",
        action="store_true",
        help="require a verified intake confirmation bound to the Product Graph",
    )
    mission_create.add_argument("--force", action="store_true")
    mission_create.add_argument("--json", action="store_true")
    mission_verify = mission_sub.add_parser(
        "verify", help="verify mission, source, budget, and Loop Passport bindings"
    )
    mission_verify.add_argument("mission")
    mission_verify.add_argument("--json", action="store_true")
    mission_close = mission_sub.add_parser(
        "close", help="close only after independent exact-criteria verification"
    )
    mission_close.add_argument("mission")
    mission_close.add_argument("validation")
    mission_close.add_argument("--root", default=".")
    mission_close.add_argument("--force", action="store_true")
    mission_close.add_argument("--json", action="store_true")
    mission_completion = mission_sub.add_parser(
        "verify-completion", help="verify mission, validator, and evidence hashes"
    )
    mission_completion.add_argument("completion")
    mission_completion.add_argument("--json", action="store_true")
    mission_decide = mission_sub.add_parser(
        "decide", help="approve, defer, or reject bounded mission execution"
    )
    mission_decide.add_argument("mission")
    mission_decide.add_argument("--root", default=".")
    mission_decide.add_argument("--owner", required=True)
    mission_decide.add_argument(
        "--decision",
        required=True,
        choices=sorted(_lazy("product_missions", "MISSION_DECISIONS")),
    )
    mission_decide.add_argument("--rationale", required=True)
    mission_decide.add_argument("--force", action="store_true")
    mission_decide.add_argument("--json", action="store_true")
    mission_bind = mission_sub.add_parser(
        "bind-candidate",
        help="bind approved mission scope to a clean Git workspace without execution",
    )
    mission_bind.add_argument("mission")
    mission_bind.add_argument("decision")
    mission_bind.add_argument("declaration", help="explicit candidate declaration JSON")
    mission_bind.add_argument("--root", default=".")
    mission_bind.add_argument("--owner", required=True)
    mission_bind.add_argument("--json", action="store_true")
    mission_bound = mission_sub.add_parser(
        "verify-candidate",
        help="recheck candidate approval, Git state and source hashes without execution",
    )
    mission_bound.add_argument("binding")
    mission_bound.add_argument("--root", default=".")
    mission_bound.add_argument("--owner", required=True)
    mission_bound.add_argument("--json", action="store_true")
    mission_repair = mission_sub.add_parser(
        "execute-repair",
        help="execute an approved repair against a bound mission candidate",
    )
    mission_repair.add_argument("binding")
    mission_repair.add_argument("repair_approval")
    mission_repair.add_argument("--root", default=".")
    mission_repair.add_argument("--owner", required=True)
    mission_repair.add_argument("--json", action="store_true")
    mission_delta = mission_sub.add_parser(
        "proof-delta", help="bind new evidence before a supervised mission retry"
    )
    mission_delta_sub = mission_delta.add_subparsers(
        dest="mission_delta_cmd", required=True
    )
    mission_delta_create = mission_delta_sub.add_parser(
        "create",
        help="write one hash-bound retry admission or no-progress halt receipt",
    )
    mission_delta_create.add_argument("mission")
    mission_delta_create.add_argument("--root", default=".")
    mission_delta_create.add_argument("--prior-candidate", required=True)
    mission_delta_create.add_argument("--repair-candidate", required=True)
    mission_delta_create.add_argument("--failure", required=True)
    mission_delta_create.add_argument("--criterion", required=True)
    mission_delta_create.add_argument("--out", required=True)
    mission_delta_create.add_argument("--json", action="store_true")
    mission_delta_verify = mission_delta_sub.add_parser(
        "verify",
        help="verify one Proof-Delta receipt without admitting or running work",
    )
    mission_delta_verify.add_argument("receipt")
    mission_delta_verify.add_argument("--root", default=".")
    mission_delta_verify.add_argument("--json", action="store_true")
    mission_delta_status = mission_delta_sub.add_parser(
        "status", help="read the newest local Proof-Delta receipt"
    )
    mission_delta_status.add_argument("--root", default=".")
    mission_delta_status.add_argument("--mission-id")
    mission_delta_status.add_argument("--json", action="store_true")


def _add_langgraph_and_provider(sub: Any) -> None:
    langgraph = sub.add_parser(
        "langgraph", help="operate receipt-governed durable mission graphs"
    )
    langgraph_sub = langgraph.add_subparsers(dest="langgraph_cmd", required=True)
    langgraph_doctor_parser = langgraph_sub.add_parser(
        "doctor", help="check optional LangGraph and SQLite checkpoint support"
    )
    langgraph_doctor_parser.add_argument("--json", action="store_true")
    for command, help_text in (
        ("init", "initialize or reopen a durable mission graph"),
        ("status", "show state, milestones, budget, and allowed events"),
        ("history", "show the verified ordered transition chain"),
        ("verify", "verify mission, event-chain, and receipt bindings"),
        ("export", "write a Mermaid mission graph with current state"),
    ):
        parser = langgraph_sub.add_parser(command, help=help_text)
        parser.add_argument("mission")
        parser.add_argument("--root", default=".")
        parser.add_argument("--json", action="store_true")
        if command == "history":
            parser.add_argument("--factory-job", action="store_true")
            parser.add_argument("--after", type=int, default=0)
    langgraph_event = langgraph_sub.add_parser(
        "event", help="append one guarded, idempotent mission event"
    )
    langgraph_event.add_argument("mission")
    langgraph_event.add_argument("--root", default=".")
    langgraph_event.add_argument("--event", required=True)
    langgraph_event.add_argument("--actor", required=True)
    langgraph_event.add_argument(
        "--role", required=True, choices=["owner", "worker", "validator", "operator"]
    )
    langgraph_event.add_argument("--idempotency-key", required=True)
    langgraph_event.add_argument("--receipt", required=True)
    langgraph_event.add_argument("--payload", help="path to a secret-free JSON object")
    langgraph_event.add_argument("--json", action="store_true")
    langgraph_replay = langgraph_sub.add_parser(
        "replay-verify",
        help="compare recorded reference and resumed transitions without invoking a graph",
    )
    langgraph_replay.add_argument("--root", default=".")
    langgraph_replay.add_argument(
        "--reference",
        required=True,
        help="workspace-relative sealed reference lineage JSON",
    )
    langgraph_replay.add_argument(
        "--resumed",
        required=True,
        help="workspace-relative sealed resumed lineage JSON",
    )
    langgraph_replay.add_argument(
        "--out", help="optional workspace-relative assurance receipt JSON"
    )
    langgraph_replay.add_argument(
        "--mermaid",
        action="store_true",
        help="print only the parity or incident Mermaid map",
    )
    langgraph_replay.add_argument("--json", action="store_true")

    provider = sub.add_parser(
        "provider",
        help="configure secret-free BYOK references and deterministic routing rails",
    )
    provider_sub = provider.add_subparsers(dest="provider_cmd", required=True)
    provider_init = provider_sub.add_parser(
        "init", help="write a provider policy from a secret-free JSON config"
    )
    provider_init.add_argument("config")
    provider_init.add_argument("--root", default=".")
    provider_init.add_argument("--force", action="store_true")
    provider_init.add_argument("--json", action="store_true")
    provider_verify = provider_sub.add_parser(
        "verify", help="verify provider policy schema, rails, and hash"
    )
    provider_verify.add_argument("policy")
    provider_verify.add_argument("--json", action="store_true")
    provider_doctor_parser = provider_sub.add_parser(
        "doctor", help="show credential-reference presence without key values"
    )
    provider_doctor_parser.add_argument("policy")
    provider_doctor_parser.add_argument("--json", action="store_true")
    provider_route = provider_sub.add_parser(
        "route", help="select a provider/model under mission and IDE rails"
    )
    provider_route.add_argument("policy")
    provider_route.add_argument("mission")
    provider_route.add_argument("--root", default=".")
    provider_route.add_argument(
        "--ide",
        required=True,
        choices=sorted(_lazy("provider_router", "SUPPORTED_IDES")),
    )
    provider_route.add_argument(
        "--risk", required=True, choices=["low", "medium", "high"]
    )
    provider_route.add_argument("--preferred-provider")
    provider_route.add_argument("--preferred-model")
    provider_route.add_argument("--cache-provider")
    provider_route.add_argument("--cache-model")
    provider_route.add_argument("--projected-tokens", type=int, default=0)
    provider_route.add_argument("--projected-cost-usd", type=float)
    provider_route.add_argument("--latency-budget-ms", type=int, default=5000)
    provider_route.add_argument("--required-capability", action="append", default=[])
    provider_route.add_argument(
        "--privacy-class",
        choices=["standard", "restricted", "local_only"],
        default="standard",
    )
    provider_route.add_argument(
        "--output-contract", choices=["text", "json", "jsonl"], default="json"
    )
    provider_route.add_argument("--json", action="store_true")


def _add_migration_context_opinion(sub: Any) -> None:
    migration = sub.add_parser(
        "migration", help="prove agent readiness before a large migration mission"
    )
    migration_sub = migration.add_subparsers(dest="migration_cmd", required=True)
    migration_assess = migration_sub.add_parser(
        "assess", help="separate registered checks from executable readiness proof"
    )
    migration_assess.add_argument("manifest")
    migration_assess.add_argument("--root", default=".")
    migration_assess.add_argument("--force", action="store_true")
    migration_assess.add_argument("--json", action="store_true")
    migration_verify = migration_sub.add_parser(
        "verify", help="verify readiness and bound evidence hashes"
    )
    migration_verify.add_argument("receipt")
    migration_verify.add_argument("--json", action="store_true")

    context = sub.add_parser(
        "context", help="build compact tracked-fact AutoWiki and Lore artifacts"
    )
    context_sub = context.add_subparsers(dest="context_cmd", required=True)
    context_build = context_sub.add_parser(
        "build", help="generate AutoWiki and Lore from Git-tracked facts"
    )
    context_build.add_argument("--root", default=".")
    context_build.add_argument("--force", action="store_true")
    context_build.add_argument("--json", action="store_true")
    context_verify = context_sub.add_parser(
        "verify", help="verify AutoWiki and Lore hashes"
    )
    context_verify.add_argument("receipt")
    context_verify.add_argument("--json", action="store_true")

    _lazy("cli_governance", "add_grill_parser")(sub)

    opinion = sub.add_parser(
        "opinion", help="maintain the owner-controlled architecture Opinion Dock"
    )
    opinion_sub = opinion.add_subparsers(dest="opinion_cmd", required=True)
    opinion_init = opinion_sub.add_parser(
        "init", help="create a compact default Opinion Dock"
    )
    opinion_init.add_argument("--root", default=".")
    opinion_init.add_argument("--owner", required=True)
    opinion_init.add_argument("--force", action="store_true")
    opinion_init.add_argument("--json", action="store_true")
    opinion_verify = opinion_sub.add_parser(
        "verify", help="verify the dock hash and 2,000-line budget"
    )
    opinion_verify.add_argument("dock")
    opinion_verify.add_argument("--json", action="store_true")
    opinion_correct = opinion_sub.add_parser(
        "correct", help="append one owner-authored, hash-linked rule correction"
    )
    opinion_correct.add_argument("dock")
    opinion_correct.add_argument("--owner", required=True)
    opinion_correct.add_argument("--rule-file", required=True)
    opinion_correct.add_argument("--rationale", required=True)
    opinion_correct.add_argument("--json", action="store_true")


def _add_signal_and_learning(sub: Any) -> None:
    signal = sub.add_parser(
        "signal", help="capture and govern untrusted environmental signals locally"
    )
    signal_sub = signal.add_subparsers(dest="signal_cmd", required=True)
    signal_capture = signal_sub.add_parser(
        "capture",
        help="normalize one owner-supplied signal without polling or execution",
    )
    signal_capture.add_argument("--root", default=".")
    signal_capture.add_argument(
        "--source",
        required=True,
        choices=sorted(_lazy("signal_loop", "SOURCES")),
    )
    signal_capture.add_argument("--title", required=True)
    signal_capture_body = signal_capture.add_mutually_exclusive_group(required=True)
    signal_capture_body.add_argument("--body")
    signal_capture_body.add_argument("--body-file")
    signal_capture.add_argument(
        "--authorization",
        required=True,
        choices=sorted(_lazy("signal_loop", "AUTHORIZATIONS")),
    )
    signal_capture.add_argument("--severity", type=int, default=3)
    signal_capture.add_argument("--external-id")
    signal_capture.add_argument("--url")
    signal_capture.add_argument("--observed-at")
    signal_capture.add_argument("--hypothesis", action="append", default=[])
    signal_capture.add_argument("--requirement", action="append", default=[])
    signal_capture.add_argument("--outcome", action="append", default=[])
    signal_capture.add_argument("--acceptance", action="append", default=[])
    signal_capture.add_argument("--json", action="store_true")
    signal_triage = signal_sub.add_parser(
        "triage", help="score a signal against explicit Opinion Dock rules"
    )
    signal_triage.add_argument("signal")
    signal_triage.add_argument("dock")
    signal_triage.add_argument("--root", default=".")
    signal_triage.add_argument("--force", action="store_true")
    signal_triage.add_argument("--json", action="store_true")
    signal_decide = signal_sub.add_parser(
        "decide", help="record the Product Owner decision for one triage receipt"
    )
    signal_decide.add_argument("triage")
    signal_decide.add_argument("--root", default=".")
    signal_decide.add_argument("--owner", required=True)
    signal_decide.add_argument(
        "--decision",
        required=True,
        choices=sorted(_lazy("signal_loop", "DECISIONS")),
    )
    signal_decide.add_argument("--rationale", required=True)
    signal_decide.add_argument("--override-block", action="store_true")
    signal_decide.add_argument("--force", action="store_true")
    signal_decide.add_argument("--json", action="store_true")
    signal_promote = signal_sub.add_parser(
        "promote",
        help="promote an approved signal to a Product Graph or needs-input draft",
    )
    signal_promote.add_argument("decision")
    signal_promote.add_argument("--root", default=".")
    signal_promote.add_argument("--project")
    signal_promote.add_argument("--force", action="store_true")
    signal_promote.add_argument("--json", action="store_true")
    signal_feedback = signal_sub.add_parser(
        "feedback",
        help="turn measured outcome evidence into a new local telemetry signal",
    )
    signal_feedback.add_argument("--root", default=".")
    signal_feedback.add_argument("--mission-id", required=True)
    signal_feedback.add_argument("--metric", required=True)
    signal_feedback.add_argument("--observed", type=float, required=True)
    signal_feedback.add_argument("--target", type=float, required=True)
    signal_feedback.add_argument("--evidence", required=True)
    signal_feedback.add_argument("--json", action="store_true")

    learning = sub.add_parser(
        "learning",
        help="refine task-specific worker instructions through independent proof",
    )
    learning_sub = learning.add_subparsers(dest="learning_cmd", required=True)
    learning_init = learning_sub.add_parser(
        "init", help="bind a task objective and ordered milestone gates"
    )
    learning_init.add_argument("task_id")
    learning_init.add_argument("--root", default=".")
    learning_init.add_argument("--owner", required=True)
    learning_init.add_argument("--objective", required=True)
    learning_init.add_argument(
        "--milestones", required=True, help="JSON file containing milestone objects"
    )
    learning_init.add_argument("--force", action="store_true")
    learning_init.add_argument("--json", action="store_true")
    learning_packet = learning_sub.add_parser(
        "packet", help="create a fresh worker context from promoted instructions only"
    )
    learning_packet.add_argument("task")
    learning_packet.add_argument("--milestone", required=True)
    learning_packet.add_argument("--worker", required=True)
    learning_packet.add_argument("--force", action="store_true")
    learning_packet.add_argument("--json", action="store_true")
    learning_propose = learning_sub.add_parser(
        "propose", help="bind an outcome to an untrusted instruction candidate"
    )
    learning_propose.add_argument("task")
    learning_propose.add_argument("--root", default=".")
    learning_propose.add_argument("--milestone", required=True)
    learning_propose.add_argument("--worker", required=True)
    learning_propose.add_argument("--outcome", required=True)
    learning_propose.add_argument(
        "--instructions",
        required=True,
        help="JSON file containing a dimensioned instruction-edit array",
    )
    learning_propose.add_argument(
        "--forensic-packet",
        help="optional sealed factory.forensic-rejection.v1 packet; enables replay and specialty-review gates",
    )
    learning_propose.add_argument("--force", action="store_true")
    learning_propose.add_argument("--json", action="store_true")
    learning_validate = learning_sub.add_parser(
        "validate", help="independently validate every milestone criterion"
    )
    learning_validate.add_argument("candidate")
    learning_validate.add_argument("--root", default=".")
    learning_validate.add_argument("--validator", required=True)
    learning_validate.add_argument(
        "--observer-trust-root",
        help="administered DSSE trust-root JSON outside the candidate workspace; required for forensic candidates",
    )
    learning_validate.add_argument(
        "--results",
        required=True,
        help="JSON file containing criterion results and evidence",
    )
    learning_validate.add_argument("--force", action="store_true")
    learning_validate.add_argument("--json", action="store_true")
    learning_promote = learning_sub.add_parser(
        "promote",
        help="activate a validated instruction candidate under owner authority",
    )
    learning_promote.add_argument("validation", nargs="?")
    learning_promote.add_argument(
        "--restore",
        metavar="PROMOTION_SHA256",
        help="restore a prior immutable promotion by its SHA-256",
    )
    learning_promote.add_argument(
        "--task",
        help="learning task JSON path (required with --restore)",
    )
    learning_promote.add_argument("--owner", required=True)
    learning_promote.add_argument("--force", action="store_true")
    learning_promote.add_argument("--json", action="store_true")
    learning_experiment = learning_sub.add_parser(
        "experiment",
        help="write a bounded correctness-first ASHA, Hyperband, or BOHB plan",
    )
    learning_experiment.add_argument("task")
    learning_experiment.add_argument(
        "--space", required=True, help="JSON d1-d6 search-space mapping"
    )
    learning_experiment.add_argument(
        "--variant", choices=["asha", "hyperband", "bohb"], default="asha"
    )
    learning_experiment.add_argument("--max-resource", type=int, default=50)
    learning_experiment.add_argument("--grace-period", type=int, default=5)
    learning_experiment.add_argument("--reduction-factor", type=int, default=3)
    learning_experiment.add_argument("--max-concurrent", type=int, default=4)
    learning_experiment.add_argument("--samples", type=int, default=20)
    learning_experiment.add_argument("--force", action="store_true")
    learning_experiment.add_argument("--json", action="store_true")


def _add_pr_and_outcome(sub: Any) -> None:
    pr = sub.add_parser(
        "pr", help="prepare local reviewer artifacts without merge authority"
    )
    pr_sub = pr.add_subparsers(dest="pr_cmd", required=True)
    pr_draft = pr_sub.add_parser(
        "draft", help="write an evidence-linked PR draft packet"
    )
    pr_draft.add_argument("mission")
    pr_draft.add_argument("--root", default=".")
    pr_draft.add_argument("--evidence", action="append", default=[])
    pr_draft.add_argument("--force", action="store_true")
    pr_draft.add_argument("--json", action="store_true")

    outcome = sub.add_parser(
        "outcome", help="record and summarize hash-linked product outcome evidence"
    )
    outcome_sub = outcome.add_subparsers(dest="outcome_cmd", required=True)
    outcome_record = outcome_sub.add_parser(
        "record", help="append one classified outcome observation"
    )
    outcome_record.add_argument("mission")
    outcome_record.add_argument("--root", default=".")
    outcome_record.add_argument("--metric", required=True)
    outcome_record.add_argument("--value", type=float)
    outcome_record.add_argument("--target", type=float)
    outcome_record.add_argument(
        "--evidence-class",
        required=True,
        choices=sorted(_lazy("product_missions", "EVIDENCE_CLASSES")),
    )
    outcome_record.add_argument("--source")
    outcome_record.add_argument("--notes", default="")
    outcome_record.add_argument("--json", action="store_true")
    outcome_summary_parser = outcome_sub.add_parser(
        "summary", help="verify and summarize local outcome chains"
    )
    outcome_summary_parser.add_argument("--root", default=".")
    outcome_summary_parser.add_argument("--mission-id")
    outcome_summary_parser.add_argument(
        "--json", action="store_true", help=_ALWAYS_JSON
    )


def add_parser(sub: Any) -> None:
    """Register all workflow-family parsers handled by cli_domain."""
    _add_product_and_prd(sub)
    _add_mission(sub)
    _add_langgraph_and_provider(sub)
    _add_migration_context_opinion(sub)
    _add_signal_and_learning(sub)
    _add_pr_and_outcome(sub)
