"""CLI parsers and handlers for atomic, agent-bridge, guide, agui, metrics, savings, overhead, and update-check."""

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


def add_front_parsers(sub: Any) -> None:
    """Register `agui` and `guide`."""
    agui = sub.add_parser(
        "agui", help="emit controlled, deterministic AGUI-style review events"
    )
    agui_sub = agui.add_subparsers(required=True, dest="agui_cmd")
    agui_review = agui_sub.add_parser(
        "review-events",
        help="map local First Lap status to review cards for Mission Control or an IDE",
    )
    agui_review.add_argument("--root", default=".")
    agui_review.add_argument("--run-id", default="local-review")
    agui_review.add_argument("--surface", default="mission_control")
    agui_review.add_argument("--json", action="store_true")

    guide = sub.add_parser(
        "guide", help="choose one plain-language path before opening advanced controls"
    )
    guide.add_argument("--journey", help="one of: solo, team, enterprise")
    guide.add_argument("--json", action="store_true")


def add_metrics_parsers(sub: Any) -> None:
    """Register `metrics`, `savings`, and `update-check`."""
    s = sub.add_parser("metrics", help="export privacy-safe Assembly run metrics")
    s.add_argument("--root", default=".")
    s.add_argument("--out")
    s.add_argument("--json", action="store_true")

    _lazy("savings", "register_savings_cli")(sub)

    s = sub.add_parser(
        "update-check",
        help="ask PyPI for a newer release; installs nothing (update reads a local manifest)",
    )
    s.add_argument("--root", default=".")
    s.add_argument("--force", action="store_true", help="ignore the 24h cache")
    s.add_argument("--json", action="store_true")


def add_overhead_parser(sub: Any) -> None:
    """Register `overhead`."""
    s = sub.add_parser("overhead", help="show measured wall-clock overhead per gate")
    s.add_argument("--root", default=".")
    s.add_argument("--json", action="store_true")


def add_bridge_parsers(sub: Any) -> None:
    """Register `atomic` and `agent-bridge`."""
    atomic = sub.add_parser(
        "atomic",
        help="bind a hash-only Atomic workflow export to a sealed Oracle Contract without executing Atomic",
    )
    atomic_sub = atomic.add_subparsers(required=True, dest="atomic_cmd")
    atomic_import = atomic_sub.add_parser(
        "import", help="validate and store one immutable local Atomic mechanics receipt"
    )
    atomic_import.add_argument("--root", default=".")
    atomic_import.add_argument(
        "--envelope",
        required=True,
        help="workspace-relative factory.atomic-run-envelope.v1 JSON",
    )
    atomic_import.add_argument(
        "--out", help="workspace-relative immutable receipt path"
    )
    atomic_import.add_argument("--json", action="store_true")
    atomic_verify = atomic_sub.add_parser(
        "verify",
        help="verify one imported Atomic mechanics receipt and its current Oracle binding",
    )
    atomic_verify.add_argument("receipt")
    atomic_verify.add_argument("--root", default=".")
    atomic_verify.add_argument("--json", action="store_true")
    atomic_status = atomic_sub.add_parser(
        "status",
        help="read bounded imported Atomic mechanics facts without changing a receipt",
    )
    atomic_status.add_argument("--root", default=".")
    atomic_status.add_argument("--json", action="store_true")
    atomic_template = atomic_sub.add_parser(
        "template",
        help="render a secret-free Atomic handoff template without starting Atomic or writing a configuration",
    )
    atomic_template.add_argument("--json", action="store_true")

    agent_bridge = sub.add_parser(
        "agent-bridge",
        help="bind a hash-only Eve, Junie, Grok Build, or generic agent export to a sealed Oracle Contract without contacting a provider",
    )
    agent_bridge_sub = agent_bridge.add_subparsers(
        required=True, dest="agent_bridge_cmd"
    )
    agent_bridge_import = agent_bridge_sub.add_parser(
        "import",
        help="validate and store one immutable provider-neutral agent proof receipt",
    )
    agent_bridge_import.add_argument("--root", default=".")
    agent_bridge_import.add_argument(
        "--envelope",
        required=True,
        help="workspace-relative factory.agent-proof-envelope.v1 JSON",
    )
    agent_bridge_import.add_argument(
        "--out", help="workspace-relative immutable receipt path"
    )
    agent_bridge_import.add_argument("--json", action="store_true")
    agent_bridge_verify = agent_bridge_sub.add_parser(
        "verify",
        help="verify one imported agent proof receipt and current Oracle binding",
    )
    agent_bridge_verify.add_argument("receipt")
    agent_bridge_verify.add_argument("--root", default=".")
    agent_bridge_verify.add_argument("--json", action="store_true")
    agent_bridge_status = agent_bridge_sub.add_parser(
        "status",
        help="read bounded provider-bridge facts without contacting a provider",
    )
    agent_bridge_status.add_argument("--root", default=".")
    agent_bridge_status.add_argument("--json", action="store_true")
    agent_bridge_template = agent_bridge_sub.add_parser(
        "template",
        help="render a secret-free provider envelope template without writing a provider configuration",
    )
    agent_bridge_template.add_argument(
        "--provider",
        required=True,
        choices=[
            "eve",
            "junie",
            "grok_build",
            "coderabbit",
            "devin",
            "blitzy",
            "mastra",
            "generic",
        ],
    )
    agent_bridge_template.add_argument("--json", action="store_true")
    agent_bridge_mission = agent_bridge_sub.add_parser(
        "mission",
        help="render the sealed original intent for a worker and human reviewer without contacting a provider",
    )
    agent_bridge_mission.add_argument("--root", default=".")
    agent_bridge_mission.add_argument(
        "--contract",
        required=True,
        help="workspace-relative current sealed Oracle Contract",
    )
    agent_bridge_mission.add_argument("--json", action="store_true")


def _atomic_exit_code(result: dict) -> int:
    valid = result.get("ok", True) and int(result.get("invalid_count", 0)) == 0
    return 0 if valid else 1


def _run_atomic(a, p) -> int:
    root = Path(getattr(a, "root", ".")).resolve()
    try:
        if a.atomic_cmd == "import":
            result = _lazy("atomic_proof_adapter", "import_atomic_run")(
                root, Path(a.envelope), Path(a.out) if a.out else None
            )
        elif a.atomic_cmd == "verify":
            result = _lazy("atomic_proof_adapter", "verify_atomic_receipt")(
                root, Path(a.receipt)
            )
        elif a.atomic_cmd == "template":
            result = _lazy("atomic_proof_adapter", "atomic_envelope_template")()
        else:
            result = _lazy("atomic_proof_adapter", "atomic_proof_projection")(root)
        code = _atomic_exit_code(result)
    except (
        _lazy("atomic_proof_adapter", "AtomicProofAdapterError"),
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.atomic-proof-adapter.error.v1",
            "marker": "ATOMIC_INPUT_REJECTED",
            "code": getattr(exc, "code", "E_ATOMIC_ENVELOPE_SCHEMA"),
            "message": str(exc),
        }
        code = 2
    if a.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            json.dumps(result, indent=2, sort_keys=True),
            file=sys.stderr if code else sys.stdout,
        )
    return code


def _run_agent_bridge(a, p) -> int:
    root = Path(getattr(a, "root", ".")).resolve()
    try:
        if a.agent_bridge_cmd == "import":
            result = _lazy("agent_proof_bridge", "import_agent_proof")(
                root, Path(a.envelope), Path(a.out) if a.out else None
            )
        elif a.agent_bridge_cmd == "verify":
            result = _lazy("agent_proof_bridge", "verify_agent_proof")(
                root, Path(a.receipt)
            )
        elif a.agent_bridge_cmd == "template":
            result = _lazy("agent_proof_bridge", "provider_template")(a.provider)
        elif a.agent_bridge_cmd == "mission":
            result = _lazy("agent_proof_bridge", "agent_handoff_brief")(
                root, Path(a.contract)
            )
        else:
            result = _lazy("agent_proof_bridge", "agent_proof_projection")(root)
        code = _atomic_exit_code(result)
    except (
        _lazy("agent_proof_bridge", "AgentProofBridgeError"),
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.agent-proof-bridge.error.v1",
            "marker": "AGENT_PROOF_INPUT_REJECTED",
            "code": getattr(exc, "code", "E_AGENT_BRIDGE_SCHEMA"),
            "message": str(exc),
        }
        code = 2
    print(
        json.dumps(result, indent=2, sort_keys=True),
        file=sys.stderr if code else sys.stdout,
    )
    return code


def _run_guide(a, p) -> int:
    try:
        result = _lazy("ide_playbook", "adoption_guide")(a.journey)
    except _lazy("ide_playbook", "AdoptionGuideError") as exc:
        error = {
            "schema": "factory.adoption-guide.error.v1",
            "code": exc.code,
            "message": str(exc),
            "supported": ["solo", "team", "enterprise"],
            "actions_executed": False,
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if a.json
            else f"guide failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if a.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("Code Factory guide")
        print("=" * 44)
        if a.journey is None:
            print("Recommended: solo")
        for item in result["journeys"]:
            primary = "  [start here]" if item["primary"] else ""
            print(f"\n{item['label']}{primary}")
            print(f"Question : {item['question']}")
            print(f"Start    : {item['first_command']}")
            print(f"Evidence : {item['expected_local_evidence']}")
            print(f"Next     : {item['next_safe_action']}")
            print(f"Control  : {item['authority_boundary']}")
        print(
            "\nAdvanced modules stay hidden until their trigger applies. No action was executed."
        )
    return 0


def _run_agui(a, p) -> int:
    workspace = Path(a.root).resolve()
    try:
        status = _lazy("first_lap", "first_lap_status")(workspace)
        result = {
            "schema": "factory.agui.events.v1",
            "marker": "AGUI_REVIEW_EVENTS_READY",
            "events": _lazy("agui", "build_review_events")(
                status, run_id=a.run_id, surface=a.surface
            ),
            "scope": "Controlled/declarative review events only; no agent, execution, approval, provider, credential, or transport action ran.",
        }
        code = 0
    except (
        _lazy("first_lap", "FirstLapError"),
        _lazy("agui", "AguiError"),
        OSError,
        TypeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.agui.error.v1",
            "marker": "AGUI_REVIEW_EVENTS_BLOCKED",
            "code": getattr(exc, "code", "E_AGUI_INPUT"),
            "message": str(exc),
            "authority": "none",
        }
        code = 2
    if a.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif code == 0:
        print(f"AGUI review events: {len(result['events'])} controlled events")
        print(
            "authority: read-only review cards and human interrupts; no execution or release authority"
        )
    else:
        print(json.dumps(result, indent=2, sort_keys=True), file=sys.stderr)
    return code


def _run_metrics(a, p) -> int:
    payload = _lazy("run_metrics", "public_metrics_snapshot")(
        Path(a.root), Path(a.out) if a.out else None
    )
    if a.json or not a.out:
        print(json.dumps(payload, indent=2))
    else:
        print(f"public Assembly metrics written to {Path(a.out).resolve()}")
    return 0


def _run_update_check(a, p) -> int:
    result = _lazy("update_check", "check_for_update")(Path(a.root), force=a.force)
    print(
        json.dumps(result, indent=2, sort_keys=True)
        if a.json
        else _lazy("update_check", "render")(result)
    )
    return 0


def _run_savings(a, p) -> int:
    if a.savings_cmd == "record":
        baseline = {
            "elapsed_ms": a.baseline_elapsed_ms,
            "tokens": a.baseline_tokens,
            "cost_usd": a.baseline_cost_usd,
        }
        factory_obs = {
            "elapsed_ms": a.factory_elapsed_ms,
            "tokens": a.factory_tokens,
            "cost_usd": a.factory_cost_usd,
        }
        try:
            payload = _lazy("savings", "record_savings_pair")(
                Path(a.root),
                a.pair_id,
                baseline,
                factory_obs,
                equivalent_outcome=a.equivalent_outcome,
                evidence=Path(a.evidence) if a.evidence else None,
                replace=a.replace,
                baseline_usage=a.baseline_usage_json,
                factory_usage=a.factory_usage_json,
            )
        except (_lazy("savings", "SavingsError"), OSError) as exc:
            code = getattr(exc, "code", "SAVINGS_INPUT_INVALID")
            print(
                json.dumps({"code": code, "message": str(exc)}, indent=2)
                if a.json
                else f"savings failed: {code}: {exc}",
                file=sys.stderr,
            )
            return 2
        _lazy("savings", "_print_savings_record")(a, payload)
        return 0
    if a.savings_cmd == "report":
        root = Path(a.root)
        payload = _lazy("savings", "public_savings_report")(root)
        if a.out:
            _lazy("savings", "export_public_savings_report")(root, Path(a.out))
        if a.json or not a.out:
            print(json.dumps(payload, indent=2))
        else:
            print(f"public savings report written to {Path(a.out).resolve()}")
        return 0
    p.error("savings requires record or report")
    return 2


def _run_overhead(a, p) -> int:
    payload = _lazy("meter", "overhead")(Path(a.root))
    if a.json:
        print(json.dumps(payload, indent=2))
    else:
        print("factory gate overhead (measured local wall time)")
        for item in payload["gates"]:
            print(
                f"{item['module']}:{item['stage']} avg={item['avg_wall_ms']}ms runs={item['runs']} failed={item['failed_runs']}"
            )
    return 0


_ROUTES = {
    "atomic": _run_atomic,
    "agent-bridge": _run_agent_bridge,
    "guide": _run_guide,
    "agui": _run_agui,
    "metrics": _run_metrics,
    "update-check": _run_update_check,
    "savings": _run_savings,
    "overhead": _run_overhead,
}


def run(a: Any, p: Any = None):
    """Dispatch bridge, guide, AGUI, metrics, update-check, savings, and overhead commands."""
    handler = _ROUTES.get(a.cmd)
    return handler(a, p) if handler is not None else _UNHANDLED
