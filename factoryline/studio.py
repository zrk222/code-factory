"""Loopback-only local browser surface for the Factoryline target compiler."""

from __future__ import annotations

import json
import hashlib
import os
import re
import secrets
import socket
import stat
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from time import monotonic
from typing import Any, Callable

from . import canonical_json_compat_bytes as _guided_canonical
from .capability_packs import builtin_packs, validate_pack
from .continuation import ContinuationError, continue_assembly, discover_features
from .deep_audit import pause_deep_run
from .deep_audit_loop import deep_scan_projection
from .developer_memory import developer_memory_brief
from .failure_guidance import explain_failure
from .graph_authorization import (
    GraphAuthorizationError,
    create_graph_authorization,
    run_authorized_reality_check,
)
from .graph_ops import graph_ops_html, graph_ops_snapshot
from .live_activity import activity_snapshot, live_view_snapshot, request_stop
from .meter import MeterLog, live_snapshot
from .product_missions import (
    ProductMissionError,
    _candidate_approval,
    _prioritized_slices,
    compile_product_text,
    create_mission,
    decide_mission,
    plan_value_slices,
    verify_product_graph,
)
from .prd_grill import (
    _has_acceptance_steps,
    analyze_product_text,
    grill_prd,
    spec_requirement,
    verify_prd_grill,
)
from .run_metrics import public_metrics
from .repair_sandbox import (
    RepairSandboxError,
    create_repair_scope,
    write_repair_scope_artifacts,
)
from .runtime_coverage import read_junit_report, read_runtime_coverage_report
from .savings import SavingsError, public_savings_report, record_savings_pair
from .studio_evidence import (
    StudioRequestError as StudioRequestError,
    _decision_inputs as _decision_inputs,
    _decision_status as _decision_status,
    _guided_path,
    _guided_read,
    _guided_rel,
    _guided_relative as _guided_relative,
    _guided_write,
    verify_hsf_decision,
)
from .target_compiler import TARGETS, TargetCompileError, create_target_from_prompt
from . import sha256_hex as _guided_digest

STUDIO_SCHEMA = "factory.studio.v1"
MAX_BODY_BYTES = 64 * 1024
MAX_GUIDED_PRD_BYTES = 64 * 1024
MAX_GUIDED_ANSWER_BYTES = 2_000
MAX_GUIDED_ANSWERS = 5
MAX_GUIDED_ARTIFACT_BYTES = 32 * 1024
GUIDED_SESSION_SCHEMA = "factory.studio.guided-prd-session.v1"
GUIDED_CONFIRMATION_SCHEMA = "factory.studio.guided-prd-confirmation.v1"
UNAUTHORIZED_DRAIN_TIMEOUT_SECONDS = 0.25
LOOPBACK_HOST = "127.0.0.1"
_LINEAR_CONSENT_LOCK = threading.Lock()
NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}")
FORBIDDEN_ACTIONS = {
    "deploy",
    "publish",
    "sign",
    "external-message",
    "credential",
    "connector-grant",
}
RESOLUTION_MODES = {"human_approval", "auto_resolve_safe"}
DEVELOPER_MEMORY_REFRESH_INTERVAL_MS = 5_000
_developer_memory_cache_lock = threading.Lock()
_developer_memory_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def developer_memory_snapshot(root: Path) -> dict[str, Any]:
    """Return a cache-bounded local next-proof projection for Studio surfaces."""
    workspace = Path(root).resolve()
    key = str(workspace)
    now = monotonic()
    with _developer_memory_cache_lock:
        cached = _developer_memory_cache.get(key)
        if (
            cached is not None
            and (now - cached[0]) * 1000 < DEVELOPER_MEMORY_REFRESH_INTERVAL_MS
        ):
            brief = cached[1]
            cache_state = "reused"
            age_ms = int((now - cached[0]) * 1000)
        else:
            brief = developer_memory_brief(workspace)
            _developer_memory_cache[key] = (now, brief)
            cache_state = "fresh"
            age_ms = 0
    return {
        "schema": "factory.studio.developer-memory.v1",
        "marker": "DEVELOPER_MEMORY_STUDIO_CACHED",
        "brief": brief,
        "cache": {
            "state": cache_state,
            "age_ms": age_ms,
            "refresh_interval_ms": DEVELOPER_MEMORY_REFRESH_INTERVAL_MS,
            "scope": "Only one new brief calculation per local Studio root and five-second interval.",
        },
    }


def studio_status(root: Path, port: int) -> dict[str, Any]:
    """Return the exact local Studio authority without opening a listener."""
    resolved = Path(root).resolve()
    return {
        "schema": STUDIO_SCHEMA,
        "marker": "STUDIO_STATUS_EXACT",
        "root": str(resolved),
        "listener": {"host": LOOPBACK_HOST, "port": port, "production": False},
        "targets": TARGETS,
        "limits": {
            "max_body_bytes": MAX_BODY_BYTES,
            "output_scope": "beneath_root",
            "overwrite": False,
        },
        "authority": {
            "can_create_starters": True,
            "can_compile_product_missions": True,
            "can_record_mission_execution_decision": True,
            "can_auto_resolve_safe_local_gaps": True,
            "can_continue_assembly_to_human_boundary": True,
            "can_record_exact_savings_pairs": True,
            "can_record_graph_ops_human_authorization": True,
            "can_execute_one_authorized_reality_check": True,
            "can_deploy": False,
            "can_publish": False,
            "can_sign": False,
            "can_send_external_messages": False,
            "can_inject_credentials": False,
            "can_grant_connectors": False,
            "can_open_linear_consent": True,
        },
    }


def _json_or_none(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _mission_rows(root: Path) -> list[dict[str, Any]]:
    rows = []
    for path in sorted(
        (Path(root).resolve() / ".factory" / "missions").glob("*/mission.json")
    ):
        mission = _json_or_none(path)
        if mission is None:
            continue
        decision = _json_or_none(path.parent / "execution_decision.json")
        completion = _json_or_none(path.parent / "completion.json")
        rows.append(
            {
                "id": mission.get("id"),
                "owner": mission.get("owner"),
                "slice_id": mission.get("slice_id"),
                "risk": mission.get("slice", {}).get("risk"),
                "score": mission.get("slice", {}).get("score", {}).get("priority"),
                "worktree": mission.get("workspace_contract", {}).get("path"),
                "branch": mission.get("workspace_contract", {}).get("branch"),
                "criteria": len(
                    mission.get("completion_contract", {}).get("criteria", [])
                ),
                "decision": decision.get("decision") if decision else "awaiting_owner",
                "completion": (
                    ("verified_receipt_present" if completion else "pending")
                    + " | readiness "
                    + (
                        "bound"
                        if mission.get("inputs", {}).get("migration_readiness")
                        else "not bound"
                    )
                ),
                "path": str(path),
            }
        )
    return rows


def _product_rows(root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    products: list[dict[str, Any]] = []
    queue: list[dict[str, Any]] = []
    product_root = Path(root).resolve() / ".factory" / "products"
    for path in sorted(product_root.glob("*/product_graph.json")):
        graph = _json_or_none(path)
        if graph is None:
            continue
        slices = _json_or_none(path.parent / "value_slices.json")
        product = {
            "project": graph.get("project"),
            "status": graph.get("status"),
            "requirements": len(graph.get("requirements", [])),
            "journeys": graph.get("journeys", []),
            "blocking_gaps": sum(
                item.get("severity") == "blocking" for item in graph.get("gaps", [])
            ),
            "advisory_gaps": sum(
                item.get("severity") == "advisory" for item in graph.get("gaps", [])
            ),
            "graph_path": str(path),
            "graph_mermaid": str(path.parent / "product_graph.mmd"),
            "slice_count": len(slices.get("slices", [])) if slices else 0,
        }
        products.append(product)
        if slices:
            for item in slices.get("slices", []):
                queue.append(
                    {
                        "project": graph.get("project"),
                        "id": item.get("id"),
                        "theme": item.get("theme"),
                        "priority": item.get("score", {}).get("priority"),
                        "risk": item.get("risk"),
                        "requirements": item.get("requirement_ids", []),
                        "depends_on": item.get("depends_on", []),
                        "path": str(path.parent / "value_slices.json"),
                    }
                )
    queue.sort(
        key=lambda item: (
            -(item["priority"] if isinstance(item["priority"], int) else -1),
            str(item["id"]),
        )
    )
    return products, queue


def _proof_timeline(missions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    timeline = []
    for row in missions:
        mission = _json_or_none(Path(row["path"])) or {}
        completion = _json_or_none(Path(row["path"]).parent / "completion.json")
        for requirement_id in mission.get("slice", {}).get("requirement_ids", []):
            evidence = []
            if completion:
                evidence = [
                    item.get("path")
                    for item in completion.get("evidence", [])
                    if item.get("path")
                ]
            timeline.append(
                {
                    "requirement_id": requirement_id,
                    "slice_id": row["slice_id"],
                    "mission_id": row["id"],
                    "code_state": "candidate_workspace_bound"
                    if row.get("worktree")
                    else "not_bound",
                    "test_state": row["completion"],
                    "receipt": str(Path(row["path"]).parent / "completion.json")
                    if completion
                    else None,
                    "evidence": evidence,
                }
            )
    return timeline


def _receipt_comparison(root: Path, stages=None) -> dict[str, Any]:
    groups: dict[str, list[Any]] = {}
    for stage in MeterLog(root).stages() if stages is None else stages:
        if stage.run_id:
            groups.setdefault(stage.run_id, []).append(stage)
    run_ids = list(groups)[-2:]
    if len(run_ids) < 2:
        return {
            "schema": "factory.receipt_comparison.v1",
            "status": "insufficient_runs",
            "current": None,
            "previous": None,
            "delta": None,
        }

    def summary(run_id: str) -> dict[str, Any]:
        stages = groups[run_id]
        return {
            "run_id": run_id,
            "wall_ms": sum(item.wall_ms for item in stages),
            "model_calls": sum(item.model_calls for item in stages),
            "tokens": sum(item.tokens_in + item.tokens_out for item in stages),
            "failed_stages": sum(not item.ok for item in stages),
            "token_quality": sorted(
                {item.token_quality or item.usage_quality for item in stages}
            ),
        }

    previous, current = (summary(run_id) for run_id in run_ids)
    return {
        "schema": "factory.receipt_comparison.v1",
        "status": "compared",
        "current": current,
        "previous": previous,
        "delta": {
            "wall_ms": current["wall_ms"] - previous["wall_ms"],
            "model_calls": current["model_calls"] - previous["model_calls"],
            "tokens": current["tokens"] - previous["tokens"],
            "failed_stages": current["failed_stages"] - previous["failed_stages"],
        },
    }


def _run_feature(ordered: list[Any]) -> str | None:
    return next((item.feature for item in reversed(ordered) if item.feature), None)


def _run_cost(ordered: list[Any]) -> float | None:
    if not all(item.cost_usd is not None for item in ordered):
        return None
    return sum(item.cost_usd or 0 for item in ordered)


def _run_outcome(observed: list[str], failed_stages: int) -> str:
    if observed:
        return observed[-1]
    return "failed_stage_observed" if failed_stages else "stages_recorded"


def _summarize_run(run_id: str, stages: list[Any]) -> dict[str, Any]:
    ordered = sorted(stages, key=lambda item: item.recorded_at or "")
    latest = ordered[-1]
    token_qualities = sorted(
        {item.token_quality or item.usage_quality for item in ordered}
    )
    cost_qualities = sorted({item.cost_quality for item in ordered})
    observed_outcomes = [item.outcome_status for item in ordered if item.outcome_status]
    failed_stages = sum(not item.ok for item in ordered)
    return {
        "run_id": run_id,
        "feature": _run_feature(ordered),
        "first_recorded_at": ordered[0].recorded_at or None,
        "last_recorded_at": latest.recorded_at or None,
        "stages_recorded": len(ordered),
        "failed_stages": failed_stages,
        "wall_ms": sum(item.wall_ms for item in ordered),
        "model_calls": sum(item.model_calls for item in ordered),
        "tokens": sum(item.tokens_in + item.tokens_out for item in ordered),
        "token_quality": token_qualities,
        "cost_usd": _run_cost(ordered),
        "cost_quality": cost_qualities,
        "outcome": _run_outcome(observed_outcomes, failed_stages),
    }


def _recent_run_stats(
    root: Path, *, limit: int = 8, stages=None
) -> list[dict[str, Any]]:
    """Return recorded runs without inferring completion from partial receipts."""
    groups: dict[str, list[Any]] = {}
    for stage in MeterLog(root).stages() if stages is None else stages:
        if stage.run_id:
            groups.setdefault(stage.run_id, []).append(stage)

    rows = [_summarize_run(run_id, stages) for run_id, stages in groups.items()]
    rows.sort(key=lambda item: item["last_recorded_at"] or "", reverse=True)
    return rows[:limit]


def _context_engine_value(root: Path) -> dict[str, Any]:
    """Project aggregate observations only; cached packets are not live proof."""
    from .context_efficiency import context_efficiency_status

    status = context_efficiency_status(root)
    fields = (
        "packet_count",
        "invalid_count",
        "cache_hits",
        "estimated_tokens",
        "reusable_packet_count",
        "stale_packet_count",
        "missing_evidence_count",
        "paired_sample_count",
        "observed_latency_reduction",
        "observed_cost_delta",
        "observed_token_delta",
        "deep_evidence_file_count",
        "evidence_role_count",
        "missing_evidence_role_count",
    )
    result = {key: _context_number(status.get(key)) for key in fields}
    for key in (
        "state",
        "source_selection_status",
        "experiment_status",
        "experiment_evidence_level",
        "experiment_quality_status",
        "experiment_freshness",
        "structural_evidence_status",
    ):
        value = status.get(key)
        result[key] = (
            value if isinstance(value, str) and len(value) <= 80 else "MISSING"
        )
    result.update(
        schema="factory.studio.context-value.v1",
        target_latency_reduction=0.5,
        claim_boundary="50% less elapsed time is a target, not an observed result. "
        "Paired observations include context preparation and repair; estimated tokens "
        "are not provider usage. Cache counts alone do not establish current validity.",
        next_action="Build and verify a task context packet; record paired baseline "
        "and context runs against the same acceptance checks.",
    )
    return result


def _context_number(value: Any) -> int | float | None:
    return value if type(value) in (int, float) and -1e15 <= value <= 1e15 else None


def _decision_in_force(root: Path, path: Path) -> dict:
    row = verify_hsf_decision(root, path)
    if row["state"] == "active":
        from .cli_studio import decision_shadow_readback

        shadow = decision_shadow_readback(root, root / row["receipt"])
        if shadow is not None:
            row["shadow_review"] = shadow
    return row


def _decisions_in_force(root: Path) -> list[dict]:
    store = root / ".factory" / "decision-tables"
    if not store.resolve().is_relative_to(root.resolve()):
        return [{"workflow": "Decision receipts", "state": "unavailable"}]
    records: dict[str, dict] = {}
    for path in sorted(store.glob("*.proof.json")):
        try:
            row = _decision_in_force(root, path)
        except (OSError, ValueError, TypeError, KeyError, StudioRequestError):
            row = {
                "workflow": path.stem,
                "state": "blocked",
                "source": path.name,
                "receipt": _guided_rel(root, path),
                "changed": ["proof receipt"],
            }
        records[row["source"]] = row
    examples = root / "examples" / "decision-tables" / "specs"
    for path in sorted(examples.glob("*.yaml")):
        relative = _guided_rel(root, path)
        records.setdefault(
            relative, {"workflow": path.stem, "source": relative, "state": "missing"}
        )
    return sorted(
        records.values(), key=lambda row: (row["state"] == "active", row["workflow"])
    )


def _latest_reviewed_proof(root: Path) -> dict:
    """Recheck the newest default-path reviewed receipt without executing project code."""
    from itertools import islice

    try:
        folder = _guided_path(root, ".factory/first-proof")
        if not folder.exists():
            return {"status": "NO_RECEIPT"}
        files = list(islice(folder.iterdir(), 513))
        if len(files) > 512:
            return {"status": "UNAVAILABLE"}
        candidates = [
            (path.lstat().st_mtime_ns, path)
            for path in files
            if path.name.endswith((".native.json", ".typescript.json"))
        ]
        if not candidates:
            return {"status": "NO_RECEIPT"}
        newest = max(stamp for stamp, _ in candidates)
        matches = [path for stamp, path in candidates if stamp == newest]
        if len(matches) != 1:
            return {"status": "UNAVAILABLE"}
        path = matches[0]
        return _reviewed_proof_status(root, path)
    except (AttributeError, KeyError, OSError, TypeError, ValueError, RuntimeError):
        return {"status": "UNAVAILABLE"}


def _reviewed_proof_status(root, path):
    relative = path.relative_to(root).as_posix()
    raw = _guided_read(_guided_path(root, relative, required=True), 256_000)
    receipt = json.loads(raw)
    digest = receipt.pop("receipt_sha256")
    native = path.name.endswith(".native.json")
    schema = (
        "factory.first-proof.native.v1"
        if native
        else "factory.first-proof.typescript.v1"
    )
    if (
        receipt["schema"] != schema
        or receipt["status"] not in {"CAUGHT", "MISSED", "BLOCKED", "INCOMPLETE"}
        or digest != _guided_digest(_guided_canonical(receipt))
    ):
        return {"status": "UNAVAILABLE"}
    summary = {
        "receipt": relative,
        "receipt_sha256": digest,
        "source": receipt["source_path"],
    }
    fields = ("source", "manifest", "test") if native else ("source", "manifest")
    for field in fields:
        path = _guided_path(root, receipt[f"{field}_path"])
        if (
            not path.is_file()
            or _guided_digest(_guided_read(path, 2_000_000))
            != receipt[f"{field}_sha256"]
        ):
            return {**summary, "status": "STALE"}
    if native and receipt["status"] != "INCOMPLETE":
        from .e2e_proof import native_snapshot_sha256

        if native_snapshot_sha256(root) != receipt["snapshot_sha256"]:
            return {**summary, "status": "STALE"}
    return {**summary, "status": receipt["status"]}


def studio_dashboard(root: Path) -> dict[str, Any]:
    """Return live local telemetry, approvals, and pack trust without side effects."""
    from .analysis_evidence import trace_evaluation_status

    stages = MeterLog(root).stages()
    meter = live_snapshot(Path(root), stages=stages)
    packs = []
    for item in builtin_packs():
        validation = validate_pack(Path(item["path"]))
        packs.append(
            {
                "id": item["id"],
                "target_kind": item.get("target_kind") or item["id"],
                "version": item["version"],
                "valid": validation["valid"],
                "signature_verified": validation["signature"]["verified"],
                "mutations_rejected": validation["mutations"]["rejected"],
                "mutations_attempted": validation["mutations"]["attempted"],
                "deployment_profiles": item.get("deployment_profiles", []),
            }
        )
    missions = _mission_rows(Path(root))
    products, slice_queue = _product_rows(Path(root))
    developer_memory = developer_memory_snapshot(Path(root))
    return {
        "schema": "factory.studio.dashboard.v1",
        "generated_at": meter["generated_at"],
        "meter": meter,
        "live_activity": activity_snapshot(Path(root)),
        "missions": missions,
        "products": products,
        "slice_queue": slice_queue,
        "proof_timeline": _proof_timeline(missions),
        "latest_reviewed_proof": _latest_reviewed_proof(Path(root).resolve()),
        "decisions_in_force": _decisions_in_force(Path(root)),
        "receipt_comparison": _receipt_comparison(Path(root), stages),
        "recent_runs": _recent_run_stats(Path(root), stages=stages),
        "developer_memory": developer_memory,
        "context_engine": _context_engine_value(Path(root)),
        "trace_evaluation": trace_evaluation_status(Path(root)),
        "prestige": _prestige_brick_summary(Path(root)),
        "appforge": _appforge_brick_summary(Path(root)),
        "approvals": {
            "awaiting_owner": sum(
                item["decision"] == "awaiting_owner" for item in missions
            ),
            "approved_execution": sum(
                item["decision"] == "approved_execution" for item in missions
            ),
            "deferred": sum(item["decision"] == "deferred" for item in missions),
            "rejected": sum(item["decision"] == "rejected" for item in missions),
            "auto_resolve_mode": "safe_local_gaps_only",
        },
        "packs": packs,
        "authority": studio_status(Path(root), 0)["authority"],
        "assembly": {
            "features": discover_features(Path(root)),
            "metrics": public_metrics(Path(root)),
        },
        "savings": public_savings_report(Path(root)),
        "markers": [
            "STUDIO_LIVE_TELEMETRY",
            "STUDIO_APPROVAL_QUEUE",
            "STUDIO_PACK_TRUST_VISIBLE",
            "STUDIO_PRODUCT_GRAPH_VISIBLE",
            "STUDIO_SLICE_QUEUE_VISIBLE",
            "STUDIO_PROOF_TIMELINE_VISIBLE",
            "STUDIO_RECEIPT_COMPARISON_VISIBLE",
            "STUDIO_PRIOR_RUNS_VISIBLE",
            "STUDIO_DEVELOPER_MEMORY_VISIBLE",
        ],
    }


def studio_delivery_evidence(root: Path) -> dict:
    """Inspect release evidence only when requested by the local operator."""
    from .appforge_design import appforge_next
    from .revenueforge import RevenueForgeError

    try:
        step = appforge_next(root, include_delivery=True)
    except (RevenueForgeError, OSError, ValueError):
        return {"state": "blocked", "why": "Review the local AppForge evidence files."}
    return {
        "state": step["delivery_state"],
        "stage": step.get("stage"),
        "why": step.get("why"),
        "next_argv": step.get("argv"),
        "inputs_missing": step.get("inputs_missing", []),
        "human_required": bool(step.get("human_required")),
        "delivery_evidence": step.get("selected_delivery_evidence"),
    }


def continue_from_studio(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Continue one local assembly through the same engine used by the CLI."""
    if str(payload.get("action", "")) != "continue":
        raise StudioRequestError(
            "ACTION_UNSUPPORTED", "assembly endpoint requires continue"
        )
    feature = payload.get("feature")
    if feature is not None and not isinstance(feature, str):
        raise StudioRequestError("FEATURE_INVALID", "feature must be a string")
    try:
        result = continue_assembly(
            Path(root), feature.strip() or None if isinstance(feature, str) else None
        )
    except ContinuationError as exc:
        raise StudioRequestError(exc.code, exc.message, 409) from exc
    return {**result, "studio_marker": "STUDIO_ASSEMBLY_CONTAINED"}


def savings_from_studio(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Record one contained exact pair through the same engine used by the CLI."""
    if str(payload.get("action", "")) != "savings-record":
        raise StudioRequestError(
            "ACTION_UNSUPPORTED", "savings endpoint requires savings-record"
        )
    resolved_root = Path(root).resolve()
    evidence = payload.get("evidence")
    evidence_path = (
        (resolved_root / evidence).resolve()
        if isinstance(evidence, str) and evidence
        else None
    )
    if evidence_path is not None and not evidence_path.is_relative_to(resolved_root):
        raise StudioRequestError(
            "PATH_REJECTED", "evidence must stay beneath Studio root"
        )
    baseline = {
        "elapsed_ms": payload.get("baseline_elapsed_ms"),
        "tokens": payload.get("baseline_tokens"),
        "cost_usd": payload.get("baseline_cost_usd"),
    }
    factory_observation = {
        "elapsed_ms": payload.get("factory_elapsed_ms"),
        "tokens": payload.get("factory_tokens"),
        "cost_usd": payload.get("factory_cost_usd"),
    }
    try:
        result = record_savings_pair(
            resolved_root,
            payload.get("pair_id"),
            baseline,
            factory_observation,
            equivalent_outcome=payload.get("equivalent_outcome") is True,
            evidence=evidence_path,
            replace=payload.get("replace") is True,
        )
    except SavingsError as exc:
        raise StudioRequestError(
            exc.code, str(exc), 409 if exc.code == "PAIR_OVERWRITE_REFUSED" else 400
        ) from exc
    return {**result, "studio_marker": "SAVINGS_STUDIO_CONTAINED"}


def _contained_output(root: Path, name: str) -> Path:
    if not NAME_PATTERN.fullmatch(name):
        raise StudioRequestError(
            "PATH_REJECTED",
            "name must use 1-48 letters, digits, hyphens, or underscores",
        )
    resolved_root = Path(root).resolve()
    output = (resolved_root / name).resolve()
    if output.parent != resolved_root:
        raise StudioRequestError(
            "PATH_REJECTED", "output must be a direct child of Studio root"
        )
    return output


def _validate_action(payload: dict[str, Any]) -> None:
    action = str(payload.get("action", "create"))
    if action in FORBIDDEN_ACTIONS:
        raise StudioRequestError(
            "ACTION_FORBIDDEN", f"Studio cannot perform {action}", 403
        )
    if action != "create":
        raise StudioRequestError("ACTION_UNSUPPORTED", "only create is available")


def _target_and_prompt(payload: dict[str, Any]) -> tuple[str, str]:
    target = str(payload.get("target", ""))
    if target not in TARGETS:
        raise StudioRequestError(
            "TARGET_UNSUPPORTED", f"target must be one of {', '.join(TARGETS)}"
        )
    prompt = payload.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        raise StudioRequestError("SOURCE_REQUIRED", "prompt must be a non-empty string")
    return target, prompt


def _output_name(payload: dict[str, Any], prompt: str) -> str:
    requested_name = payload.get("name")
    if requested_name is not None and not isinstance(requested_name, str):
        raise StudioRequestError("NAME_INVALID", "name must be a string")
    default_name = (
        re.sub(r"[^a-zA-Z0-9]+", "-", prompt.strip().lower()).strip("-")[:48]
        or "factory-target"
    )
    return (
        requested_name.strip()
        if isinstance(requested_name, str) and requested_name.strip()
        else default_name
    )


def create_from_studio(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Compile one contained target from a validated Studio request."""
    _validate_action(payload)
    target, prompt = _target_and_prompt(payload)
    output_name = _output_name(payload, prompt)
    output = _contained_output(root, output_name)
    try:
        result = create_target_from_prompt(
            prompt,
            target=target,
            out_dir=output,
            name=output_name,
            purpose=str(payload.get("purpose", "auto")),
            trigger=str(payload.get("trigger", "manual")),
            deployment_profile=str(payload.get("deployment_profile", "")).strip()
            or None,
        )
    except TargetCompileError as exc:
        status = 409 if exc.code == "OUTPUT_EXISTS" else 400
        raise StudioRequestError(exc.code, exc.message, status) from exc
    return {**result, "studio_marker": "STUDIO_CONTAINED"}


def _guided_is_digest(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _guided_record(
    root: Path,
    relative: Any,
    expected: Any,
    schema: str,
    field: str,
    binding_code: str = "ARTIFACT_BINDING_INVALID",
) -> dict[str, Any]:
    path = _guided_path(root, relative, required=True)
    try:
        record = json.loads(_guided_read(path))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StudioRequestError(
            "ARTIFACT_INVALID", "guided receipt is invalid", 409
        ) from exc
    if not isinstance(record, dict) or record.get("schema") != schema:
        raise StudioRequestError(
            "ARTIFACT_INVALID", "guided receipt schema is invalid", 409
        )
    core = {key: value for key, value in record.items() if key != field}
    try:
        digest = _guided_digest(_guided_canonical(core))
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise StudioRequestError(
            "ARTIFACT_INVALID", "guided receipt contains invalid text", 409
        ) from exc
    if record.get(field) != digest or expected != digest:
        raise StudioRequestError(binding_code, "guided receipt hash mismatch", 409)
    return record


def _guided_shape(record: dict[str, Any], fields: set[str]) -> None:
    if set(record) != fields:
        raise StudioRequestError(
            "ARTIFACT_INVALID", "guided receipt fields are invalid", 409
        )


def _guided_verified_grill(path: Path, payload: bytes) -> dict[str, Any]:
    try:
        receipt = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StudioRequestError(
            "RECEIPT_INVALID", "PRD Grill receipt is invalid", 409
        ) from exc
    if (
        not isinstance(receipt, dict)
        or not isinstance(receipt.get("source"), dict)
        or not _guided_is_digest(receipt["source"].get("sha256"))
    ):
        raise StudioRequestError(
            "RECEIPT_INVALID", "PRD Grill receipt fields are invalid", 409
        )
    try:
        verified = verify_prd_grill(path)
    except (ProductMissionError, KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise StudioRequestError(
            "RECEIPT_INVALID", "PRD Grill receipt failed verification", 409
        ) from exc
    if not verified.get("valid"):
        raise StudioRequestError(
            "RECEIPT_INVALID", "PRD Grill receipt failed verification", 409
        )
    return receipt


def _guided_saved_answers(answers: Any) -> None:
    if not isinstance(answers, list) or len(answers) > MAX_GUIDED_ANSWERS:
        raise StudioRequestError("SESSION_INVALID", "saved answer list is invalid", 409)
    seen: set[str] = set()
    for item in answers:
        seen.add(_guided_saved_answer(item, seen))


def _guided_saved_answer(item: Any, seen: set[str]) -> str:
    if not isinstance(item, dict) or set(item) != {"question_id", "answer"}:
        raise StudioRequestError(
            "SESSION_INVALID", "saved answer record is invalid", 409
        )
    question_id = item["question_id"]
    if (
        not isinstance(question_id, str)
        or not question_id
        or len(question_id) > 128
        or question_id in seen
    ):
        raise StudioRequestError("SESSION_INVALID", "saved question id is invalid", 409)
    try:
        _guided_answer_text(item["answer"])
    except StudioRequestError as exc:
        raise StudioRequestError(
            "SESSION_INVALID", "saved answer text is invalid", 409
        ) from exc
    return question_id


def _guided_source_and_grill(
    root: Path, record: dict[str, Any]
) -> tuple[Path, Path, dict[str, Any]]:
    source = _guided_path(root, record["source_path"], required=True)
    grill_path = _guided_path(root, record["grill_path"], required=True)
    source_bytes = _guided_read(source, MAX_GUIDED_PRD_BYTES)
    grill_bytes = _guided_read(grill_path)
    if (
        _guided_digest(source_bytes) != record["source_sha256"]
        or _guided_digest(grill_bytes) != record["grill_sha256"]
    ):
        raise StudioRequestError(
            "SOURCE_BINDING_INVALID", "guided PRD or Grill receipt changed", 409
        )
    grill_record = _guided_verified_grill(grill_path, grill_bytes)
    if grill_record["source"]["sha256"] != record["source_sha256"]:
        raise StudioRequestError(
            "RECEIPT_INVALID", "PRD Grill receipt failed verification", 409
        )
    return source, grill_path, json.loads(grill_bytes)


def _guided_session(
    root: Path, relative: Any, expected: Any
) -> tuple[dict[str, Any], Path, dict[str, Any]]:
    session = _guided_record(
        root, relative, expected, GUIDED_SESSION_SCHEMA, "session_sha256"
    )
    _guided_shape(
        session,
        {
            "schema",
            "project",
            "mode",
            "source_path",
            "source_sha256",
            "grill_path",
            "grill_sha256",
            "answers",
            "previous",
            "session_sha256",
        },
    )
    _guided_session_identity(session)
    _guided_saved_answers(session["answers"])
    _guided_previous_session(root, session.get("previous"))
    source, _, grill = _guided_source_and_grill(root, session)
    return session, source, grill


def _guided_session_identity(session: dict[str, Any]) -> None:
    if (
        not isinstance(session["project"], str)
        or not NAME_PATTERN.fullmatch(session["project"])
        or not isinstance(session["mode"], str)
        or session["mode"] not in {"quick", "deep"}
        or not isinstance(session["source_path"], str)
        or not _guided_is_digest(session["source_sha256"])
        or not isinstance(session["grill_path"], str)
        or not _guided_is_digest(session["grill_sha256"])
    ):
        raise StudioRequestError(
            "SESSION_INVALID", "guided session identity is invalid", 409
        )


def _guided_previous_session(root: Path, previous: Any) -> None:
    if previous is not None:
        if (
            not isinstance(previous, dict)
            or set(previous) != {"path", "sha256"}
            or not isinstance(previous["path"], str)
            or not isinstance(previous["sha256"], str)
            or not _guided_is_digest(previous["sha256"])
        ):
            raise StudioRequestError(
                "SESSION_INVALID", "prior session link is invalid", 409
            )
        prior_path = _guided_path(root, previous["path"], required=True)
        if _guided_digest(_guided_read(prior_path)) != previous["sha256"]:
            raise StudioRequestError(
                "SESSION_INVALID", "prior session link changed", 409
            )


def _guided_run_grill(
    root: Path,
    project: str,
    mode: str,
    source: Path,
    answers: list[dict[str, str]],
    previous: dict[str, str] | None,
) -> dict[str, Any]:
    _guided_path(root, f".factory/prd-grills/{project}")
    try:
        grill = grill_prd(source, root, mode=mode, project=project)
    except ProductMissionError as exc:
        raise StudioRequestError(
            exc.code, str(exc), 409 if exc.code.endswith("EXISTS") else 400
        ) from exc
    grill_path = _guided_path(
        root, _guided_rel(root, Path(grill["path"])), required=True
    )
    grill_bytes = _guided_read(grill_path)
    grill_record = _guided_verified_grill(grill_path, grill_bytes)
    if grill_record["source"]["sha256"] != grill["source"]["sha256"]:
        raise StudioRequestError(
            "RECEIPT_INVALID", "new PRD Grill receipt failed verification", 409
        )
    core = {
        "schema": GUIDED_SESSION_SCHEMA,
        "project": project,
        "mode": mode,
        "source_path": _guided_rel(root, source),
        "source_sha256": grill["source"]["sha256"],
        "grill_path": _guided_rel(root, grill_path),
        "grill_sha256": _guided_digest(grill_bytes),
        "answers": answers,
        "previous": previous,
    }
    digest = _guided_digest(_guided_canonical(core))
    session_path = _guided_write(
        root,
        f".factory/studio-guided/{project}/{digest}.json",
        json.dumps({**core, "session_sha256": digest}, sort_keys=True).encode("utf-8")
        + b"\n",
    )
    return _guided_response(root, core, source, grill, session_path, digest)


def _guided_response(
    root: Path,
    core: dict[str, Any],
    source: Path,
    grill: dict[str, Any],
    session_path: Path,
    digest: str,
) -> dict[str, Any]:
    response = {
        "schema": "factory.studio.guided-prd.v1",
        "project": core["project"],
        "status": _guided_grill_status(grill),
        "next_action": _guided_grill_next_action(grill),
        "session": {"path": _guided_rel(root, session_path), "session_sha256": digest},
        "source_sha256": core["source_sha256"],
        "source_text": _guided_source_text(source, core["source_sha256"]),
        "grill": {
            "path": core["grill_path"],
            "sha256": core["grill_sha256"],
            "status": grill["status"],
        },
        "questions": grill["questions"],
        "deferred_questions": grill["deferred_questions"],
        "confirmation_required": True,
        "implementation_authorized": False,
    }
    if any(q.get("return_to") for q in grill["questions"]):
        if ready := _independent_slice(response["source_text"]):
            response["ready_slice"] = ready
    handoff = _guided_approved_handoff(root, core)
    if handoff is not None:
        response["agent_handoff"] = handoff
    return response


def _independent_slice(text):
    graph = analyze_product_text(text, "review.md")
    blockers = [g for g in graph["gaps"] if g["severity"] == "blocking"]
    if not blockers or any(g.get("return_to") != "intake_grill" for g in blockers):
        return None
    pending, slices = _prioritized_slices(graph)
    for item in slices:
        if not item["depends_on"] and not item.get("blocked_by"):
            return dict(
                id=item["id"],
                requirements=item["requirement_ids"],
                pending=sorted(pending),
            )
    return None


def _guided_plan_slice(root, payload):
    fields = {"action", "session_path", "session_sha256", "slice_id", "confirmed"}
    if set(payload) != fields or payload.get("confirmed") is not True:
        raise StudioRequestError(
            "CONFIRMATION_REQUIRED", "Confirm planning for one independent slice."
        )
    session, source, _ = _guided_session(
        root, payload["session_path"], payload["session_sha256"]
    )
    text = _guided_source_text(source, session["source_sha256"])
    ready = _independent_slice(text)
    if not ready or payload["slice_id"] != ready["id"]:
        raise StudioRequestError(
            "SLICE_UNAVAILABLE",
            "Reopen the current PRD and review its unanswered questions.",
            409,
        )
    graph = compile_product_text(
        text,
        root=root,
        source_name=source.name,
        source_file=source,
        project=f"slice-{payload['session_sha256'][:16]}",
        bindings={
            "planning_session_sha256": payload["session_sha256"],
            "planning_slice_id": ready["id"],
        },
    )
    slices, mission = _first_product_mission(root, graph, "local-studio-user", "manual")
    result = _planned_product_mission_response(graph, slices, mission, "human_approval")
    result.update(remaining_intent=ready["pending"], implementation_authorized=False)
    return result


def _guided_approved_handoff(
    root: Path, session: dict[str, Any]
) -> dict[str, Any] | None:
    """Restore only a verified approval for the current guided PRD."""
    mission_root = Path(root).resolve() / ".factory" / "missions"
    for mission_path in sorted(mission_root.glob("*/mission.json")):
        graph_path = _guided_mission_graph_path(root, mission_path)
        if graph_path is None or not _guided_graph_matches_source(
            graph_path, session["source_sha256"], session["project"]
        ):
            continue
        handoff = _guided_mission_handoff(mission_path)
        if handoff is not None:
            return handoff
    return None


def _guided_mission_graph_path(root: Path, mission_path: Path) -> Path | None:
    mission = _json_or_none(mission_path)
    inputs = mission.get("inputs") if mission is not None else None
    graph_value = inputs.get("graph_path") if isinstance(inputs, dict) else None
    if not isinstance(graph_value, str):
        return None
    graph_path = Path(graph_value).resolve()
    try:
        graph_path.relative_to(Path(root).resolve())
    except ValueError:
        return None
    return graph_path


def _guided_graph_matches_source(
    graph_path: Path, source_sha256: str, project: str
) -> bool:
    try:
        verified = verify_product_graph(graph_path)
    except (OSError, ProductMissionError, ValueError):
        return False
    graph = _json_or_none(graph_path)
    source = graph.get("source") if graph is not None else None
    return bool(
        verified["valid"]
        and isinstance(source, dict)
        and source.get("sha256") == source_sha256
        and graph.get("project") == project
    )


def _guided_mission_handoff(mission_path: Path) -> dict[str, Any] | None:
    mission = _json_or_none(mission_path)
    owner = mission.get("owner") if mission is not None else None
    if not isinstance(owner, str) or not owner:
        return None
    decision_path = mission_path.parent / "execution_decision.json"
    try:
        _, decision = _candidate_approval(mission_path, decision_path, owner)
        mission_bytes = _guided_read(mission_path, 1024 * 1024)
        return _mission_agent_handoff(
            mission_path, mission_bytes, {**decision, "path": str(decision_path)}
        )
    except (OSError, ProductMissionError, StudioRequestError, ValueError):
        return None


def _guided_source_text(source: Path, expected: str) -> str:
    data = _guided_read(source, MAX_GUIDED_PRD_BYTES)
    if _guided_digest(data) != expected:
        raise StudioRequestError(
            "SOURCE_BINDING_INVALID", "guided PRD changed before display", 409
        )
    return data.decode("utf-8")


def _guided_grill_status(grill: dict[str, Any]) -> str:
    if grill["status"] == "ready_for_confirmation":
        return "ready_for_confirmation"
    if (
        not grill["questions"]
        and not grill["deferred_questions"]
        and grill["observed_gaps"]
    ):
        return "deep_review_required"
    return "needs_answers"


def _guided_grill_next_action(grill: dict[str, Any]) -> str:
    return {
        "ready_for_confirmation": "confirm",
        "needs_answers": "answer_current_questions",
        "deep_review_required": "start_deep_review",
    }[_guided_grill_status(grill)]


def _guided_start(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    if set(payload) != {"action", "prompt", "name", "mode"}:
        raise StudioRequestError("REQUEST_INVALID", "guided start fields are invalid")
    prompt, mode = payload.get("prompt"), payload.get("mode")
    if (
        not isinstance(prompt, str)
        or not prompt.strip()
        or not isinstance(mode, str)
        or mode not in {"quick", "deep"}
    ):
        raise StudioRequestError("REQUEST_INVALID", "prompt and mode are required")
    try:
        source_bytes = prompt.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise StudioRequestError("SOURCE_INVALID", "PRD must be valid UTF-8") from exc
    if len(source_bytes) > MAX_GUIDED_PRD_BYTES:
        raise StudioRequestError("SOURCE_TOO_LARGE", "PRD exceeds the 65536-byte limit")
    project = _output_name(payload, prompt)
    _contained_output(root, project)
    digest = _guided_digest(source_bytes)
    source = _guided_write(
        root, f".factory/studio-guided/{project}/sources/{digest}.md", source_bytes
    )
    return _guided_run_grill(root, project, mode, source, [], None)


def _guided_resume(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    if set(payload) != {"action", "session_path", "session_sha256"}:
        raise StudioRequestError("REQUEST_INVALID", "guided resume fields are invalid")
    session, source, grill = _guided_session(
        root, payload.get("session_path"), payload.get("session_sha256")
    )
    return _guided_response(
        root,
        session,
        source,
        grill,
        _guided_path(root, payload["session_path"], required=True),
        session["session_sha256"],
    )


def _guided_answer_text(answer: Any) -> str:
    if not isinstance(answer, str) or not answer.strip():
        raise StudioRequestError("ANSWER_INVALID", "answer must be non-empty text")
    try:
        answer_size = len(answer.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise StudioRequestError(
            "ANSWER_INVALID", "answer must be valid UTF-8"
        ) from exc
    if answer_size > MAX_GUIDED_ANSWER_BYTES:
        raise StudioRequestError("ANSWER_INVALID", "answer must be 1-2000 UTF-8 bytes")
    return answer.strip()


def _guided_answer_row(item: Any, known: set[Any], seen: set[str]) -> dict[str, str]:
    if not isinstance(item, dict) or set(item) != {"question_id", "answer"}:
        raise StudioRequestError("ANSWERS_INVALID", "answer record fields are invalid")
    question_id, answer = item["question_id"], item["answer"]
    if (
        not isinstance(question_id, str)
        or question_id not in known
        or question_id in seen
    ):
        raise StudioRequestError(
            "QUESTION_ID_INVALID", "unknown or duplicate question id"
        )
    seen.add(question_id)
    return {"question_id": question_id, "answer": _guided_answer_text(answer)}


def _guided_answers(
    answers: Any, questions: list[dict[str, Any]]
) -> list[dict[str, str]]:
    if not isinstance(answers, list) or not 1 <= len(answers) <= MAX_GUIDED_ANSWERS:
        raise StudioRequestError(
            "ANSWERS_INVALID", "provide 1-5 explicit answer records"
        )
    known, seen = {item.get("id") for item in questions}, set()
    return [_guided_answer_row(item, known, seen) for item in answers]


def _guided_insert_section_answer(text: str, section: str, answer: str) -> str:
    lines = text.splitlines()
    heading = re.compile(r"^(#{1,6})\s+" + re.escape(section) + r"\s*#*\s*$", re.I)
    for index, line in enumerate(lines):
        match = heading.match(line)
        if match:
            level = len(match.group(1))
            end = next(
                (
                    position
                    for position in range(index + 1, len(lines))
                    if re.match(r"^#{1," + str(level) + r"}\s+", lines[position])
                ),
                len(lines),
            )
            rendered = _guided_section_answer_lines(section, answer)
            lines[end:end] = ["", *rendered]
            return "\n".join(lines) + ("\n" if text.endswith("\n") else "")
    rendered = "\n".join(_guided_section_answer_lines(section, answer))
    addition = f"## {section}\n\n" + rendered
    return text.rstrip() + "\n\n" + addition + "\n"


def _guided_section_answer_lines(section: str, answer: str) -> list[str]:
    lines = answer.splitlines()
    if section.casefold() == "acceptance":
        return lines
    return ["- " + lines[0], *("  " + line if line else "" for line in lines[1:])]


def _guided_steps(answer):
    steps = [s.strip() for s in answer.splitlines() if s.strip()]
    if not _has_acceptance_steps(steps) or not all(
        re.fullmatch(r"(Given|When|Then|And|But)\s+\S.*", step, re.I) for step in steps
    ):
        raise StudioRequestError(
            "ANSWER_INVALID", "Use separate Given, When and Then lines in that order."
        )
    return steps


def _guided_replace_steps(lines, number, steps):
    from .prd_grill import _parse_prd

    source = _parse_prd("\n".join(lines))
    for idx, line in enumerate(source.scenarios[number + 1 :], number + 1):
        if line is None or re.match(r"^\s*Scenario(?: Outline)?:", line, re.I):
            break
        if re.match(r"^\s*(?:Given|When|Then|And|But)\s+\S", line, re.I):
            lines[idx] = ""
    lines[number] += "\n" + "\n".join(steps)


def _guided_spec_answer(lines, question, answer, ids):
    """Resolve a single source location without overwriting an approved draft."""
    key = question["target"]
    number = question["source_line"] - 1
    if question["gap_code"] == "SPEC_LINK":
        selected = [item.strip().upper() for item in answer.split(",")]
        if not set(selected) <= ids or len(selected) != len(set(selected)):
            raise StudioRequestError(
                "ANSWER_INVALID", "Choose the requirement IDs shown for this scenario."
            )
        prefix = re.match(
            r"^(\s*Scenario(?: Outline)?:\s*)(?:\[[^\]]*\]\s*)?(.*)$",
            lines[number],
            re.I,
        )
        if not prefix or not prefix[2]:
            raise StudioRequestError(
                "ANSWER_INVALID", "Give the scenario a title before assigning it."
            )
        lines[number] = f"{prefix[1]}[{', '.join(selected)}] {prefix[2]}"
    elif question["gap_code"] == "SPEC_INTENT":
        body = re.sub(rf"^{re.escape(key)}\s*:\s*", "", answer, flags=re.I)
        if not body or len(body.splitlines()) != 1:
            raise StudioRequestError(
                "ANSWER_INVALID", "Supply one complete replacement requirement."
            )
        lines[number] = f"- {key}: {body}"
    elif question["gap_code"] == "SPEC_SCENARIO":
        _guided_replace_steps(lines, number, _guided_steps(answer))
    else:
        lines.extend(
            [
                "",
                "## Acceptance",
                f"Scenario: [{key}] Verify {key}",
                *_guided_steps(answer),
            ]
        )


def _guided_spec_revision(text, answers, questions):
    graph = analyze_product_text(text, "review.md")
    current = {(g["code"], g.get("target")): g for g in graph["gaps"]}
    ids = {r["id"] for r in graph["requirements"]}
    lines = text.splitlines()
    for answer in sorted(
        answers, key=lambda a: questions[a["question_id"]]["source_line"], reverse=True
    ):
        q = questions[answer["question_id"]]
        gap = current.get((q["gap_code"], q.get("target")))
        if not gap or q.get("source_line") != gap.get("source_line"):
            raise StudioRequestError(
                "SOURCE_BINDING_INVALID", "Review the current SpecLine question.", 409
            )
        _guided_spec_answer(lines, q, answer["answer"], ids)
    return "\n".join(lines) + "\n"


def _guided_apply_answers(
    text: str, answers: list[dict[str, str]], questions: list[dict[str, Any]]
) -> str:
    targets = {item["id"]: item["section"] for item in questions}
    returned = {q["id"]: q for q in questions if q.get("return_to") == "intake_grill"}
    revisions = [a for a in answers if a["question_id"] in returned]
    if revisions:
        text = _guided_spec_revision(text, revisions, returned)
    for answer in answers:
        if answer["question_id"] in returned:
            continue
        question_id = answer["question_id"]
        if question_id not in targets:
            raise StudioRequestError("QUESTION_ID_INVALID", "unknown question id")
        text = _guided_insert_section_answer(
            text, targets[question_id], answer["answer"]
        )
    return text


def _guided_answer(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    if set(payload) != {"action", "session_path", "session_sha256", "answers"}:
        raise StudioRequestError("REQUEST_INVALID", "guided answer fields are invalid")
    session, source, grill = _guided_session(
        root, payload.get("session_path"), payload.get("session_sha256")
    )
    if not grill.get("questions"):
        raise StudioRequestError(
            "ANSWERS_NOT_AVAILABLE", "session has no current questions", 409
        )
    answers = _guided_answers(payload.get("answers"), grill["questions"])
    source_bytes = _guided_read(source, MAX_GUIDED_PRD_BYTES)
    if _guided_digest(source_bytes) != session["source_sha256"]:
        raise StudioRequestError(
            "SOURCE_BINDING_INVALID", "guided PRD changed before answer", 409
        )
    text = _guided_apply_answers(
        source_bytes.decode("utf-8"), answers, grill["questions"]
    )
    data = text.encode("utf-8")
    if len(data) > MAX_GUIDED_PRD_BYTES:
        raise StudioRequestError(
            "SOURCE_TOO_LARGE", "answered PRD exceeds the 65536-byte limit"
        )
    digest = _guided_digest(data)
    next_source = _guided_write(
        root, f".factory/studio-guided/{session['project']}/sources/{digest}.md", data
    )
    previous = {
        "path": payload["session_path"],
        "sha256": _guided_digest(
            _guided_read(_guided_path(root, payload["session_path"], required=True))
        ),
    }
    return _guided_run_grill(
        root, session["project"], session["mode"], next_source, answers, previous
    )


def _guided_confirm(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    if set(payload) != {"action", "session_path", "session_sha256", "confirmed"}:
        raise StudioRequestError(
            "REQUEST_INVALID", "guided confirmation fields are invalid"
        )
    if payload.get("confirmed") is not True:
        raise StudioRequestError(
            "CONFIRMATION_REQUIRED", "explicit confirmation is required"
        )
    session, source, grill = _guided_session(
        root, payload.get("session_path"), payload.get("session_sha256")
    )
    if (
        grill.get("questions")
        or grill.get("deferred_questions")
        or grill.get("status") != "ready_for_confirmation"
    ):
        raise StudioRequestError(
            "PRD_UNRESOLVED",
            "answer all current Grill questions before confirmation",
            409,
        )
    project = f"{session['project'][:27]}-confirmed-{session['source_sha256'][:8]}"
    _guided_path(root, f".factory/prd-grills/{project}")
    try:
        confirmed = grill_prd(
            source, root, mode=session["mode"], project=project, confirm=True
        )
    except ProductMissionError as exc:
        raise StudioRequestError(
            exc.code, str(exc), 409 if exc.code.endswith("EXISTS") else 400
        ) from exc
    confirmed_path = _guided_path(
        root, _guided_rel(root, Path(confirmed["path"])), required=True
    )
    confirmed_bytes = _guided_read(confirmed_path)
    confirmed_record = _guided_verified_grill(confirmed_path, confirmed_bytes)
    if (
        confirmed_record["source"]["sha256"] != session["source_sha256"]
        or "PRD_GRILL_SHARED_UNDERSTANDING_CONFIRMED" not in confirmed["markers"]
    ):
        raise StudioRequestError(
            "CONFIRMATION_INVALID", "confirmed Grill receipt failed verification", 409
        )
    core = {
        "schema": GUIDED_CONFIRMATION_SCHEMA,
        "confirmed": True,
        "session_path": payload["session_path"],
        "session_sha256": session["session_sha256"],
        "source_path": session["source_path"],
        "source_sha256": session["source_sha256"],
        "grill_path": session["grill_path"],
        "grill_sha256": session["grill_sha256"],
        "confirmed_grill_path": _guided_rel(root, confirmed_path),
        "confirmed_grill_sha256": _guided_digest(confirmed_bytes),
        "confirmed_grill_id": confirmed["grill_sha256"],
    }
    digest = _guided_digest(_guided_canonical(core))
    path = _guided_write(
        root,
        f".factory/studio-guided/{session['project']}/confirmations/{digest}.json",
        json.dumps({**core, "confirmation_sha256": digest}, sort_keys=True).encode(
            "utf-8"
        )
        + b"\n",
    )
    return {
        "schema": "factory.studio.guided-prd-confirmed.v1",
        "status": "confirmed",
        "confirmation": {"path": _guided_rel(root, path), "sha256": digest},
        "source_sha256": session["source_sha256"],
        "implementation_authorized": False,
    }


def _guided_confirmation(
    root: Path, payload: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any], Path]:
    confirmation = _guided_record(
        root,
        payload.get("confirmation_path"),
        payload.get("confirmation_sha256"),
        GUIDED_CONFIRMATION_SCHEMA,
        "confirmation_sha256",
        "CONFIRMATION_BINDING_INVALID",
    )
    _guided_shape(
        confirmation,
        {
            "schema",
            "confirmed",
            "session_path",
            "session_sha256",
            "source_path",
            "source_sha256",
            "grill_path",
            "grill_sha256",
            "confirmed_grill_path",
            "confirmed_grill_sha256",
            "confirmed_grill_id",
            "confirmation_sha256",
        },
    )
    if confirmation.get("confirmed") is not True:
        raise StudioRequestError(
            "CONFIRMATION_REQUIRED", "confirmation state is not true", 409
        )
    session, source, _ = _guided_session(
        root, confirmation["session_path"], confirmation["session_sha256"]
    )
    if any(
        confirmation.get(key) != session.get(key)
        for key in ("source_path", "source_sha256", "grill_path", "grill_sha256")
    ):
        raise StudioRequestError(
            "CONFIRMATION_BINDING_INVALID",
            "confirmation does not match the current PRD",
            409,
        )
    confirmed_path = _guided_path(
        root, confirmation["confirmed_grill_path"], required=True
    )
    confirmed_bytes = _guided_read(confirmed_path)
    if _guided_digest(confirmed_bytes) != confirmation.get("confirmed_grill_sha256"):
        raise StudioRequestError(
            "CONFIRMATION_INVALID", "confirmed Grill receipt failed verification", 409
        )
    confirmed = _guided_verified_grill(confirmed_path, confirmed_bytes)
    if (
        confirmed.get("status") != "confirmed"
        or confirmed.get("source", {}).get("sha256") != session["source_sha256"]
        or confirmed.get("grill_sha256") != confirmation.get("confirmed_grill_id")
    ):
        raise StudioRequestError(
            "CONFIRMATION_INVALID", "confirmed receipt is not bound to the source", 409
        )
    return confirmation, session, source


def _guided_compile_owner_executor(payload: dict[str, Any]) -> tuple[str, str]:
    owner, executor = (
        payload.get("owner", "local-studio-user"),
        payload.get("executor", "manual"),
    )
    if (
        not isinstance(owner, str)
        or not owner.strip()
        or len(owner) > 80
        or not isinstance(executor, str)
        or not executor.strip()
        or len(executor) > 64
    ):
        raise StudioRequestError(
            "REQUEST_INVALID", "owner/executor lengths are invalid"
        )
    return owner.strip(), executor.strip()


def _guided_compile_options(payload: dict[str, Any]) -> tuple[str, str, str]:
    required, optional = (
        {"action", "confirmation_path", "confirmation_sha256"},
        {"owner", "executor", "resolution_mode"},
    )
    if not required <= set(payload) or set(payload) - required - optional:
        raise StudioRequestError("REQUEST_INVALID", "guided compile fields are invalid")
    owner, executor = _guided_compile_owner_executor(payload)
    resolution = payload.get("resolution_mode", "human_approval")
    if not isinstance(resolution, str) or resolution not in RESOLUTION_MODES:
        raise StudioRequestError(
            "RESOLUTION_MODE_INVALID", "resolution mode is unsupported"
        )
    return owner, executor, resolution


def _guided_compile_graph(
    root: Path,
    session: dict[str, Any],
    source: Path,
    resolution: str,
    confirmation: dict[str, Any],
) -> dict[str, Any]:
    source_bytes = _guided_read(source, MAX_GUIDED_PRD_BYTES)
    if _guided_digest(source_bytes) != session["source_sha256"]:
        raise StudioRequestError(
            "SOURCE_BINDING_INVALID", "guided PRD changed before compile", 409
        )
    graph = compile_product_text(
        source_bytes.decode("utf-8"),
        root=Path(root),
        source_name=source.name,
        source_file=source,
        project=session["project"],
    )
    if graph["status"] != "ready":
        return {
            **_product_gap_response(graph, resolution),
            "guided_confirmation_sha256": confirmation["confirmation_sha256"],
        }
    return graph


def _guided_compile_ready(
    root: Path,
    graph: dict[str, Any],
    owner: str,
    executor: str,
    resolution: str,
    confirmation: dict[str, Any],
    session: dict[str, Any],
) -> dict[str, Any]:
    try:
        slices, mission = _first_product_mission(Path(root), graph, owner, executor)
    except ProductMissionError as exc:
        raise StudioRequestError(
            exc.code, str(exc), 409 if exc.code.endswith("EXISTS") else 400
        ) from exc
    response = _planned_product_mission_response(graph, slices, mission, resolution)
    response["guided_confirmation_sha256"] = confirmation["confirmation_sha256"]
    response["guided_source_sha256"] = session["source_sha256"]
    return response


def _guided_compile(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    owner, executor, resolution = _guided_compile_options(payload)
    confirmation, session, source = _guided_confirmation(root, payload)
    try:
        graph = _guided_compile_graph(root, session, source, resolution, confirmation)
    except ProductMissionError as exc:
        raise StudioRequestError(
            exc.code, str(exc), 409 if exc.code.endswith("EXISTS") else 400
        ) from exc
    if graph.get("status") != "ready":
        return graph
    return _guided_compile_ready(
        root, graph, owner, executor, resolution, confirmation, session
    )


def _guided_spec_draft(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    from inspect import signature
    from tempfile import TemporaryDirectory

    if set(payload) != {"action", "name", "prompt"}:
        raise StudioRequestError("REQUEST_INVALID", "spec draft fields are invalid")
    prompt = payload["prompt"]
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 4096:
        raise StudioRequestError(
            "SOURCE_INVALID", "enter an outcome of up to 4096 characters"
        )
    name = _output_name(payload, prompt)
    _contained_output(root, name)
    spec_name, plan_name = f"specs/{name}.md", f"plans/{name}.md"
    if any(_guided_path(root, path).exists() for path in (spec_name, plan_name)):
        raise StudioRequestError(
            "DRAFT_EXISTS", "Edit the existing draft or choose another name", 409
        )
    try:
        from specline.scaffold import new_feature
    except ImportError as exc:
        raise StudioRequestError(
            "SPECLINE_REQUIRED", "install SpecLine with outcome draft support", 409
        ) from exc
    try:
        with TemporaryDirectory(prefix="factory-specline-") as temporary:
            options = (
                {"outcome": prompt}
                if "outcome" in signature(new_feature).parameters
                else {}
            )
            spec, plan = new_feature(Path(temporary), name, **options)
            spec_bytes = spec.read_bytes()
            if not options:
                description = "\n".join(
                    f"> {line}" for line in prompt.strip().splitlines()
                )
                spec_bytes += f"\n## Outcome for review\n{description}\n".encode(
                    "utf-8"
                )
            plan_bytes = plan.read_bytes()
        spec = _guided_write(root, spec_name, spec_bytes)
        plan = _guided_write(root, plan_name, plan_bytes)
    except FileExistsError as exc:
        raise StudioRequestError(
            "DRAFT_EXISTS", "edit the existing draft or choose another name", 409
        ) from exc
    except (OSError, ValueError) as exc:
        raise StudioRequestError("DRAFT_FAILED", str(exc), 409) from exc
    return {
        "feature": name,
        "state": "draft",
        "spec": _guided_rel(root, spec),
        "plan": _guided_rel(root, plan),
        "next_argv": ["specline", "strict", name, "--root", str(root.resolve())],
    }


def _prestige_intake_for_studio(root: Path, feature: str) -> dict:
    from .intake_grill import verify_prestige_intake

    try:
        return verify_prestige_intake(root, feature)
    except ProductMissionError as error:
        raise StudioRequestError(error.code, str(error), 409) from error


def scaffold_prestige(root: Path, feature: str) -> dict:
    """Generate one local Prestige draft only after the project's intake passes."""
    import tempfile
    from .assembly_process import run_cli_detailed

    intake = _prestige_intake_for_studio(root, feature)
    relative = f"design/{feature}.html"
    path = _guided_path(root, relative)
    if path.exists():
        raise StudioRequestError(
            "DESIGN_EXISTS", f"Edit or verify the existing {relative}", 409
        )
    with tempfile.TemporaryDirectory(prefix="factory-prestige-") as work:
        generated = Path(work) / "draft.html"
        result = run_cli_detailed(
            "prestige", ["scaffold", str(generated)], Path(work), timeout=30
        )
        if not result["ok"]:
            raise StudioRequestError(
                "PRESTIGE_GENERATION_FAILED", "Prestige scaffold did not complete", 409
            )
        source = _guided_read(generated, 256 * 1024)
    if _prestige_intake_for_studio(root, feature) != intake:
        raise StudioRequestError(
            "INTAKE_DRIFT", "Intake changed during design generation", 409
        )
    _guided_write(root, relative, source)
    return {
        "feature": feature,
        "path": relative,
        "source_sha256": _guided_digest(source),
        "intake": intake,
        "state": "draft",
        "next_argv": [
            "factory",
            "studio",
            "--verify-prestige",
            feature,
            "--root",
            str(root.resolve()),
        ],
    }


def verify_prestige_design(
    root: Path, feature: str, browser_receipt: str | None = None
) -> dict:
    """Bind live design files, both native challenges, and optional browser evidence."""
    from .full_stack_ux_harness import (
        _visual_binding,
        _visual_prestige,
        _visual_prestige_findings,
        verify_visual_behavior_receipt,
    )
    from prestige_design.challenge import challenge_html

    intake = _prestige_intake_for_studio(root, feature)
    bindings = {}
    for key, relative in (
        ("html", f"design/{feature}.html"),
        ("contract", "DESIGN.md"),
    ):
        path = _guided_path(root, relative, required=True)
        bindings[key] = {
            "path": relative,
            "sha256": _guided_digest(_guided_read(path, 256 * 1024)),
        }
    bindings["css"] = []
    design = _visual_prestige(root.resolve(), bindings)
    findings = _visual_prestige_findings(design, bindings)
    source = _visual_binding(root.resolve(), bindings["html"]).read_text(
        encoding="utf-8"
    )
    challenge = challenge_html(source)
    if challenge["passed"] is not True:
        findings.append(
            {
                "code": "PRESTIGE_SOURCE_CHALLENGE_FAILED",
                "message": "Review the baseline and surviving source mutants",
            }
        )
    browser = None
    if browser_receipt:
        browser = verify_visual_behavior_receipt(root, browser_receipt)
        if browser["decision"] != "PASS" or not _prestige_browser_binding_matches(
            bindings, (browser.get("prestige") or {}).get("bindings") or {}
        ):
            raise StudioRequestError(
                "PRESTIGE_BROWSER_MISMATCH",
                "Browser receipt must pass on the same HTML and tokens",
                409,
            )
        browser = {
            "path": _guided_rel(root, Path(browser["path"])),
            "sha256": browser["receipt_sha256"],
        }
    misses = _prestige_misses(design, challenge)
    scorecard = _prestige_scorecard(design, challenge, misses)
    data = {
        "schema": "factory.prestige-workflow.v1",
        "intake": intake,
        "design": design,
        "source_challenge": challenge,
        "ranked_misses": misses,
        "scorecard": scorecard,
        "browser": browser,
        "passed": not findings,
        "findings": findings,
    }
    encoded = (json.dumps(data, sort_keys=True) + "\n").encode("utf-8")
    path = f".factory/prestige/{feature}-{_guided_digest(encoded)}.json"
    _guided_write(root, path, encoded)
    return {**data, "path": path}


def _prestige_scorecard(
    design: dict, challenge: dict, misses: list[dict]
) -> dict[str, Any]:
    tokens = design.get("tokens") or {}
    checked = int(tokens.get("n_checked") or 0)
    passed_tok = int(tokens.get("n_passed") or 0)
    token_rate = round((passed_tok / checked) * 100) if checked else 100
    src_total = int(challenge.get("mutants_total") or 0)
    src_killed = int(challenge.get("mutants_killed") or 0)
    mut = design.get("mutations") or {}
    tok_total = int(mut.get("mutants_total") or len(mut.get("mutations") or []))
    tok_killed = int(
        mut.get("mutants_killed")
        or sum(1 for row in (mut.get("mutations") or []) if row.get("killed"))
    )
    src_rate = round((src_killed / src_total) * 100) if src_total else 100
    tok_mut_rate = round((tok_killed / tok_total) * 100) if tok_total else 100
    overall = round((token_rate + src_rate + tok_mut_rate) / 3)
    grade = (
        "A"
        if overall >= 88
        else "B"
        if overall >= 75
        else "C"
        if overall >= 60
        else "D"
        if overall >= 45
        else "F"
    )
    return {
        "overall_score": overall,
        "grade": grade,
        "token_pass_rate": token_rate,
        "source_mutants_killed": src_killed,
        "source_mutants_total": src_total,
        "token_mutants_killed": tok_killed,
        "token_mutants_total": tok_total,
        "top_fixes": [m.get("remediation") or m.get("check") for m in misses[:5]],
    }


def _appforge_brick_summary(root: Path) -> dict[str, Any]:
    af_dir = Path(root) / ".factory" / "appforge"
    if not af_dir.is_dir():
        return {
            "present": False,
            "dossier_done": 0,
            "dossier_total": 8,
            "completion_pct": 0,
            "candidate": None,
            "top_blockers": [],
            "next_command": "factory appforge init --help",
        }
    try:
        from .appforge_design import appforge_readiness_summary

        summary = appforge_readiness_summary(Path(root))
        dossier = summary.get("dossier") or {}
        next_step = summary.get("next") or {}
        argv = next_step.get("argv")
        next_cmd = (
            " ".join(argv)
            if isinstance(argv, list) and argv
            else "factory appforge status"
        )
        return {
            "present": True,
            "dossier_done": int(dossier.get("done", 0)),
            "dossier_total": int(dossier.get("total", 8)),
            "completion_pct": int(dossier.get("completion_pct", 0)),
            "supporting": summary.get("supporting"),
            "candidate": summary.get("candidate"),
            "top_blockers": summary.get("top_blockers") or [],
            "next_command": next_cmd,
        }
    except Exception:
        return {
            "present": True,
            "dossier_done": 0,
            "dossier_total": 8,
            "completion_pct": 0,
            "candidate": None,
            "top_blockers": [],
            "next_command": "factory appforge status",
        }


def _prestige_brick_summary(root: Path) -> dict[str, Any]:
    candidates: list[Path] = []
    for folder in (Path(root) / ".factory" / "prestige", Path(root) / ".prestige"):
        if folder.is_dir():
            candidates.extend(folder.glob("*.json"))
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    for path in candidates[:20]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        if data.get("schema") == "factory.prestige-workflow.v1":
            sc = data.get("scorecard") or _prestige_scorecard(
                data.get("design") or {},
                data.get("source_challenge") or {},
                data.get("ranked_misses") or [],
            )
            return {
                "present": True,
                "latest_feature": path.stem.rsplit("-", 1)[0],
                "passed": bool(data.get("passed")),
                "next_command": f"prestige review design/{path.stem.rsplit('-', 1)[0]}.html",
                **sc,
            }
        if data.get("schema") == "prestige.critique.v1":
            return {
                "present": True,
                "latest_feature": path.stem,
                "passed": bool(data.get("passed")),
                "overall_score": int(data.get("overall_score") or 0),
                "grade": data.get("grade") or "-",
                "token_pass_rate": None,
                "source_mutants_killed": None,
                "source_mutants_total": None,
                "top_fixes": [f.get("fix") for f in (data.get("findings") or [])[:5]],
                "next_command": "prestige review --strict <html-file>",
            }
    return {
        "present": False,
        "latest_feature": None,
        "passed": None,
        "overall_score": None,
        "grade": None,
        "token_pass_rate": None,
        "source_mutants_killed": None,
        "source_mutants_total": None,
        "top_fixes": [],
        "next_command": "prestige review --help",
    }


def _prestige_browser_binding_matches(expected: dict, observed: dict) -> bool:
    return observed.get("css") == expected["css"] and all(
        (observed.get(label) or {}).get(field) == expected[label][field]
        for label in ("html", "contract")
        for field in ("path", "sha256")
    )


def _prestige_misses(design: dict, challenge: dict) -> list[dict]:
    misses = [
        {
            "priority": 1,
            "check": mutant["unit"],
            "evidence": mutant["evidence"],
            "remediation": f"Strengthen source rule check for '{mutant['unit']}' ({mutant['evidence']}).",
        }
        for mutant in challenge["mutations"]
        if not mutant["killed"]
    ]
    misses.extend(
        {
            "priority": 2,
            "check": f"{mutant['group']}:{mutant['token']}",
            "evidence": mutant["failure_class"],
            "remediation": f"Exercise design token {mutant['group']}:{mutant['token']} in HTML/CSS ({mutant['failure_class']}).",
        }
        for mutant in design["mutations"]["mutations"]
        if not mutant["killed"]
    )
    return sorted(misses, key=lambda row: (row["priority"], row["check"]))


def _guided_prestige_scaffold(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    feature = payload.get("feature")
    if set(payload) != {"action", "feature"} or not isinstance(feature, str):
        raise StudioRequestError("REQUEST_INVALID", "Prestige scaffold needs a feature")
    return scaffold_prestige(root, feature)


def product_grill_from_studio(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Handle the local spec draft, Grill, answer, confirmation and compile stages."""
    handlers = {
        "product-grill-start": _guided_start,
        "product-grill-answer": _guided_answer,
        "product-grill-plan-slice": _guided_plan_slice,
        "product-grill-resume": _guided_resume,
        "product-grill-confirm": _guided_confirm,
        "product-guided-compile": _guided_compile,
        "specline-draft": _guided_spec_draft,
        "prestige-scaffold": _guided_prestige_scaffold,
    }
    action = payload.get("action")
    handler = handlers.get(action) if isinstance(action, str) else None
    if handler is None:
        raise StudioRequestError("ACTION_UNSUPPORTED", "unknown guided product action")
    return handler(root, payload)


def _validated_product_mission_request(
    root: Path, payload: dict[str, Any]
) -> tuple[str, str, str, str, str]:
    """Validate the user-controlled values used to compile a product mission."""
    action = str(payload.get("action", ""))
    if action in FORBIDDEN_ACTIONS:
        raise StudioRequestError(
            "ACTION_FORBIDDEN", f"Studio cannot perform {action}", 403
        )
    if action != "product-mission":
        raise StudioRequestError(
            "ACTION_UNSUPPORTED", "product endpoint requires product-mission"
        )
    prompt = payload.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        raise StudioRequestError("SOURCE_REQUIRED", "PRD must be a non-empty string")
    name = _output_name(payload, prompt)
    _contained_output(root, name)  # Validate the user-controlled project slug.
    owner = (
        str(payload.get("owner", "local-studio-user")).strip() or "local-studio-user"
    )
    executor = str(payload.get("executor", "manual"))
    resolution_mode = str(payload.get("resolution_mode", "human_approval"))
    if resolution_mode not in RESOLUTION_MODES:
        raise StudioRequestError(
            "RESOLUTION_MODE_INVALID",
            f"resolution mode must be one of {', '.join(sorted(RESOLUTION_MODES))}",
        )
    return prompt, name, owner, executor, resolution_mode


def _product_gap_response(
    graph: dict[str, Any], resolution_mode: str
) -> dict[str, Any]:
    """Return actionable, human-owned feedback for an incomplete PRD."""
    items = [
        {
            "id": f"resolve-{gap['code'].lower().replace('_', '-')}",
            "code": gap["code"],
            "severity": gap["severity"],
            "why": gap["message"],
            "next_action": gap["message"],
            "auto_resolvable": False,
            "approval_required": True,
        }
        for gap in graph["gaps"]
    ]
    return {
        "schema": "factory.studio.product_mission.v1",
        "status": "needs_input",
        "graph": graph,
        "mission": None,
        "resolution": {
            "mode": resolution_mode,
            "status": "human_input_required",
            "auto_resolved": [],
            "items": items,
            "why_auto_stopped": "Product facts, UX intent, and acceptance criteria cannot be invented by safe auto-resolution.",
            "next_action": "Add the listed facts to the PRD and compile again.",
        },
        "studio_marker": "STUDIO_PRODUCT_MISSION_CONTAINED",
    }


def _first_product_mission(
    root: Path, graph: dict[str, Any], owner: str, executor: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Plan the product graph and return its first dependency-ready mission."""
    slices = plan_value_slices(Path(graph["path"]), root)
    ready = [
        item
        for item in slices["slices"]
        if not item["depends_on"] and not item.get("blocked_by")
    ]
    if not ready:
        raise ProductMissionError(
            "MISSION_DEPENDENCY_CYCLE", "no dependency-ready value slice is available"
        )
    mission = create_mission(
        Path(slices["path"]), ready[0]["id"], root, owner, executor
    )
    mission["spec_draft"] = _product_spec_draft(root, graph, mission)
    return slices, mission


def _product_spec_draft(root: Path, graph: dict, mission: dict) -> dict[str, Any]:
    """Project the existing mission intent packet into editable SpecLine Markdown."""
    feature = mission["id"]
    packet = mission.get("task_packet")
    if packet is None:
        context = mission["context_packet"]
        packet = {
            "packet_sha256": mission["mission_sha256"],
            "requirements": context["requirements"],
            "acceptance_examples": [
                item
                for item in graph["acceptance"]
                if item["id"] in context["acceptance_refs"]
            ],
            "non_goals": graph.get("non_goals", []),
        }
    relative = f"specs/{feature}.md"
    path = _guided_path(root, relative)
    binding = f"<!-- Product intent SHA-256: {packet['packet_sha256']} -->"
    if path.exists():
        draft = _guided_read(path, MAX_GUIDED_PRD_BYTES).decode("utf-8")
        if binding not in draft.splitlines():
            raise StudioRequestError(
                "DRAFT_EXISTS", f"{relative} belongs to a different intent packet", 409
            )
    else:
        lines = [
            f"# Spec: {feature}",
            "Status: draft",
            "",
            binding,
            "",
            "## MUST — Product intent",
            "",
            "### Requirements (EARS)",
            "",
        ]
        lines.extend(map(spec_requirement, packet["requirements"]))
        lines.extend(("", "### Acceptance criteria (Gherkin)", "", "```gherkin"))
        for example in packet["acceptance_examples"]:
            lines.append(f"Scenario: {example['id']} {example['title']}")
            lines.extend(f"  {step}" for step in example["steps"])
            lines.append("")
        lines.extend(("```", "", "## SHOULD — Evidence obligations", ""))
        lines.extend(
            f"- `{item['id']}` — {item['description']}"
            for item in mission["completion_contract"]["criteria"]
        )
        lines.extend(("", "## SHOULD NOT — Non-goals", ""))
        lines.extend(
            packet.get("non_goals") or ["Review and declare non-goals before approval."]
        )
        _guided_write(root, relative, ("\n".join(lines) + "\n").encode("utf-8"))
    return {
        "feature": feature,
        "path": relative,
        "intent_sha256": packet["packet_sha256"],
        "next_argv": ["specline", "strict", feature, "--root", str(root.resolve())],
    }


def _planned_product_mission_response(
    graph: dict[str, Any],
    slices: dict[str, Any],
    mission: dict[str, Any],
    resolution_mode: str,
) -> dict[str, Any]:
    """Project the bounded, approval-ready product mission response."""
    return {
        "schema": "factory.studio.product_mission.v1",
        "status": "planned",
        "graph": graph,
        "slices": slices,
        "mission": mission,
        "resolution": {
            "mode": resolution_mode,
            "status": "nothing_safe_to_resolve",
            "auto_resolved": [],
            "items": [],
            "next_action": "Review the bounded mission and record an execution decision.",
        },
        "approval": {
            "schema": "factory.studio.approval_ready.v1",
            "state": "ready_for_human_decision",
            "owner": mission["owner"],
            "mission_path": mission["path"],
            "slice_id": mission["slice_id"],
            "risk": mission["slice"]["risk"],
            "budgets": mission["budgets"],
            "completion_criteria": mission["completion_contract"]["criteria"],
            "decisions": ["approved_execution", "deferred", "rejected"],
            "authority_after_approval": {
                "execute_bounded_mission": True,
                "merge": False,
                "publish": False,
                "deploy": False,
                "external_message": False,
                "connector_grant": False,
            },
        },
        "studio_marker": "STUDIO_PRODUCT_MISSION_CONTAINED",
    }


def create_product_mission_from_studio(
    root: Path, payload: dict[str, Any]
) -> dict[str, Any]:
    """Legacy compatibility endpoint; guided clients must use product-grill."""
    prompt, name, owner, executor, resolution_mode = _validated_product_mission_request(
        root, payload
    )
    try:
        graph = compile_product_text(
            prompt, root=Path(root), source_name="studio-prd.md", project=name
        )
        if graph["status"] != "ready":
            return {
                **_product_gap_response(graph, resolution_mode),
                "compatibility_path": "legacy-product-mission-v1",
            }
        slices, mission = _first_product_mission(Path(root), graph, owner, executor)
    except ProductMissionError as exc:
        status = 409 if exc.code.endswith("EXISTS") else 400
        raise StudioRequestError(exc.code, exc.message, status) from exc
    return {
        **_planned_product_mission_response(graph, slices, mission, resolution_mode),
        "compatibility_path": "legacy-product-mission-v1",
    }


def decide_product_mission_from_studio(
    root: Path, payload: dict[str, Any]
) -> dict[str, Any]:
    """Record an actionable human decision for one contained mission."""
    if str(payload.get("action", "")) != "mission-decision":
        raise StudioRequestError(
            "ACTION_UNSUPPORTED", "mission decision endpoint requires mission-decision"
        )
    mission_value = payload.get("mission")
    if not isinstance(mission_value, str) or not mission_value.strip():
        raise StudioRequestError("MISSION_REQUIRED", "mission path is required")
    mission = Path(mission_value).resolve()
    root = Path(root).resolve()
    try:
        mission.relative_to(root)
    except ValueError as exc:
        raise StudioRequestError(
            "PATH_REJECTED", "mission must be beneath the Studio root", 403
        ) from exc
    try:
        mission_bytes = _guided_read(mission, 1024 * 1024)
        receipt = decide_mission(
            mission,
            root,
            owner=str(payload.get("owner", "")),
            decision=str(payload.get("decision", "")),
            rationale=str(payload.get("rationale", "")),
        )
        return {
            **receipt,
            "agent_handoff": _mission_agent_handoff(mission, mission_bytes, receipt),
        }
    except ProductMissionError as exc:
        raise StudioRequestError(exc.code, exc.message, 400) from exc


def _mission_agent_handoff(
    mission_path: Path, mission_bytes: bytes, decision: dict[str, Any]
) -> dict[str, Any] | None:
    """Expose the exact approved packet without dispatching an executor."""
    if decision["decision"] != "approved_execution":
        return None
    if hashlib.sha256(mission_bytes).hexdigest() != decision["mission"]["file_sha256"]:
        raise StudioRequestError(
            "MISSION_INPUT_DRIFT", "mission changed during approval"
        )
    mission = json.loads(mission_bytes)
    return {
        "schema": "factory.studio.agent-handoff.v1",
        "state": "approved_needs_candidate_binding",
        "executor": mission["executor"],
        "mission": decision["mission"],
        "decision": {"path": decision["path"], "sha256": decision["decision_sha256"]},
        "verify_argv": ["factory", "mission", "verify", str(mission_path), "--json"],
        "candidate_binding": {
            "declaration_schema": "factory.mission.candidate-declaration.v1",
            "bind_command": "factory mission bind-candidate",
            "verify_command": "factory mission verify-candidate",
            "repair_command": "factory mission execute-repair",
            "repair_prerequisite": "Separate exact patch/scope/check approval and docker-linux profile; never synthesize repair approval from this handoff.",
            "required_fields": [
                "schema",
                "workspace",
                "base_commit",
                "paths",
                "interfaces",
                "profiles",
                "commands",
                "audit_lanes",
            ],
            "operator_input_required": False,
            "execution_authorized": False,
        },
        "instructions": [
            "Verify the mission and execution decision against their bound hashes before work.",
            "Inspect the candidate repository and declare exact permitted paths, interfaces and execution profiles before edits.",
            "Use factory mission bind-candidate with the approved decision and declaration, then factory mission verify-candidate before editing. A binding is a snapshot, not an executor or sandbox.",
            "Implement only this slice within its budgets; run each applicable audit lane and independent acceptance checks.",
            "Record failures and actionable repair evidence; stop on drift, missing authority or exhausted budget.",
            "Return the running preview and hash-bound completion evidence. Merge, publication, deployment and external effects require separate approval.",
        ],
        "acceptance_guidance": {
            "purpose": "Turn the confirmed PRD and mission acceptance criteria into concrete expected behavior before implementation.",
            "starter_scenarios": [
                "Open the main screen and confirm its expected content and available actions.",
                "Complete the main task with valid input and confirm the expected result.",
                "Reload and confirm saved work remains available when persistence is required.",
                "Submit invalid input and confirm a clear recovery path without losing valid work.",
                "When accounts or workspaces apply, confirm one account cannot see another account's data.",
            ],
            "custom_scenarios": "Add product-specific scenarios from the confirmed PRD; mark account isolation not applicable when the product has no account or workspace boundary.",
            "protocol": [
                "Use isolated, disposable test data; never use real user data.",
                "Bind the exact candidate and build before browser, API, or device runs; record their identities.",
                "For each scenario record reproducible steps, screenshots where visual behavior matters, state assertions, and failure evidence.",
                "Rerun failed and impacted checks only, then review their fresh evidence.",
                "Invalidate prior results whenever the candidate changes and bind the new candidate before rerunning.",
                "Make bounded repairs only with the exact required approval; stop when approval or a capable executor is unavailable.",
                "This handoff does not provide a runner or preview; do not claim either is available unless one is actually provided.",
            ],
        },
        "task_packet": mission["task_packet"],
        "dispatched": False,
    }


def authorize_graph_ops_from_studio(
    root: Path, payload: dict[str, Any]
) -> dict[str, Any]:
    """Record a named human authorization that stays bounded to one graph node."""
    try:
        return create_graph_authorization(root, payload)
    except GraphAuthorizationError as exc:
        raise StudioRequestError(
            exc.code,
            str(exc),
            409 if exc.code.endswith(("REPLAY", "STALE", "EXPIRED")) else 400,
        ) from exc


def run_graph_ops_reality_check_from_studio(
    root: Path, payload: dict[str, Any]
) -> dict[str, Any]:
    """Consume one local authorization to re-run one sealed Reality Check."""
    if set(payload) != {"authorization"} or not isinstance(
        payload.get("authorization"), str
    ):
        raise StudioRequestError(
            "GRAPH_AUTHORIZATION_INVALID",
            "execution request must contain exactly authorization",
        )
    try:
        return run_authorized_reality_check(root, Path(payload["authorization"]))
    except GraphAuthorizationError as exc:
        raise StudioRequestError(
            exc.code,
            str(exc),
            409
            if exc.code.endswith(
                ("REPLAY", "STALE", "EXPIRED", "EXECUTABLE", "IN_PROGRESS")
            )
            else 400,
        ) from exc


def journey_from_studio(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Operate a bound local journey only through explicit token-protected actions."""
    from .app_builder import studio_journey

    if (
        not isinstance(payload.get("binding_path"), str)
        or not isinstance(payload.get("owner"), str)
        or payload.get("action")
        not in {"status", "plan", "execute", "preview", "repair"}
    ):
        raise StudioRequestError(
            "JOURNEY_REQUEST_INVALID",
            "Choose a current agent binding and supported action.",
        )
    try:
        return studio_journey(root, payload)
    except (ProductMissionError, ValueError, OSError) as exc:
        raise StudioRequestError(
            "JOURNEY_ACTION_REJECTED",
            "Candidate or action evidence is invalid; verify the binding and exact approval.",
            409,
        ) from exc


def _studio_html(token: str) -> str:
    target_buttons = "".join(
        f'''<label class="target"><input type="radio" name="target" value="{key}" {"checked" if key == "web" else ""}>
<span><strong>{value["label"]}</strong><small>{value["summary"]}</small></span></label>'''
        for key, value in TARGETS.items()
    )
    target_inventory_json = json.dumps(TARGETS, separators=(",", ":"))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Factory Studio</title><link rel="icon" href="/favicon.ico">
<style>
:root {{ color-scheme: light; --ink:#183d34; --muted:#51645c; --line:#d6dfd4; --accent:#165c46; --accent-dark:#0e3b2c; --wash:#e6eee5; --paper:#f7f6ef; --blue:#1d4ed8; --green:#166534; --orange:#c2410c; --radius:16px; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:Inter,ui-sans-serif,system-ui,sans-serif; line-height:1.65; color:var(--ink); background:var(--paper); }}
h1,h2,h3 {{ letter-spacing:-.02em; }}
a {{ color:var(--accent); }}
.topbar {{ min-height:64px; display:flex; align-items:center; justify-content:space-between; gap:16px; padding:0 5vw; color:#ffffff; background:var(--accent-dark); }}
.topbar strong {{ font-size:17px; }}
.topbar span {{ color:#b9d8c9; font-size:16px; }}
.topbar a {{ color:#eaf5ee; font-weight:700; text-decoration:none; padding:8px 16px; border:1px solid rgba(255,255,255,.28); border-radius:999px; }}
.topbar a:hover {{ background:rgba(255,255,255,.1); }}
main {{ width:min(1180px,90vw); margin:0 auto; padding:44px 0 72px; }}
.intro {{ display:grid; grid-template-columns:1fr auto; gap:28px; align-items:end; padding-bottom:32px; border-bottom:1px solid var(--line); }}
.eyebrow {{ margin:0; color:var(--muted); font-size:.78rem; font-weight:750; letter-spacing:.14em; text-transform:uppercase; }}
h1 {{ margin:10px 0 0; font-size:clamp(1.9rem,3.6vw,2.6rem); line-height:1.5; letter-spacing:-.03em; max-width:24ch; }}
.boundary {{ padding:14px 18px; border:1px solid var(--line); border-left:4px solid var(--accent); border-radius:12px; background:var(--wash); font-size:16px; max-width:46ch; }}
form {{ margin-top:32px; display:grid; gap:24px; }}
fieldset {{ border:0; padding:0; margin:0; }}
legend,label {{ font-weight:700; }}
.modes {{ display:inline-flex; flex-wrap:wrap; gap:4px; padding:4px; border:1px solid var(--line); border-radius:999px; background:#ffffff; }}
.mode {{ padding:9px 16px; border:0; border-radius:999px; color:var(--ink); background:transparent; font-weight:600; }}
.mode:hover:not(:disabled) {{ background:var(--wash); }}
.mode.active {{ color:#ffffff; background:var(--accent); }}
.hidden {{ display:none!important; }}
.targets {{ margin-top:12px; display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; }}
.target {{ min-height:126px; display:flex; gap:10px; padding:18px; border:1px solid var(--line); border-radius:var(--radius); background:#ffffff; cursor:pointer; }}
.target:hover {{ border-color:#b7c8bb; }}
.target:has(input:checked) {{ border-color:var(--accent); background:var(--wash); box-shadow:inset 0 0 0 1px var(--accent); }}
.target small {{ display:block; margin-top:8px; color:var(--muted); line-height:1.6; font-weight:400; }}
.inputs {{ display:grid; grid-template-columns:2fr repeat(3,minmax(0,1fr)); gap:16px; }}
.field {{ display:grid; gap:8px; }}
input[type=text],input[type=number],select,textarea {{ width:100%; border:1px solid #b7c8bb; border-radius:10px; padding:12px 14px; background:#ffffff; color:var(--ink); font:inherit; }}
input:focus-visible,select:focus-visible,textarea:focus-visible {{ outline:3px solid rgba(22,92,70,.35); outline-offset:1px; border-color:var(--accent); }}
textarea {{ min-height:180px; resize:vertical; }}
button {{ justify-self:start; border:0; border-radius:10px; padding:13px 20px; color:#ffffff; background:var(--accent); font-weight:700; cursor:pointer; }}
button {{ transition:transform .15s ease,box-shadow .15s ease,background-color .15s ease; }}
button:hover:not(:disabled) {{ transform:translateY(-1px); box-shadow:0 5px 14px rgba(14,59,44,.18); background:#1a6b52; }}
button:disabled {{ opacity:.55; cursor:wait; }}
.mode {{ box-shadow:none; transition:none; }}
.mode:hover:not(:disabled) {{ transform:none; box-shadow:none; }}
.mode.active:hover:not(:disabled) {{ background:var(--accent); }}
#result {{ min-height:48px; padding:16px 18px; border:1px solid var(--line); border-radius:12px; background:#ffffff; white-space:pre-wrap; font:16px/1.65 ui-monospace,SFMono-Regular,Consolas,monospace; }}
.error {{ color:#991b1b; border-color:#fecaca!important; background:#fff1f2!important; }}
.decision-bar {{ display:flex; flex-wrap:wrap; gap:8px; margin-top:14px; }}
.decision-bar button {{ padding:9px 12px; }}
.decision-bar .defer {{ color:#78350f; background:#fef3c7; }}
.decision-bar .reject {{ color:#991b1b; background:#fee2e2; }}
.result-title {{ margin:0 0 8px; font:700 16px/1.4 Inter,ui-sans-serif,system-ui,sans-serif; }}
.result-row {{ margin:6px 0; color:var(--muted); font:16px/1.6 Inter,ui-sans-serif,system-ui,sans-serif; }}
.resolution-list {{ display:grid; gap:8px; margin-top:12px; }}
.resolution-item {{ padding:10px 12px; border-left:3px solid var(--orange); border-radius:0 8px 8px 0; background:#fff7ed; font:16px/1.6 Inter,ui-sans-serif,system-ui,sans-serif; }}
.dashboard {{ margin-top:28px; }}
.stats {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:14px; }}
.stat {{ min-height:104px; padding:18px 20px; border:1px solid var(--line); border-radius:var(--radius); background:#ffffff; box-shadow:0 1px 2px rgba(24,61,52,.05); }}
.stat small {{ display:block; color:var(--muted); font-size:.76rem; font-weight:750; letter-spacing:.1em; text-transform:uppercase; }}
.stat strong {{ display:block; margin-top:10px; font-size:1.65rem; letter-spacing:-.02em; }}
.dash-group {{ margin-top:40px; }}
.dash-group-title {{ margin:0 0 4px; font-size:.8rem; font-weight:750; letter-spacing:.14em; text-transform:uppercase; color:var(--muted); }}
.dash-group-hint {{ margin:0 0 6px; color:var(--muted); font-size:16px; max-width:75ch; }}
.dash-grid {{ display:grid; grid-template-columns:1.2fr 1fr; gap:16px; margin-top:16px; }}
.panel {{ padding:22px 24px; border:1px solid var(--line); border-radius:var(--radius); background:#ffffff; box-shadow:0 1px 2px rgba(24,61,52,.05); }}
.panel h2 {{ margin:0 0 12px; font-size:1.15rem; }}
.panel h3 {{ margin:0 0 10px; font-size:1.05rem; }}
.data-list {{ display:grid; gap:8px; }}
.data-list:empty::after {{ content:"Loading local records…"; color:var(--muted); font-size:16px; }}
details.fold summary {{ cursor:pointer; color:var(--muted); font-size:16px; font-weight:600; letter-spacing:.04em; text-transform:uppercase; list-style:none; padding:4px 0; }}
details.fold summary::-webkit-details-marker {{ display:none; }}
details.fold summary::before {{ content:"▸ "; color:var(--accent); }}
details.fold[open] summary::before {{ content:"▾ "; }}
details.fold summary:hover {{ color:var(--ink); }}
.data-row {{ display:flex; justify-content:space-between; gap:16px; padding:9px 0; border-bottom:1px solid #e7ede4; color:var(--muted); font-size:16px; }}
.data-row strong {{ color:var(--ink); text-align:right; }}
.data-row-actions {{ align-items:center; }}
.mini-actions {{ display:flex; flex-wrap:wrap; justify-content:flex-end; gap:6px; }}
.mini-actions button {{ padding:7px 10px; font-size:16px; border-radius:8px; }}
.empty-data {{ color:var(--muted); font-size:16px; }}
.muted {{ color:var(--muted); font-size:16px; }}
.wide-panel {{ grid-column:1/-1; }}
.delivery-step {{ display:grid; gap:8px; margin-top:14px; padding:14px; border:1px solid #dce8df; border-radius:10px; background:#f5f8f4; }}
.delivery-step[hidden] {{ display:none; }}
.delivery-step .mini-actions {{ justify-content:flex-start; }}
.delivery-step code {{ overflow-wrap:anywhere; }}
.delivery-step p {{ margin:0; }}
.delivery-state[data-state="verified"] {{ color:#12604b; font-weight:650; }}
.delivery-state[data-state="blocked"],.delivery-state[data-state="drifted"] {{ color:#852b22; font-weight:650; }}
.live-dot {{ display:inline-block; width:8px; height:8px; margin-right:7px; border-radius:50%; background:#22c55e; }}
.memory-studio-flow {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:10px; margin-top:14px; }}
.memory-studio-step {{ min-height:104px; padding:14px; border:1px solid #b9cbe0; border-radius:12px; background:linear-gradient(145deg,#f8fbff,#eef5ff); }}
.memory-studio-step[data-state="blocking"] {{ border-color:#fca5a5; background:#fff1f2; }}
.memory-studio-step[data-state="required"],.memory-studio-step[data-state="review"] {{ border-color:#f5c46a; background:#fffbeb; }}
.memory-studio-step[data-state="ready"] {{ border-color:#86d2a5; background:#ecfdf5; }}
.memory-studio-step strong,.memory-studio-step span {{ display:block; }}
.memory-studio-step span {{ margin-top:6px; color:var(--muted); font-size:16px; line-height:1.6; }}
.memory-studio-actions {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px; margin-top:12px; }}
.memory-studio-action {{ padding:14px; border:1px solid #bfdbfe; border-left:4px solid #3b82f6; border-radius:12px; background:#f8fbff; }}
.memory-studio-action[data-severity="blocking"] {{ border-color:#fca5a5; border-left-color:#dc2626; background:#fff1f2; }}
.memory-studio-action[data-severity="required"],.memory-studio-action[data-severity="review"] {{ border-color:#f5c46a; border-left-color:#d97706; background:#fffbeb; }}
.memory-studio-action[data-severity="ready"] {{ border-color:#86d2a5; border-left-color:#15803d; background:#ecfdf5; }}
.memory-studio-action strong,.memory-studio-action span {{ display:block; }}
.memory-studio-action span {{ margin-top:5px; color:var(--muted); font-size:16px; line-height:1.6; }}
.memory-studio-team {{ margin-top:12px; padding:12px 14px; border-radius:12px; background:#f2f0e4; color:var(--muted); font-size:16px; }}
.dashboard-decision-form {{ display:grid; gap:8px; margin-top:8px; }}
@media(max-width:900px) {{ .targets {{ grid-template-columns:1fr 1fr; }} .inputs {{ grid-template-columns:1fr; }} .intro {{ grid-template-columns:1fr; }} }}
@media(max-width:900px) {{ .stats {{ grid-template-columns:1fr 1fr; }} .dash-grid {{ grid-template-columns:1fr; }} .memory-studio-flow,.memory-studio-actions {{ grid-template-columns:1fr 1fr; }} }}
@media(max-width:560px) {{ .targets,.stats,.memory-studio-flow,.memory-studio-actions {{ grid-template-columns:1fr; }} h1 {{ font-size:1.7rem; }} }}
[hidden] {{ display:none !important; }}
.panel,.field,fieldset,#result {{ min-width:0; }}
.data-row,.result-row {{ overflow-wrap:anywhere; }}
@media(max-width:560px) {{ .topbar {{ min-height:64px; height:auto; flex-wrap:wrap; gap:8px; padding:12px 5vw; }} .modes {{ display:flex; flex-wrap:wrap; max-width:100%; border-radius:16px; }} .mode {{ border-radius:10px; }} .data-row {{ flex-wrap:wrap; }} }}
:focus-visible {{ outline:3px solid var(--accent); outline-offset:3px; }}
.empty-data {{ max-width:75ch; }}
</style></head><body>
<style>.janitor-entry{{padding:4px 10px;border:1px solid #508677;border-radius:8px;box-shadow:inset 0 1px 0 #ffffff25,0 3px 10px #0004}}</style><header class="topbar"><strong>Factory Studio</strong><span id="surface-label">Local target compiler</span><a href="/graph-ops">Graph Ops</a><a href="/integrations">Integrations</a><a class="janitor-entry" href="/janitor">The Janitor</a></header>
<main data-marker="FACTORY_DUAL_TRACK_START GRAPH_OPS_UNIFIED_READ_ONLY"><section class="intro"><div><p class="eyebrow" id="workflow-label">INSTANT MVP TO PROFESSIONAL PROOF</p><h1 id="workflow-title">Describe the outcome. Get a local MVP.</h1></div><div class="boundary">Local workspace. Release and external writes require separate approval.</div></section>
<div class="modes" role="tablist"><button class="mode" id="starter-mode" type="button">Instant MVP</button><button class="mode active" id="dashboard-mode" type="button">Professional workflow</button><button class="mode" id="assembly-mode" type="button">Assembly</button><button class="mode" id="savings-mode" type="button">Savings</button><button class="mode" id="mission-mode" type="button">Product mission</button></div>
<section id="dashboard" class="dashboard"><div class="stats"><div class="stat"><small>Stages measured</small><strong id="stat-stages">not available</strong></div><div class="stat"><small>First-pass gates</small><strong id="stat-first-pass">not available</strong></div><div class="stat"><small>Runs observed</small><strong id="stat-runs">not available</strong></div><div class="stat"><small>Flow efficiency</small><strong id="stat-flow">not available</strong></div></div><div class="dash-group"><h2 class="dash-group-title">Review and decide</h2><p class="dash-group-hint">Items that need a person: approvals, audit findings and proof guidance. Missing evidence stays visible.</p><div class="dash-grid"><div class="panel"><h2>Human approval inbox</h2><div id="approval-list" class="data-list"></div></div></div></div><div class="dash-group"><h2 class="dash-group-title">Start here</h2><div class="dash-grid"><div class="panel wide-panel"><h2>Professional workflow</h2><button type="button" id="open-bound-journey">Open bound app workspace</button><p class="empty-data">Inspect the <a href="/graph-ops">read-only Graph Ops map</a>, compile Product Missions, reuse verified proofs, apply policy and assurance controls, then keep release decisions human-owned. The same artifacts can graduate from a first MVP into team and enterprise workflows.</p></div></div></div><div class="dash-group"><h2 class="dash-group-title">Work in progress</h2><div class="dash-grid"><div class="panel"><h2><span class="live-dot"></span>Live factory activity</h2><div id="activity-list" class="data-list"></div></div><div class="panel"><h2>Mission board</h2><div id="mission-list" class="data-list" data-empty="No missions recorded in this workspace yet."></div></div><div class="panel"><h2>Dependency-aware slice queue</h2><div id="slice-list" class="data-list" data-empty="No queued slices recorded in this workspace yet."></div></div><div class="panel wide-panel"><h2>Product Graph and journey map</h2><div id="product-list" class="data-list" data-empty="No product graphs recorded in this workspace yet."></div></div></div></div><div class="dash-group"><h2 class="dash-group-title">Evidence and measured value</h2><div class="dash-grid"><div class="panel wide-panel"><h2>Proof timeline: requirement to receipt</h2><div id="proof-list" class="data-list" data-empty="No proof timeline entries recorded in this workspace yet."></div></div><div class="panel"><h2>Latest reviewed First Proof</h2><div id="reviewed-proof" class="data-list" aria-live="polite"></div></div><div class="panel"><h2>Current vs previous run</h2><div id="comparison-list" class="data-list"></div></div><div class="panel"><h2>Paired savings</h2><div id="savings-list" class="data-list"></div></div><div class="panel wide-panel" aria-labelledby="context-value-title"><h2 id="context-value-title">Context engine: measured user value</h2><p class="empty-data">Target: 50% less total elapsed time with acceptance checks preserved. Preparation and repair count toward the result. Operator-recorded comparisons are unverified until independently validated.</p><div id="context-value-list" class="data-list" aria-live="polite"></div><p id="context-value-next" class="empty-data"></p></div></div></div><div class="dash-group"><h2 class="dash-group-title">Trust and delivery</h2><div class="dash-grid"><div class="panel"><h2>Prestige design quality</h2><div id="prestige-brick-list" class="data-list" data-empty="No Prestige critique or design verification receipts recorded yet."></div></div><div class="panel"><h2>AppForge iOS delivery readiness</h2><div id="appforge-brick-list" class="data-list" data-empty="No AppForge candidate initialized in this workspace yet."></div></div><div class="panel"><h2>Capability Pack trust</h2><details class="fold"><summary>Loading local records…</summary><div id="pack-list" class="data-list" data-empty="No capability packs recorded in this workspace yet." data-fold-label="packs"></div></details></div><div class="panel"><h2>Deployment routes</h2><details class="fold"><summary>Loading local records…</summary><div id="deployment-list" class="data-list" data-empty="No deployment routes recorded in this workspace yet." data-fold-label="routes"></div></details></div><div class="panel"><h2>Authority boundary</h2><div id="authority-list" class="data-list"></div></div></div></div></section>
<section id="assembly" class="dashboard hidden"><div class="panel"><h2>Continue an assembly</h2><p class="empty-data">Runs safe local stages, then stops with one explicit human action. Leave feature blank only when exactly one is discoverable.</p><label class="field">Feature<input id="assembly-feature" type="text" maxlength="80" placeholder="feature-name (optional)"></label><button id="assembly-continue" type="button">Continue to next boundary</button><div id="assembly-result" role="status">No continuation started.</div></div></section>
<section id="savings" class="dashboard hidden"><div class="panel"><h2>Record paired savings</h2><p class="empty-data">Compare exact baseline and Factory observations. Productivity stays unavailable unless you explicitly assert equivalent outcomes and provide a validation receipt beneath this workspace.</p><div class="inputs"><label class="field">Pair ID<input id="savings-pair" type="text" maxlength="80" placeholder="checkout-2026-07-25"></label><label class="field">Baseline ms<input id="baseline-ms" type="number" min="1"></label><label class="field">Factory ms<input id="factory-ms" type="number" min="1"></label><label class="field">Evidence path<input id="savings-evidence" type="text" placeholder=".factory/receipts/validation.json"></label></div><div class="inputs"><label class="field">Baseline tokens<input id="baseline-tokens" type="number" min="0"></label><label class="field">Factory tokens<input id="factory-tokens" type="number" min="0"></label><label class="field">Baseline cost USD<input id="baseline-cost" type="number" min="0" step="0.0001"></label><label class="field">Factory cost USD<input id="factory-cost" type="number" min="0" step="0.0001"></label></div><label class="field"><span><input id="equivalent-outcome" type="checkbox"> Outcomes are equivalent and the evidence file proves it</span></label><button id="savings-record" type="button">Record exact pair</button><div id="savings-result" role="status">No pair recorded.</div></div></section>
<form id="builder" class="hidden"><fieldset id="target-fieldset"><legend>Target</legend><div class="targets">{target_buttons}</div></fieldset>
<div class="inputs"><label class="field">Project name<input id="name" type="text" maxlength="48" placeholder="derived from intent"></label><label class="field starter-only">Purpose<select id="purpose"><option>auto</option><option>developer</option><option>healthcare</option><option>fintech</option><option>marketplace</option><option>saas</option></select></label><label class="field starter-only">Trigger<select id="trigger"><option>manual</option><option>cron</option><option>hook</option><option>goal</option><option>heartbeat</option></select></label><label class="field starter-only">Deployment route<select id="deployment-profile"></select></label><details class="mission-only hidden" id="mission-advanced"><summary>Advanced options</summary><p>Optional settings for your coding agent. The defaults are ready to use.</p><label class="field mission-only hidden">Executor<select id="executor"><option>manual</option><option>codex</option><option>copilot</option><option>claude</option><option>custom</option></select></label><label class="field mission-only hidden">Mission owner<input id="owner" type="text" maxlength="120" value="local-studio-user"></label><label class="field mission-only hidden">Resolution mode<select id="resolution-mode"><option value="human_approval">Human approval</option><option value="auto_resolve_safe">Auto-resolve safe gaps</option></select></label></details></div>
<div id="deployment-detail" class="boundary starter-only"></div>
<label class="field">Intent<textarea id="prompt" maxlength="60000" required placeholder="Describe the worker, app, mobile experience, or operator workflow."></textarea></label>
<button id="spec-draft" class="mode mission-only hidden" type="button">Save an editable spec draft</button><p id="spec-draft-result" class="result-row mission-only hidden" role="status"></p>
<button id="compile" type="submit">Compile starter</button><button id="resume-guided" type="button" hidden>Resume saved interview</button><p id="resume-note" class="result-row" hidden>Resume your last saved step in this tab. Unsaved answers are not restored.</p><div id="result" role="status">Ready. Generated targets begin blocked until their proof gates pass.</div></form></main>
<script>
const token={json.dumps(token)}; const targetInventory={target_inventory_json}; const form=document.getElementById('builder'); const dashboard=document.getElementById('dashboard'); const assembly=document.getElementById('assembly'); const savings=document.getElementById('savings'); const result=document.getElementById('result'); const button=document.getElementById('compile'); let mode='dashboard'; let currentMission=null;
document.getElementById('spec-draft').onclick=async event=>{{
  const control=event.currentTarget, status=document.getElementById('spec-draft-result');
  const prompt=document.getElementById('prompt').value, name=document.getElementById('name').value;
  if(!prompt.trim()||prompt.length>4096){{status.textContent='Enter an outcome of up to 4096 characters.';return;}}
  control.disabled=true;status.textContent='Saving draft…';
  try {{
    const response=await fetch('/api/product-grill',{{method:'POST',headers:{{'Content-Type':'application/json','X-Factory-Studio-Token':token}},body:JSON.stringify({{action:'specline-draft',name,prompt}})}});
    const data=await response.json();
    status.textContent=response.ok?`Draft saved in ${{data.spec}} and ${{data.plan}}. Fill in the requirements and run specline strict ${{data.feature}} in this workspace.`:data.message;
  }} catch {{status.textContent='Studio could not save the draft. Try again.';}}
  finally {{control.disabled=false;}}
}};
function updateDeploymentProfiles(){{const target=new FormData(form).get('target')||'web';const profiles=targetInventory[target].deployment_profiles;const select=document.getElementById('deployment-profile');const previous=select.value;select.textContent='';profiles.forEach((profile,index)=>{{const option=document.createElement('option');option.value=profile.id;option.textContent=`${{profile.label}} (${{profile.approval}})`;option.selected=profile.id===previous||(!previous&&index===0);select.appendChild(option);}});updateDeploymentDetail();}}
function updateDeploymentDetail(){{const target=new FormData(form).get('target')||'web';const selected=document.getElementById('deployment-profile').value;const profile=targetInventory[target].deployment_profiles.find(item=>item.id===selected);document.getElementById('deployment-detail').textContent=profile?`Build: ${{profile.build}} | Verify: ${{profile.verify}} | Release: ${{profile.release}} | Approval: ${{profile.approval}}`:'';}}
function setMode(next){{const mission=next==='mission';const dash=next==='dashboard';const assemblyMode=next==='assembly';const savingsMode=next==='savings';const instantMvp=next==='starter';mode=next;document.getElementById('dashboard-mode').classList.toggle('active',dash);document.getElementById('assembly-mode').classList.toggle('active',assemblyMode);document.getElementById('savings-mode').classList.toggle('active',savingsMode);document.getElementById('starter-mode').classList.toggle('active',instantMvp);document.getElementById('mission-mode').classList.toggle('active',mission);dashboard.classList.toggle('hidden',!dash);assembly.classList.toggle('hidden',!assemblyMode);savings.classList.toggle('hidden',!savingsMode);form.classList.toggle('hidden',dash||assemblyMode||savingsMode);document.getElementById('target-fieldset').classList.toggle('hidden',mission||instantMvp);document.querySelectorAll('.starter-only').forEach(el=>el.classList.toggle('hidden',mission||instantMvp));document.querySelectorAll('.mission-only').forEach(el=>el.classList.toggle('hidden',!mission));document.getElementById('surface-label').textContent=dash?'Professional evidence workflow':assemblyMode?'State-aware local assembly':savingsMode?'Exact paired measurement':mission?'Guided product plan':'Instant local MVP';document.getElementById('workflow-label').textContent=dash?'PROFESSIONAL EVIDENCE WORKFLOW':assemblyMode?'SAFE STAGES TO EXPLICIT HUMAN BOUNDARY':savingsMode?'BASELINE TO HASH-BOUND SAVINGS RECEIPT':mission?'PRD TO SUPERVISED VALUE MISSION':'OUTCOME TO CONTAINED WEB MVP';document.getElementById('workflow-title').textContent=dash?'Inspect and advance proven work.':assemblyMode?'Resume without reconstructing state.':savingsMode?'Measure savings without inventing them.':mission?'Clarify your idea. Confirm the plan.':'Describe the outcome. Get a local MVP.';button.textContent=mission?'Start PRD interview':instantMvp?'Build my MVP':'Compile starter';document.getElementById('resume-guided').hidden=!mission||!readGuidedBookmark();document.getElementById('resume-note').hidden=!mission||!readGuidedBookmark();if(dash)refreshDashboard();}}
document.getElementById('dashboard-mode').onclick=()=>setMode('dashboard');document.getElementById('assembly-mode').onclick=()=>setMode('assembly');document.getElementById('savings-mode').onclick=()=>setMode('savings');document.getElementById('starter-mode').onclick=()=>setMode('starter');document.getElementById('mission-mode').onclick=()=>setMode('mission');document.getElementById('assembly-continue').onclick=async()=>{{const host=document.getElementById('assembly-result');host.textContent='Continuing safe local stages...';const response=await fetch('/api/continue',{{method:'POST',headers:{{'Content-Type':'application/json','X-Factory-Studio-Token':token}},body:JSON.stringify({{action:'continue',feature:document.getElementById('assembly-feature').value}})}});const payload=await response.json();host.textContent=response.ok?`Status: ${{payload.status}}\nFeature: ${{payload.feature}}\nNext: ${{payload.next_action?.label||payload.status}}${{payload.next_action?.command?`\nCommand: `+payload.next_action.command:''}}\nReceipt: ${{payload.receipt||'dry run'}}`:`${{payload.code}}: ${{payload.message}}`;}}
document.getElementById('savings-record').onclick=async()=>{{const host=document.getElementById('savings-result');host.textContent='Recording exact pair...';const numberOrNull=id=>{{const value=document.getElementById(id).value;return value===''?null:Number(value);}};const body={{action:'savings-record',pair_id:document.getElementById('savings-pair').value,baseline_elapsed_ms:numberOrNull('baseline-ms'),factory_elapsed_ms:numberOrNull('factory-ms'),baseline_tokens:numberOrNull('baseline-tokens'),factory_tokens:numberOrNull('factory-tokens'),baseline_cost_usd:numberOrNull('baseline-cost'),factory_cost_usd:numberOrNull('factory-cost'),equivalent_outcome:document.getElementById('equivalent-outcome').checked,evidence:document.getElementById('savings-evidence').value}};const response=await fetch('/api/savings',{{method:'POST',headers:{{'Content-Type':'application/json','X-Factory-Studio-Token':token}},body:JSON.stringify(body)}});const payload=await response.json();host.textContent=response.ok?`Time saved: ${{payload.savings.time_saved_ms}} ms\nTokens saved: ${{textValue(payload.savings.tokens_saved)}}\nCost saved: ${{textValue(payload.savings.cost_saved_usd)}}\nProductivity gain: ${{payload.savings.productivity_gain_rate===null?'withheld':(payload.savings.productivity_gain_rate*100).toFixed(1)+'%'}}\nReceipt: ${{payload.receipt}}`:`${{payload.code}}: ${{payload.message}}`;}}
document.querySelectorAll('input[name="target"]').forEach(input=>input.addEventListener('change',updateDeploymentProfiles));document.getElementById('deployment-profile').addEventListener('change',updateDeploymentDetail);updateDeploymentProfiles();
function textValue(value,suffix=''){{return value===null||value===undefined?'not available':`${{value}}${{suffix}}`;}}
function syncFold(host){{const details=host.closest('details.fold');if(!details)return;const summary=details.querySelector('summary');const label=host.dataset.foldLabel||'entries';const rowEls=host.querySelectorAll('.data-row');if(host.querySelector('.empty-data')){{summary.textContent='0 '+label;details.open=false;return;}}const isStatus=rowEls.length===1&&rowEls[0].querySelector('span')&&rowEls[0].querySelector('span').textContent==='Status';if(isStatus){{summary.textContent=label+' unavailable';details.open=false;return;}}summary.textContent=rowEls.length+' '+label;}}
function rows(id,items){{const host=document.getElementById(id);host.textContent='';if(!items.length){{const empty=document.createElement('div');empty.className='empty-data';empty.textContent=host.dataset.empty||'No records in this workspace yet.';host.appendChild(empty);syncFold(host);return;}}items.forEach(([label,value])=>{{const row=document.createElement('div');row.className='data-row';const a=document.createElement('span');a.textContent=label;const b=document.createElement('strong');b.textContent=value;row.append(a,b);host.appendChild(row);}});syncFold(host);}}
let dashboardMissionSnapshot=[];
let dashboardRefreshSequence=0;let dashboardRefreshInFlight=null;
let dashboardDecisionDraft=null;
let dashboardDecisionBusy=false;
let dashboardTelemetryAvailable=false;
function syncDashboardDecisionControls(){{document.querySelectorAll("#approval-list :is(button,select,textarea)").forEach(control=>control.disabled=!dashboardTelemetryAvailable||dashboardDecisionBusy||Boolean(dashboardDecisionDraft?.uncertain));}}
function approvalRows(missions,refreshId){{const host=document.getElementById('approval-list');dashboardMissionSnapshot=missions;if(dashboardDecisionDraft&&host.querySelector('.dashboard-decision-form')){{if(!dashboardDecisionDraft.uncertain)return;if(refreshId===undefined||refreshId<=dashboardDecisionDraft.uncertainAfter)return;const current=missions.find(item=>item.path===dashboardDecisionDraft.item.path);if(!current)return;if(current.decision!=='awaiting_owner')dashboardDecisionDraft=null;else{{dashboardDecisionDraft.uncertain=false;dashboardDecisionDraft.error='Refresh confirms no decision was recorded. Review the rationale before confirming again.';const error=host.querySelector('.dashboard-decision-form [role="alert"]');if(error){{error.textContent=dashboardDecisionDraft.error;error.hidden=false;}}const confirm=host.querySelector('.dashboard-decision-form button');if(confirm)confirm.disabled=false;return;}}}}host.textContent='';const pending=missions.filter(item=>item.decision==='awaiting_owner');if(!pending.length){{const empty=document.createElement('div');empty.className='empty-data';empty.textContent='No mission is waiting for an owner decision.';host.appendChild(empty);return;}}pending.forEach(item=>{{const row=document.createElement('div');row.className='data-row data-row-actions';const label=document.createElement('span');label.textContent=`${{item.id}} | ${{item.risk}} risk | ${{item.criteria}} criteria`;row.appendChild(label);if(dashboardDecisionDraft&&dashboardDecisionDraft.item.path===item.path){{row.appendChild(dashboardDecisionForm());host.appendChild(row);return;}}const actions=document.createElement('div');actions.className='mini-actions';[['approved_execution','Approve'],['deferred','Defer'],['rejected','Reject']].forEach(([decision,title])=>{{const action=document.createElement('button');action.type='button';action.textContent=title;action.onclick=()=>decideDashboardMission(item,decision);actions.appendChild(action);}});row.appendChild(actions);host.appendChild(row);}});}}
function dashboardDecisionReasons(decision){{return {{approved_execution:['I reviewed the bounded scope and budget and approve this execution.','The acceptance criteria are clear and appropriate for this mission.'],deferred:['I need more information before deciding.','Review is deferred until a dependency or prerequisite is resolved.'],rejected:['This mission does not fit the current product direction.','The scope or risk is not acceptable as written.']}}[decision]||[];}}
function dashboardDecisionForm(){{const draft=dashboardDecisionDraft;const panel=document.createElement('section');panel.className='dashboard-decision-form';panel.setAttribute('aria-label',`Rationale for ${{draft.decision.replace('_',' ')}}`);const reasonLabel=document.createElement('label');reasonLabel.className='field';reasonLabel.textContent='Suggested reason or custom answer';const select=document.createElement('select');select.setAttribute('aria-label','Choose a suggested reason or custom answer');const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent='Choose a starting point';placeholder.selected=true;select.appendChild(placeholder);dashboardDecisionReasons(draft.decision).forEach(reason=>{{const option=document.createElement('option');option.value=reason;option.textContent=reason;select.appendChild(option);}});const custom=document.createElement('option');custom.value='custom';custom.textContent='Write a custom reason';select.appendChild(custom);reasonLabel.appendChild(select);const rationaleLabel=document.createElement('label');rationaleLabel.className='field';rationaleLabel.textContent='Decision rationale';const rationale=document.createElement('textarea');rationale.rows=3;rationale.maxLength=4000;rationale.value=draft.rationale;rationale.setAttribute('aria-label','Decision rationale');rationaleLabel.appendChild(rationale);const error=document.createElement('div');error.className='result-row error';error.setAttribute('role','alert');error.setAttribute('aria-live','assertive');error.textContent=draft.error;error.hidden=!draft.error;select.onchange=()=>{{rationale.value=select.value==='custom'?'':select.value;draft.rationale=rationale.value;rationale.focus();}};rationale.oninput=()=>{{draft.rationale=rationale.value;draft.error='';error.textContent='';error.hidden=true;}};const confirm=document.createElement('button');confirm.type='button';confirm.textContent='Confirm decision';confirm.disabled=dashboardDecisionBusy||draft.uncertain;confirm.onclick=submitDashboardMissionDecision;const cancel=document.createElement('button');cancel.type='button';cancel.textContent='Cancel';cancel.disabled=dashboardDecisionBusy;cancel.onclick=cancelDashboardMissionDecision;const actions=document.createElement('div');actions.className='mini-actions';actions.append(confirm,cancel);panel.append(reasonLabel,rationaleLabel,error,actions);return panel;}}
function copyEvidenceText(label,value,notice){{
  const button=document.createElement('button');
  button.type='button';button.textContent=label;
  button.onclick=async()=>{{
    try{{await navigator.clipboard.writeText(value);notice.textContent='Copied.';}}
    catch{{notice.textContent='Select the text to copy it manually.';}}
  }};
  return button;
}}
function evidenceCommand(argv){{
  return Array.isArray(argv)&&argv.length&&argv.every(part=>typeof part==='string'&&/^[A-Za-z0-9_./:=+-]+$/.test(part))
    ? argv.join(' ') : '';
}}
function renderDeliveryEvidence(details,payload,notice){{
  const proof=payload.delivery_evidence;
  const labels={{verified:'Mobile evidence verified',blocked:'Mobile evidence needs review',drifted:'Mobile evidence belongs to another candidate',awaiting_evidence:'Waiting for mobile evidence'}};
  notice.dataset.state=payload.state;
  notice.textContent=labels[payload.state]||'Evidence status unavailable';
  const stages={{init:'Start the release workspace','evidence-kit':'Prepare the evidence kit','mobile-evidence':'Verify the mobile evidence',dossier:'Verify the release dossier'}};
  const heading=document.createElement('strong');heading.textContent=stages[payload.stage]||'Next AppForge step';
  const summary=document.createElement('p');summary.textContent=payload.why||'Review the local AppForge step.';
  const command=document.createElement('code');
  command.textContent=evidenceCommand(payload.next_argv)||'factory appforge next --root .';
  const copyNotice=document.createElement('p');copyNotice.setAttribute('role','status');copyNotice.className='empty-data';
  const actions=document.createElement('div');actions.className='mini-actions';
  actions.append(copyEvidenceText(payload.inputs_missing?.length?'Copy command template':'Copy next command',command.textContent,copyNotice));
  details.hidden=false;details.replaceChildren(heading,summary,command,actions,copyNotice);
  if(payload.inputs_missing?.length){{
    const extra=document.createElement('details'),label=document.createElement('summary'),missing=document.createElement('p');
    label.textContent='Inputs needed ('+payload.inputs_missing.length+')';
    missing.textContent=payload.inputs_missing.join(', ');extra.append(label,missing);details.appendChild(extra);
  }}
  if(proof){{
    const references=document.createElement('details'),heading=document.createElement('summary');
    heading.textContent='Receipt and provider exports';
    const lines=document.createElement('p');lines.textContent=[proof.path,...(proof.provider_returns||[]).map(item=>item.provider)].filter(Boolean).join(' · ');
    references.append(heading,lines,copyEvidenceText('Copy receipt path',proof.path,copyNotice));
    details.appendChild(references);
  }}
}}
function addDeliveryEvidencePanel(){{
  const grid=document.querySelector('#dashboard .dash-grid');
  const panel=document.createElement('section');panel.className='panel wide-panel';
  panel.id='delivery-evidence-panel';
  const title=document.createElement('h2');title.textContent='AppForge release evidence';
  const check=document.createElement('button');check.type='button';check.textContent='Check release evidence';
  const status=document.createElement('p');status.setAttribute('role','status');status.className='delivery-state';
  status.textContent='Check the mobile candidate and see the next step.';
  const details=document.createElement('div');details.className='delivery-step';details.hidden=true;
  check.onclick=async()=>{{
    check.disabled=true;details.setAttribute('aria-busy','true');
    details.hidden=true;details.replaceChildren();delete status.dataset.state;status.textContent='Checking local evidence…';
    try{{
      const response=await fetch('/api/delivery-evidence',{{headers:{{'X-Factory-Studio-Token':token}}}});
      if(!response.ok)throw new Error('Evidence is unavailable');
      renderDeliveryEvidence(details,await response.json(),status);
    }}catch{{status.textContent='Evidence could not be checked. Try again.';}}
    finally{{check.disabled=false;details.removeAttribute('aria-busy');}}
  }};
  panel.append(title,status,check,details);grid.prepend(panel);
}}
let lastDecisionRows='';
function renderDecisions(values){{
const grid=document.querySelector('#dashboard .dash-grid');if(!grid)return;
let list=document.getElementById('decision-proof-list');
if(!list){{
  const panel=document.createElement('section'),heading=document.createElement('h2');
  panel.className='panel';heading.textContent='Decisions in force';
  list=document.createElement('div');list.id='decision-proof-list';list.className='data-list';
  panel.append(heading,list);grid.appendChild(panel);
}}
const revision=JSON.stringify(values||[]);
if(revision===lastDecisionRows)return;
lastDecisionRows=revision;
if(!values?.length){{rows('decision-proof-list',[['No decisions found','Run factory studio --compile-decisions to compile the examples.']]);return;}}
list.replaceChildren(...values.map(item=>{{
  const card=document.createElement('div');card.className='data-row';
  const title=document.createElement('strong');title.textContent=item.workflow+' · '+item.state;
  const detail=document.createElement('p');detail.className='empty-data';
  const coverage=item.decision_rows ? (item.decision_rows-item.uncovered_rows.length)+'/'+item.decision_rows+' rows tested' : '';
  const oracle=item.oracle_replay;
  const oracleLabel=oracle?.state==='verified'?'Oracle replay verified':oracle?.next_action;
  detail.textContent=[coverage,oracleLabel,item.compiler,item.compiled_at].filter(Boolean).join(' · ');
  card.append(title,detail);
  if(item.uncovered_rows?.length || item.changed?.length){{
    const gap=document.createElement('p');gap.textContent=item.uncovered_rows?.length
      ? 'Uncovered: '+item.uncovered_rows.join(', ')
      : 'Check: '+item.changed.join(', ');
    card.append(gap);
  }}
  const notice=document.createElement('p');notice.setAttribute('role','status');notice.className='empty-data';
  if(item.state!=='active' && /^[A-Za-z0-9_./-]+[.]ya?ml$/.test(item.source || '')){{
    const next=document.createElement('code');
    next.textContent='factory studio --compile-decisions --decision-source '+JSON.stringify(item.source);
    card.append(next,copyEvidenceText('Copy recheck command',next.textContent,notice));
  }}
  if(item.receipt){{
    const receipt=document.createElement('p');receipt.className='empty-data';receipt.textContent=item.receipt;
    card.append(receipt,copyEvidenceText('Copy proof path',item.receipt,notice));
  }}
  if(item.shadow_review?.state==='recorded'){{
    const review=document.createElement('p');review.className='empty-data';
    review.textContent='Shadow review · '+item.shadow_review.cases+' cases · '+item.shadow_review.changed_cases+' changes · owner review required';
    card.append(review,copyEvidenceText('Copy shadow receipt path',item.shadow_review.receipt_path,notice));
  }}
  card.append(notice);
  return card;
}}));
}}
function renderBrickDepth(prestige,appforge){{
const pr=prestige||{{}};
rows('prestige-brick-list',pr.present?[['Feature / verdict',`${{pr.latest_feature||'design'}} · ${{pr.passed?'PASS':'NEEDS REVIEW'}}`],['Score / grade',pr.overall_score!==null&&pr.overall_score!==undefined?`${{pr.overall_score}}/100 (Grade ${{pr.grade||'-'}})` :'not available'],['Mutants killed',pr.source_mutants_total?`${{pr.source_mutants_killed}}/${{pr.source_mutants_total}}`:'not measured'],['Token contract',pr.token_pass_rate!==null&&pr.token_pass_rate!==undefined?`${{pr.token_pass_rate}}% on-token`:'not checked'],['Top fixes',(pr.top_fixes||[]).slice(0,2).join(' ; ')||'none'],['Next command',pr.next_command||'prestige review --help']]:[['Status','No Prestige receipts yet'],['Next command',pr.next_command||'prestige review --help']]);
const af=appforge||{{}};const cand=af.candidate||{{}};const done=af.dossier_done||0,total=af.dossier_total||8;
rows('appforge-brick-list',af.present?[['Candidate',cand.app_name?`${{cand.app_name}} (${{cand.bundle_identifier||''}} v${{cand.version||''}} #${{cand.build_number||''}})`:'uninitialized'],['Dossier readiness',`${{done}}/${{total}} stages (${{af.completion_pct||0}}%)`],['Top blockers',(af.top_blockers||[]).slice(0,2).map(b=>`${{b.stage}}: ${{b.detail}}`).join(' ; ')||'none'],['Next command',af.next_command||'factory appforge status']]:[['Status','0/8 dossier stages (not initialized)'],['Next command',af.next_command||'factory appforge init --help']]);
}}
function renderTraceEvaluation(value){{
const grid=document.querySelector('#dashboard .dash-grid');if(!grid)return;
let panel=document.getElementById('trace-evaluation-panel');
if(!panel){{panel=document.createElement('section');panel.id='trace-evaluation-panel';panel.className='panel wide-panel';const heading=document.createElement('h2');heading.textContent='Trace evaluation: evidence and gaps';const note=document.createElement('p');note.className='empty-data';note.textContent='Current local evidence only. Missing measurements remain unknown; model agreement is not approval.';const list=document.createElement('div');list.id='trace-evaluation-list';list.className='data-list';list.setAttribute('aria-live','polite');panel.append(heading,note,list);grid.appendChild(panel);}}
const status=value||{{state:'UNAVAILABLE',metrics:{{}}}};const metrics=status.metrics||{{}};
rows('trace-evaluation-list',[['State / evaluator',`${{status.state||'UNKNOWN'}} / ${{status.kind||'not selected'}}`],['Spans / failed criteria',`${{textValue(metrics.span_count)}} / ${{textValue(metrics.failed_criteria)}}`],['Eligible / selected / scored / unscored',`${{textValue(metrics.eligible)}} / ${{textValue(metrics.selected)}} / ${{textValue(metrics.scored)}} / ${{textValue(metrics.unscored)}}`],['Recorded cost / latency',`${{textValue(metrics.actual_cost_usd,' USD')}} / ${{textValue(metrics.actual_latency_ms,' ms')}}`],['Regression breaches',textValue(metrics.regression_breaches)],['Independent validation',metrics.independence||'UNVERIFIED'],['Next action',(status.next_actions||['Run a bound evaluation.']).join(' ')]]);
}}
function renderContextValue(value){{
const c=value||{{}};
const measured=(v,suffix='')=>typeof v==='number'&&Number.isFinite(v)?`${{v}}${{suffix}}`:'not measured';
const reduction=typeof c.observed_latency_reduction==='number'&&Number.isFinite(c.observed_latency_reduction)?`${{(c.observed_latency_reduction*100).toFixed(1)}}%`:'not measured';
rows('context-value-list',[["Stored packet integrity",c.state||'MISSING'],["Selection",c.source_selection_status||'not assessed'],["Structural evidence",c.structural_evidence_status||'not assessed'],["Evidence files / roles",`${{measured(c.deep_evidence_file_count)}} / ${{measured(c.evidence_role_count)}}`],["Missing required evidence roles",measured(c.missing_evidence_role_count)],["Reusable candidates / stale packets",`${{measured(c.reusable_packet_count)}} / ${{measured(c.stale_packet_count)}}`],["Recorded cache reuses",measured(c.cache_hits)],["Estimated context tokens",measured(c.estimated_tokens)],["Paired evaluation",c.experiment_status||'not measured'],["Paired samples",measured(c.paired_sample_count)],["Evidence level",c.experiment_evidence_level||'unverified'],["Quality / freshness",`${{c.experiment_quality_status||'UNKNOWN'}} / ${{c.experiment_freshness||'UNVERIFIED'}}`],["Operator-recorded elapsed-time reduction",reduction],["Cost delta (context minus baseline)",measured(c.observed_cost_delta,' USD')],["Token delta (context minus baseline)",measured(c.observed_token_delta,' tokens')],["Missing evidence",measured(c.missing_evidence_count)]]);
document.getElementById('context-value-next').textContent=c.next_action||'Build and verify context, then record paired runs. No measured gain is available.';
}}
function refreshDashboard(){{ensureLiveControls();if(dashboardRefreshInFlight)return dashboardRefreshInFlight;const refreshId=++dashboardRefreshSequence;dashboardRefreshInFlight=(async()=>{{try{{const response=await fetch('/api/dashboard',{{headers:{{'X-Factory-Studio-Token':token}}}});const payload=await response.json();if(!response.ok)throw new Error('dashboard unavailable');const summary=payload.meter.summary||{{}};const activity=payload.meter.activity||{{}};const flow=summary.flow||{{}};const firstPass=flow.first_pass_gate_rate?.value;document.getElementById('stat-stages').textContent=textValue(summary.stages_measured);document.getElementById('stat-first-pass').textContent=firstPass===null||firstPass===undefined?'not available':`${{(firstPass*100).toFixed(1)}}%`;document.getElementById('stat-runs').textContent=textValue(activity.runs_observed);document.getElementById('stat-flow').textContent=flow.flow_efficiency===null||flow.flow_efficiency===undefined?'not available':`${{(flow.flow_efficiency*100).toFixed(1)}}%`;const paired=payload.savings||{{}};rows('savings-list',[["Exact pairs",textValue(paired.pairs)],["Time saved",textValue(paired.time?.saved_total,' ms')],["Tokens saved",textValue(paired.tokens?.saved_total)],["Productivity",paired.productivity?.gain_rate===null||paired.productivity?.gain_rate===undefined?(paired.productivity?.reason||'withheld'):`${{(paired.productivity.gain_rate*100).toFixed(1)}}%`]]);renderContextValue(payload.context_engine);renderTraceEvaluation(payload.trace_evaluation);renderDecisions(payload.decisions_in_force);renderBrickDepth(payload.prestige,payload.appforge);approvalRows(payload.missions,refreshId);rows('product-list',payload.products.map(item=>[`${{item.project}} | ${{item.requirements}} requirements | ${{item.slice_count}} slices`,`${{item.status}} | journey: ${{item.journeys[0]||'missing'}} | gaps: ${{item.blocking_gaps}} blocking, ${{item.advisory_gaps}} advisory`]));rows('slice-list',payload.slice_queue.map(item=>[`${{item.id}} | priority ${{textValue(item.priority)}}`,`${{item.theme}} | ${{item.risk}} risk | dependencies ${{item.depends_on.length}}`]));rows('mission-list',payload.missions.map(item=>[`${{item.id}} | ${{item.decision}}`,`${{item.branch||'branch unavailable'}} | ${{item.completion}}`]));rows('proof-list',payload.proof_timeline.map(item=>[`${{item.requirement_id}} -> ${{item.slice_id}} -> ${{item.mission_id}}`,item.receipt?`receipt: ${{item.receipt}}`:`${{item.test_state}}; receipt pending`]));const reviewed=payload.latest_reviewed_proof||{{}};rows('reviewed-proof',reviewed.receipt?[['Recorded outcome',reviewed.status],['Source',reviewed.source],['Receipt',reviewed.receipt],['SHA-256',reviewed.receipt_sha256]]:[['Status',reviewed.status==='NO_RECEIPT'?'No reviewed proof recorded.':'Unavailable']]);const compare=payload.receipt_comparison;rows('comparison-list',compare.status==='compared'?[["Run",`${{compare.previous.run_id}} -> ${{compare.current.run_id}}`],["Wall delta",`${{compare.delta.wall_ms}} ms`],["Token delta",String(compare.delta.tokens)],["Failed-stage delta",String(compare.delta.failed_stages)]]:[["Status","Two run IDs are required before comparison."]]);rows('pack-list',payload.packs.map(pack=>[`${{pack.target_kind}} ${{pack.version}}`,pack.valid&&pack.signature_verified?`verified; ${{pack.mutations_rejected}}/${{pack.mutations_attempted}} mutations rejected`:'invalid']));rows('deployment-list',payload.packs.flatMap(pack=>pack.deployment_profiles.map(profile=>[`${{pack.target_kind}}: ${{profile.label}}`,`${{profile.verify}} | approval: ${{profile.approval}}`])));rows('authority-list',[["Create starters",payload.authority.can_create_starters?'allowed':'denied'],["Record exact savings",payload.authority.can_record_exact_savings_pairs?'allowed':'denied'],["Approve bounded mission",payload.authority.can_record_mission_execution_decision?'allowed':'denied'],["Deploy / publish / sign",'denied until a route is selected and separately approved'],["Credentials / connectors / messages",'denied']]);syncDashboardLivePanels(payload);dashboardTelemetryAvailable=true;syncDashboardDecisionControls();return payload;}}catch(error){{dashboardTelemetryAvailable=false;const message=String(error);for(const id of ['stat-stages','stat-first-pass','stat-runs','stat-flow'])document.getElementById(id).textContent='unavailable';ensurePriorRunPanel();for(const id of 'activity-list savings-list product-list slice-list mission-list proof-list reviewed-proof comparison-list pack-list deployment-list authority-list previous-run-list'.split(' '))rows(id,[['Status',message]]);renderTraceEvaluation({{state:'UNAVAILABLE',metrics:{{}},next_actions:['Refresh.']}});renderContextValue({{state:'UNAVAILABLE'}});if(studioMemoryAutoRefresh)renderStudioMemory({{}});document.getElementById('dashboard-stop').disabled=true;document.getElementById('dashboard-live-result').textContent=message;syncDashboardDecisionControls();}}finally{{dashboardRefreshInFlight=null;}}}})();return dashboardRefreshInFlight;}}
let dashboardAutoRefresh=true;
function ensureLiveControls(){{if(document.getElementById('dashboard-refresh'))return;const panel=document.getElementById('activity-list').parentElement;const controls=document.createElement('div');controls.className='mini-actions';controls.setAttribute('aria-label','Live activity controls');const refresh=document.createElement('button');refresh.id='dashboard-refresh';refresh.type='button';refresh.textContent='Refresh now';const auto=document.createElement('button');auto.id='dashboard-auto-refresh';auto.type='button';auto.setAttribute('aria-pressed','true');auto.textContent='Auto-refresh on';const stop=document.createElement('button');stop.id='dashboard-stop';stop.type='button';stop.disabled=true;stop.textContent='Request safe stop';const result=document.createElement('div');result.id='dashboard-live-result';result.setAttribute('role','status');result.textContent='Polling local telemetry every second.';refresh.onclick=()=>refreshDashboard();auto.onclick=event=>{{dashboardAutoRefresh=!dashboardAutoRefresh;event.currentTarget.setAttribute('aria-pressed',String(dashboardAutoRefresh));event.currentTarget.textContent=dashboardAutoRefresh?'Auto-refresh on':'Auto-refresh off';}};stop.onclick=async()=>{{if(!window.confirm('Request a cooperative stop for the active local assembly? It cannot publish, deploy, sign, or contact external services.'))return;const response=await fetch('/api/activity/stop',{{method:'POST',headers:{{'Content-Type':'application/json','X-Factory-Studio-Token':token}},body:JSON.stringify({{action:'request-stop'}})}});const payload=await response.json();result.textContent=response.ok?'Stop requested. The current stage will stop at its next local heartbeat.':`${{payload.code||'STOP_FAILED'}}: ${{payload.message||'request rejected'}}`;await refreshDashboard();}};controls.append(refresh,auto,stop);panel.append(controls,result);}}
function ensurePriorRunPanel(){{if(document.getElementById('previous-run-list'))return;const grid=document.querySelector('#dashboard .dash-grid');if(!grid)return;const panel=document.createElement('section');panel.className='panel';const heading=document.createElement('h3');heading.textContent='Prior measured runs';const note=document.createElement('p');note.className='muted';note.textContent='Append-only meter receipts. A recorded stage is not inferred to be a successful release.';const list=document.createElement('div');list.id='previous-run-list';list.className='data-list';panel.append(heading,note,list);grid.appendChild(panel);}}
let studioMemoryAutoRefresh=true;
function ensureStudioMemoryPanel(){{if(document.getElementById('studio-memory-actions'))return;const grid=document.querySelector('#dashboard .dash-grid');if(!grid)return;const panel=document.createElement('section');panel.className='panel wide-panel';const heading=document.createElement('h2');heading.textContent='Memory Spine: next safe proof';const note=document.createElement('p');note.className='empty-data';note.textContent='A visual, read-only explanation of what changed, why the evidence state matters, and the next smallest proof. Live telemetry refreshes every second; this brief is recalculated no more than once per five seconds.';const controls=document.createElement('div');controls.className='mini-actions';const refresh=document.createElement('button');refresh.id='studio-memory-refresh';refresh.type='button';refresh.textContent='Refresh stats and proof brief';const team=document.createElement('button');team.id='studio-team-refresh';team.type='button';team.textContent='Refresh team attribution';const auto=document.createElement('button');auto.id='studio-memory-auto';auto.type='button';auto.setAttribute('aria-pressed','true');auto.textContent='Brief auto-refresh on';const flow=document.createElement('div');flow.id='studio-memory-flow';flow.className='memory-studio-flow';const actions=document.createElement('div');actions.id='studio-memory-actions';actions.className='memory-studio-actions';const teamSummary=document.createElement('div');teamSummary.id='studio-memory-team';teamSummary.className='memory-studio-team';const status=document.createElement('p');status.id='studio-memory-status';status.className='empty-data';refresh.onclick=()=>refreshDashboard();team.onclick=()=>loadStudioMemory();auto.onclick=event=>{{studioMemoryAutoRefresh=!studioMemoryAutoRefresh;event.currentTarget.setAttribute('aria-pressed',String(studioMemoryAutoRefresh));event.currentTarget.textContent=studioMemoryAutoRefresh?'Brief auto-refresh on':'Brief auto-refresh off';}};controls.append(refresh,team,auto);panel.append(heading,note,controls,flow,actions,teamSummary,status);grid.appendChild(panel);}}
function studioMemoryStep(parent,state,title,detail){{const step=document.createElement('article');step.className='memory-studio-step';step.dataset.state=state||'review';const label=document.createElement('strong');label.textContent=title;const description=document.createElement('span');description.textContent=detail;step.append(label,description);parent.appendChild(step);}}
function renderStudioMemory(snapshot){{ensureStudioMemoryPanel();const brief=snapshot?.brief||{{}},actions=Array.isArray(brief.actions)?brief.actions:[],next=actions[0]||{{}},review=brief.change_review||{{}},team=brief.team||{{}},seats=Array.isArray(team.seats)?team.seats:[];const flow=document.getElementById('studio-memory-flow'),list=document.getElementById('studio-memory-actions');if(!flow||!list)return;flow.textContent='';const state=next.severity||'review',changed=Array.isArray(review.changed_paths)?review.changed_paths:[];studioMemoryStep(flow,review.available===false?'blocking':state,'1 · What changed',review.available===false?'Change set unavailable; no proof is inferred.':`${{changed.length}} exact path${{changed.length===1?'':'s'}} from ${{review.input_source||'unknown'}} input.`);studioMemoryStep(flow,state,'2 · Why it matters',next.why_it_matters||'No evidence state was supplied.');studioMemoryStep(flow,state,'3 · Do this next',next.do_this_next||'Refresh local facts.');studioMemoryStep(flow,team.available?'ready':'review','4 · Team contribution',team.available?`${{seats.length}} observed Git contributor${{seats.length===1?'':'s'}}; not a verified seat roster.`:'No local Git attribution is available.');list.textContent='';actions.slice(0,4).forEach(action=>{{const card=document.createElement('article');card.className='memory-studio-action';card.dataset.severity=action.severity||'review';const title=document.createElement('strong');title.textContent=action.title||action.kind||'Evidence action';const detail=document.createElement('span');detail.textContent=`What changed: ${{action.what_changed||'not supplied'}}`;const nextStep=document.createElement('span');nextStep.textContent=`Next: ${{action.do_this_next||'not supplied'}}`;card.append(title,detail,nextStep);list.appendChild(card);}});if(!actions.length){{const empty=document.createElement('span');empty.className='empty-data';empty.textContent='No action is available; Studio will not invent one.';list.appendChild(empty);}}const teamText=document.getElementById('studio-memory-team');teamText.textContent=team.available?`Observed local Git contributors: ${{seats.map(seat=>`${{seat.display_name}} (${{seat.contribution?.selected_path_commit_count??0}} selected-path commits)`).join(', ')||'none'}}. Git authorship is not seat licensing, ownership, approval, or productivity evidence.`:'Team attribution unavailable: no contributor, identity, or approval claim is made.';const cache=snapshot?.cache||{{}};const status=document.getElementById('studio-memory-status');status.textContent=`Brief ${{cache.state||'unknown'}} · cache age ${{cache.age_ms??'unknown'}} ms · refresh interval ${{cache.refresh_interval_ms??5000}} ms · local analysis only.`;}}
async function loadStudioMemory(){{ensureStudioMemoryPanel();try{{const response=await fetch('/api/developer-memory',{{headers:{{'X-Factory-Studio-Token':token}}}});const payload=await response.json();if(!response.ok)throw new Error(payload.code||'developer memory unavailable');renderStudioMemory(payload);}}catch(error){{const status=document.getElementById('studio-memory-status');if(status)status.textContent=`Developer Memory error: ${{String(error)}}. No next proof is inferred.`;}}}}
function syncDashboardLivePanels(payload){{const live=payload.live_activity||{{}};const activeStage=live.current_stage?`${{live.current_stage.module}}:${{live.current_stage.stage}}`:'none';rows('activity-list',[['Operation',live.available?`${{live.status||'unknown'}} · ${{live.feature||'local workspace'}}`:'idle - no active local assembly'],['Current stage',activeStage],['Elapsed',live.elapsed_ms===null||live.elapsed_ms===undefined?'not available':`${{live.elapsed_ms}} ms`],['Completed / failed / skipped',live.available?`${{live.completed_stages||0}} / ${{live.failed_stages||0}} / ${{live.skipped_stages||0}}`:'not available'],['Latest heartbeat',live.heartbeat_at||'not available']]);const stop=document.getElementById('dashboard-stop');if(stop)stop.disabled=live.status!=='active';const result=document.getElementById('dashboard-live-result');if(result)result.textContent=`Updated ${{new Date().toLocaleTimeString()}} · local telemetry only`;ensurePriorRunPanel();const runs=Array.isArray(payload.recent_runs)?payload.recent_runs:[];rows('previous-run-list',runs.length?runs.map(run=>[`${{run.feature||'feature unavailable'}} · ${{run.outcome}}`,`${{run.stages_recorded}} stages · ${{run.wall_ms}} ms · tokens ${{run.tokens}} (${{(run.token_quality||[]).join(', ')||'unknown'}}) · failed stages ${{run.failed_stages}}`]):[['Status','No measured run IDs have been recorded yet.']]);if(studioMemoryAutoRefresh)renderStudioMemory(payload.developer_memory);}}
setInterval(()=>{{if(mode==='dashboard'&&dashboardAutoRefresh)refreshDashboard();}},1000);refreshDashboard();
function addText(className,text){{const el=document.createElement('div');el.className=className;el.textContent=text;result.appendChild(el);return el;}}
addDeliveryEvidencePanel();
function renderFailure(payload){{result.className='error';result.textContent='';addText('result-title',`${{payload.code||'FAILED'}} at ${{payload.failure?.point_of_failure||'workflow'}}`);addText('result-row',payload.failure?.why||payload.message||'The workflow failed.');addText('result-row',`Next: ${{payload.failure?.next_action||'Inspect the failure evidence and retry.'}}`);}}
function decideDashboardMission(item,decision){{if(dashboardDecisionBusy||dashboardDecisionDraft)return;dashboardDecisionDraft={{item,decision,rationale:'',error:''}};approvalRows(dashboardMissionSnapshot);}}
function cancelDashboardMissionDecision(){{if(dashboardDecisionBusy)return;dashboardDecisionDraft=null;approvalRows(dashboardMissionSnapshot);refreshDashboard();}}
function showDashboardDecisionError(message){{if(!dashboardDecisionDraft)return;dashboardDecisionDraft.error=message;const error=document.querySelector('.dashboard-decision-form [role="alert"]');if(error){{error.textContent=message;error.hidden=false;}}}}
function markDashboardDecisionUncertain(message){{if(!dashboardDecisionDraft)return;dashboardDecisionDraft.uncertain=true;dashboardDecisionDraft.uncertainAfter=dashboardRefreshSequence;showDashboardDecisionError(message);const confirm=document.querySelector('.dashboard-decision-form button');if(confirm)confirm.disabled=true;}}
async function submitDashboardMissionDecision(){{const draft=dashboardDecisionDraft;if(dashboardDecisionBusy||!draft||draft.uncertain)return;const rationale=draft.rationale.trim();if(!rationale){{showDashboardDecisionError('Enter a rationale or choose a suggested reason before confirming.');document.querySelector('.dashboard-decision-form textarea')?.focus();return;}}dashboardDecisionBusy=true;syncDashboardDecisionControls();try{{const response=await fetch('/api/mission-decision',{{method:'POST',headers:{{'Content-Type':'application/json','X-Factory-Studio-Token':token}},body:JSON.stringify({{action:'mission-decision',mission:draft.item.path,owner:draft.item.owner,decision:draft.decision,rationale}})}});const payload=await response.json();if(!response.ok){{const message=`${{payload.code||'FAILED'}}: ${{payload.failure?.why||payload.message||'The decision was rejected.'}} Next: ${{payload.failure?.next_action||'Review the mission and try again.'}}`;if(response.status>=500)markDashboardDecisionUncertain(`The server response may be incomplete. Refresh the dashboard and inspect the saved decision before retrying. ${{message}}`);else showDashboardDecisionError(message);return;}}dashboardDecisionDraft=null;await refreshDashboard();}}catch(error){{markDashboardDecisionUncertain(`The response was interrupted. The decision may have been recorded. Refresh the dashboard and inspect the saved decision before retrying. ${{String(error)}}`);}}finally{{dashboardDecisionBusy=false;syncDashboardDecisionControls();}}}}
let missionDecisionBusy=false;
async function decideMission(decision){{
 const rationaleInput=document.getElementById('mission-rationale');
 if(missionDecisionBusy||!currentMission||!rationaleInput)return;
 const rationale=rationaleInput.value.trim();
 if(!rationale){{rationaleInput.setCustomValidity('Explain this decision before continuing.');rationaleInput.reportValidity();rationaleInput.focus();return;}}
 const mission=currentMission;const generation=guidedGeneration;
 const controls=Array.from(result.querySelectorAll('.decision-bar button'));controls.forEach(control=>control.disabled=true);missionDecisionBusy=true;
 try{{
  const response=await fetch('/api/mission-decision',{{method:'POST',headers:{{'Content-Type':'application/json','X-Factory-Studio-Token':token}},body:JSON.stringify({{action:'mission-decision',mission,owner:document.getElementById('owner').value,decision,rationale}})}});
  const payload=await response.json();
  if(mode!=='mission'||generation!==guidedGeneration||currentMission!==mission)return;
  if(!response.ok){{renderFailure(payload);return;}}
  result.className='';result.textContent='';addText('result-title',decision==='approved_execution'?'Bounded execution approved':decision==='deferred'?'Mission deferred':'Mission rejected');addText('result-row',`Decision receipt: ${{payload.path}}`);addText('result-row','Merge, publish, deploy, connectors, credentials, and external messages remain unauthorized.');renderAgentHandoff(payload.agent_handoff);
 }}catch(_error){{if(mode==='mission'&&generation===guidedGeneration&&currentMission===mission)renderFailure({{code:'DECISION_STATUS_UNKNOWN',message:'The response was interrupted. Inspect the saved decision receipt before retrying; the decision may have been recorded.'}});}}
 finally{{missionDecisionBusy=false;controls.forEach(control=>control.disabled=false);}}
}}

function journeyField(host,labelText,id,placeholder=''){{const label=document.createElement('label');label.htmlFor=id;label.textContent=labelText;const input=document.createElement('input');input.id=id;input.setAttribute('aria-label',labelText);input.placeholder=placeholder;input.autocomplete='off';host.append(label,input);return input;}}
document.getElementById('open-bound-journey').onclick=()=>{{setMode('mission');result.textContent='';renderJourneyControls(null);result.scrollIntoView({{block:'start'}});}};
function renderJourneyControls(handoff){{
 const host=document.createElement('section');host.setAttribute('aria-label','Build, preview, verify and repair');host.className='panel';
 const title=document.createElement('h3');title.textContent='Try your app and check the evidence';host.appendChild(title);
 const help=document.createElement('p');help.textContent='Your coding agent supplies the candidate binding and pinned runner. Each action rechecks the source. Build success is not proof that your app works.';host.appendChild(help);
 const setup=document.createElement('details');const setupTitle=document.createElement('summary');setupTitle.textContent='Agent connection details (your coding agent supplies these)';setup.appendChild(setupTitle);host.appendChild(setup);
 const binding=journeyField(setup,'Candidate binding supplied by your agent','journey-binding','.factory/mission-candidates/.../binding.json');
 const image=journeyField(setup,'Pinned container image supplied by your agent','journey-image','image@sha256:...');
 const previewPath=journeyField(setup,'Declared preview file','journey-preview-path','dist/index.html');
 const repair=journeyField(setup,'Separate exact repair approval','journey-repair-approval','.factory/repair-approvals/...json');
 const commandLabel=document.createElement('label');commandLabel.htmlFor='journey-command';commandLabel.textContent='Approved command to run';const command=document.createElement('select');command.id='journey-command';host.append(commandLabel,command);
 const output=document.createElement('div');output.setAttribute('role','status');output.setAttribute('aria-live','polite');host.appendChild(output);
 const journeyKey='factory-studio-journey:'+(handoff?.mission?.mission_sha256||'workspace');try{{const saved=JSON.parse(sessionStorage.getItem(journeyKey)||'null');if(saved){{binding.value=saved.binding_path||'';image.value=saved.image||'';previewPath.value=saved.preview_path||'';repair.value=saved.approval_path||'';}}}}catch(error){{}}
 let busy=false,frame=null;
 async function request(extra){{
  if(busy)return null;try{{sessionStorage.setItem(journeyKey,JSON.stringify({{binding_path:binding.value,image:image.value,preview_path:previewPath.value,approval_path:repair.value}}));}}catch(error){{}}busy=true;controls.forEach(control=>control.disabled=true);if(frame){{frame.remove();frame=null;}}
  try{{const response=await fetch('/api/journey',{{method:'POST',headers:{{'Content-Type':'application/json','X-Factory-Studio-Token':token}},body:JSON.stringify({{binding_path:binding.value,owner:document.getElementById('owner').value,...extra}})}});const data=await response.json();output.textContent='';const text=document.createElement('pre');text.style.whiteSpace='pre-wrap';text.textContent=JSON.stringify(data,null,2);output.appendChild(text);return response.ok?data:null;}}
  catch(error){{output.textContent='The action could not finish. Refresh the current evidence before retrying.';return null;}}
  finally{{busy=false;controls.forEach(control=>control.disabled=false);}}
 }}
 const controls=[];
 function action(label,fn){{const control=document.createElement('button');control.type='button';control.textContent=label;control.onclick=fn;controls.push(control);host.appendChild(control);}}
 action('Check current stages',async()=>{{const data=await request({{action:'status'}});if(!data)return;command.textContent='';(data.commands||[]).forEach((argv,index)=>{{const option=document.createElement('option');option.value=String(index);option.textContent=argv.join(' ');command.appendChild(option);}});}});
 async function execute(stage){{if(!command.options.length){{output.textContent='Check current stages to load the approved commands first.';return;}}const plan=await request({{action:'plan',stage,command_index:Number(command.value),image:image.value}});if(!plan)return;const confirm=document.createElement('button');confirm.type='button';confirm.textContent=`Approve this exact ${{stage}} action`;confirm.onclick=async()=>{{confirm.disabled=true;await request({{action:'execute',plan_path:plan.path,plan_sha256:plan.plan_sha256,confirmed:true}});confirm.remove();}};output.appendChild(confirm);}}
 action('Review build command',()=>execute('build'));action('Review verification command',()=>execute('verify'));
 action('Open current preview',async()=>{{const data=await request({{action:'preview',path:previewPath.value}});if(!data)return;frame=document.createElement('iframe');frame.title='Current candidate preview';frame.setAttribute('sandbox','allow-scripts');frame.setAttribute('referrerpolicy','no-referrer');frame.srcdoc=data.content;frame.style.width='100%';frame.style.minHeight='400px';host.appendChild(frame);}});
 action('Run separately approved repair',()=>request({{action:'repair',approval_path:repair.value}}));
 result.appendChild(host);
}}

function renderAgentHandoff(handoff){{if(!handoff)return;addText('result-row','Next: give this brief to your coding agent. Nothing has been dispatched. The agent must bind the candidate scope before editing.');addText('result-row','After approval, your agent binds the candidate and supplies the exact execution inputs. Use the controls below to review actions, inspect the current preview and retain check evidence.');const guidance=handoff.acceptance_guidance;if(guidance){{addText('result-row','Beginner acceptance checks:');const list=document.createElement('ol');guidance.starter_scenarios.forEach(text=>{{const item=document.createElement('li');item.textContent=text;list.appendChild(item);}});result.appendChild(list);addText('result-row',guidance.custom_scenarios);}}const details=document.createElement('details');const summary=document.createElement('summary');summary.textContent='Agent handoff: ready to paste';const label=document.createElement('label');label.className='field';label.htmlFor='agent-handoff';label.textContent='Select and copy this verified mission brief into your coding agent';const input=document.createElement('textarea');input.id='agent-handoff';input.readOnly=true;input.rows=12;input.value=JSON.stringify(handoff,null,2);input.onclick=()=>input.select();label.appendChild(input);details.append(summary,label);result.appendChild(details);renderJourneyControls(handoff);}}
function renderMission(payload){{result.className='';result.textContent='';if(!payload.mission){{addText('result-title','Product Graph needs human input');addText('result-row',payload.resolution.next_action);const list=document.createElement('div');list.className='resolution-list';payload.resolution.items.forEach(item=>{{const el=document.createElement('div');el.className='resolution-item';el.textContent=`${{item.code}}: ${{item.next_action}}`;list.appendChild(el);}});result.appendChild(list);addText('result-row',payload.resolution.why_auto_stopped);return;}}currentMission=payload.mission.path;addText('result-title',`Approval ready: ${{payload.mission.id}}`);const draft=payload.mission.spec_draft;if(draft){{addText('result-row',`SpecLine draft: ${{draft.path}}`);addText('result-row',draft.next_argv.map(arg=>arg.includes(' ')?JSON.stringify(arg):arg).join(' '));if(payload.mission.slice?.vertical_contract?.ui==='implement declared UX states'){{addText('result-row',`Prestige intake: .factory/prestige-intake/${{draft.feature}}.json`);const design=document.createElement('button');design.type='button';design.textContent='Create Prestige draft';design.onclick=async()=>{{const result=await sendGuided({{action:'prestige-scaffold',feature:draft.feature}});if(result){{addText('result-row',`Prestige draft: ${{result.path}}`);addText('result-row',result.next_argv.map(arg=>arg.includes(' ')?JSON.stringify(arg):arg).join(' '));}}}};result.appendChild(design);}}}}addText('result-row',`Slice ${{payload.mission.slice_id}} | Risk ${{payload.approval.risk}} | Owner ${{payload.approval.owner}}`);addText('result-row',`Budget: ${{payload.approval.budgets.max_iterations}} iterations, ${{payload.approval.budgets.max_wall_seconds}}s, ${{payload.approval.budgets.max_tokens}} tokens, $${{payload.approval.budgets.max_cost_usd}}`);addText('result-row',`${{payload.approval.completion_criteria.length}} completion criteria require independent evidence.`);const rationaleLabel=document.createElement('label');rationaleLabel.className='field';rationaleLabel.htmlFor='mission-rationale';rationaleLabel.textContent='Why is this decision appropriate?';const rationaleInput=document.createElement('textarea');rationaleInput.id='mission-rationale';rationaleInput.maxLength=4000;rationaleInput.placeholder='For example: the scope and budget are clear; proceed with this slice.';rationaleInput.oninput=()=>rationaleInput.setCustomValidity('');rationaleLabel.appendChild(rationaleInput);result.appendChild(rationaleLabel);const bar=document.createElement('div');bar.className='decision-bar';[['approved_execution','Approve execution',''],['deferred','Defer','defer'],['rejected','Reject','reject']].forEach(([value,label,kind])=>{{const b=document.createElement('button');b.type='button';b.className=kind;b.textContent=label;b.onclick=()=>decideMission(value);bar.appendChild(b);}});result.appendChild(bar);addText('result-row','Approval authorizes only the bounded executor; release effects stay human-owned.');}}
let guidedSession=null, guidedConfirmation=null, guidedDraft=null, guidedBusy=false, guidedGeneration=0;
function readGuidedBookmark(){{try{{const saved=JSON.parse(sessionStorage.getItem('factory-guided-interview')||'null');return saved&&typeof saved.project==='string'&&saved.session&&typeof saved.session.path==='string'&&typeof saved.session.session_sha256==='string'?saved:null;}}catch(_error){{return null;}}}}
function saveGuidedBookmark(payload){{try{{sessionStorage.setItem('factory-guided-interview',JSON.stringify({{project:payload.project,session:payload.session}}));document.getElementById('resume-guided').hidden=mode!=='mission';document.getElementById('resume-note').hidden=mode!=='mission';}}catch(_error){{/* Storage is optional; the server-side saved receipt remains intact. */}}}}
async function resumeGuided(){{const saved=readGuidedBookmark();if(!saved)return;guidedGeneration++;const payload=await sendGuided({{action:'product-grill-resume',session_path:saved.session.path,session_sha256:saved.session.session_sha256}});if(!payload)return;document.getElementById('name').value=payload.project;document.getElementById('prompt').value=payload.source_text;renderGuided(payload);}}
function guidedButton(label,action){{const control=document.createElement('button');control.type='button';control.textContent=label;control.onclick=action;result.appendChild(control);return control;}}
function validateGuidedAnswer(input){{if(input.value.trim())return true;input.setCustomValidity('Choose an answer or write your own before continuing.');input.focus();input.reportValidity();return false;}}
function guidedStepper(answers,save){{let active=0;const progress=document.createElement('p');progress.className='result-row';progress.setAttribute('aria-live','polite');result.insertBefore(progress,answers[0].field);const back=guidedButton('Back',()=>show(active-1));const next=guidedButton('Next question',()=>{{if(validateGuidedAnswer(answers[active].input))show(active+1);}});function show(index){{active=index;answers.forEach((row,i)=>row.field.hidden=i!==active);progress.textContent=`Question ${{active+1}} of ${{answers.length}} in this step`;back.hidden=active===0;next.hidden=active===answers.length-1;save.hidden=active!==answers.length-1;}}show(0);}}
function guidedAnswerOptions(question){{
if(question.return_to==='intake_grill')return question.options||[];
const choices={{
'Q-REQUIREMENTS':['REQ-CORE: The user must create, view, edit, and delete their own records.','REQ-CORE: The user must submit an input and receive a reviewable result.','REQ-CORE: The operator must review a prioritized list and export a selected report.'],
'Q-ACTORS':['User: performs the main task. Owner: approves irreversible actions.','Operator: reviews results. Reviewer: independently checks evidence. Owner: approves release.','Workspace member: manages their own records. Administrator: manages access.'],
'Q-OUTCOMES':['The primary user completes the main task within five minutes; validate this target with users.','At least 9 of 10 trial users complete the primary task without assistance; measure before claiming success.','Record task completion and errors first; the target remains undecided until a baseline is measured.'],
'Q-JOURNEY':['Journey: User opens the app, provides an input, reviews the result, and confirms completion.','Journey: Operator opens the dashboard, selects an item, reviews its evidence, and exports a local report.'],
'Q-ACCEPTANCE':['Scenario: Complete the primary task\\n  Given a signed-in user with permission\\n  When the user submits valid input\\n  Then the expected result is visible and saved','Scenario: Reject invalid input\\n  Given a user completing the primary form\\n  When required input is missing\\n  Then the app explains the error and preserves the draft'],
'Q-DATA-OWNERSHIP':['The workspace owner controls data retention, export, and deletion; users can export their own data.','The individual user owns their records and controls export and deletion; retention must be agreed before release.'],
'Q-TRUST':['Trust boundary: authenticated users can access only records in their own workspace.','Trust boundary: data stays on the local device; network access requires explicit approval.'],
'Q-APPROVAL':['Publishing, deployment, deletion, payments, credentials, and external messages require human approval.','This first release only reads local data; any future external or destructive action requires separate human approval.'],
'Q-SUCCESS-EVENT':['task_completed: record completion, elapsed time, and errors within the selected workspace.','report_exported: record a successful local export and its elapsed time without logging private report contents.']
}};if(question.id.startsWith('Q-UX-')){{const state=question.id.slice(5).toLowerCase();const states={{loading:['Show progress and keep the layout stable.','Show the current step and offer cancellation where safe.'],empty:['Explain how to add the first item.','Show a clearly labelled example and a button to create a real item.'],error:['Preserve the draft, explain the problem, and offer retry.','Keep the last safe result and provide a safe recovery action.'],success:['Confirm what completed and show the next useful action.','Show the saved result and how to review or undo it where possible.'],permission:['Explain the required role and how to request access.','Hide private data and provide a safe route back.'],offline:['Preserve read-only cached data and explain how to reconnect.','Preserve the draft locally and require reconnection before submission.'],recovery:['Resume the interrupted action without duplication.','Restore the last safe draft and require confirmation before retry.'],accessibility:['Expose control names, roles, keyboard focus order, and status announcements.','Support keyboard operation, visible focus, readable contrast, and associated form errors.']}};return (states[state]||['Explain the current state and the next safe action.']).map(answer=>`${{state}}: ${{answer}}`);}}return choices[question.id]||['This decision needs clarification from the product owner before implementation.'];}}
function guidedAnswerFormat(question){{if(question.id==='Q-ACTORS')return ' Use Role: responsibility, for example Operator: reviews signals.';if(question.id.startsWith('Q-UX-'))return ` Begin with ${{question.id.slice(5).toLowerCase()}}: followed by the visible state and next safe action.`;return '';}}
async function sendGuided(body){{if(guidedBusy)return null;guidedBusy=true;const generation=guidedGeneration,requestedMode=mode;button.disabled=true;const controls=[...result.querySelectorAll('button')];controls.forEach(control=>control.disabled=true);try{{const response=await fetch('/api/product-grill',{{method:'POST',headers:{{'Content-Type':'application/json','X-Factory-Studio-Token':token}},body:JSON.stringify(body)}});const payload=await response.json();if(generation!==guidedGeneration||mode!==requestedMode)return null;if(!response.ok){{renderFailure(payload);return null;}}return payload;}}catch(error){{if(generation===guidedGeneration&&mode===requestedMode)renderFailure({{code:'NETWORK_ERROR',message:String(error)}});return null;}}finally{{guidedBusy=false;button.disabled=false;controls.forEach(control=>control.disabled=false);}}}}
function renderGuided(payload){{saveGuidedBookmark(payload);guidedSession=payload.session;guidedConfirmation=null;guidedDraft=payload;currentMission=null;result.className='';result.textContent='';addText('result-title',payload.status==='ready_for_confirmation'?'Review your PRD before confirming':'Clarify your product, one decision at a time');addText('result-row','Choose a starting point, then edit it to fit your app. Choices are examples, not verified facts. Your answers become the PRD; confirmation does not approve execution or release.');const preview=document.createElement('details');preview.open=payload.status==='ready_for_confirmation';const summary=document.createElement('summary');summary.textContent='Review the exact current PRD';const source=document.createElement('pre');source.style.whiteSpace='pre-wrap';source.style.overflowWrap='anywhere';source.textContent=payload.source_text;preview.append(summary,source);result.appendChild(preview);addText('result-row',`PRD SHA-256: ${{payload.source_sha256}}`);const answers=[];payload.questions.forEach((question,index)=>{{const field=document.createElement('div');field.className='field';const label=document.createElement('label');const input=document.createElement('textarea');input.id=`guided-answer-${{index}}`;input.maxLength=2000;if(question.gap_code==='SPEC_EXAMPLE')input.placeholder='Given …\\nWhen …\\nThen …';label.htmlFor=input.id;label.textContent=question.return_to==='intake_grill'?'SpecLine · '+question.title:question.title;const explanation=document.createElement('p');explanation.className='result-row';explanation.textContent=question.prompt;const hint=document.createElement('p');hint.className='result-row';hint.textContent=`Suggested starting point: ${{question.recommendation}}${{guidedAnswerFormat(question)}}`;input.setAttribute('aria-describedby',`guided-hint-${{index}}`);hint.id=`guided-hint-${{index}}`;const choiceLabel=document.createElement('label');const choice=document.createElement('select');choice.id=`guided-choice-${{index}}`;choiceLabel.htmlFor=choice.id;choiceLabel.textContent='Choose a starting point or write your own';const custom=document.createElement('option');custom.value='';custom.textContent='Custom answer / edit a choice';choice.appendChild(custom);guidedAnswerOptions(question).forEach((answer,optionIndex)=>{{const option=document.createElement('option');option.value=String(optionIndex);option.textContent=answer;choice.appendChild(option);}});choice.setAttribute('aria-describedby',hint.id);choice.onchange=()=>{{if(choice.value!=='')input.value=guidedAnswerOptions(question)[Number(choice.value)];input.setCustomValidity('');input.focus();}};input.addEventListener('input',()=>{{choice.value='';input.setCustomValidity('');}});field.append(label,explanation,hint);if(choice.options.length>1)field.append(choiceLabel,choice);field.append(input);result.appendChild(field);answers.push({{question,input,field}});}});if(payload.deferred_questions.length)addText('result-row',`${{payload.deferred_questions.length}} dependent questions will follow after these decisions.`);if(answers.length){{const save=guidedButton('Save my answers',async()=>{{const invalid=answers.find(row=>!row.input.value.trim());if(invalid){{invalid.field.hidden=false;validateGuidedAnswer(invalid.input);return;}}const rows=answers.filter(row=>row.input.value.trim()).map(row=>({{question_id:row.question.id,answer:row.input.value}}));if(!rows.length){{answers[0].input.focus();answers[0].input.setCustomValidity('Write at least one answer.');answers[0].input.reportValidity();answers[0].input.oninput=()=>answers[0].input.setCustomValidity('');return;}}const next=await sendGuided({{action:'product-grill-answer',session_path:guidedSession.path,session_sha256:guidedSession.session_sha256,answers:rows}});if(next)renderGuided(next);}});guidedStepper(answers,save);if(payload.ready_slice)showIndependentSlice(payload.ready_slice);}}else if(payload.status==='ready_for_confirmation')guidedButton('Confirm this PRD',confirmGuided);else if(payload.status==='deep_review_required')guidedButton('Continue with deeper questions',async()=>{{const next=await sendGuided({{action:'product-grill-start',prompt:payload.source_text,name:document.getElementById('name').value,mode:'deep'}});if(next)renderGuided(next);}});renderAgentHandoff(payload.agent_handoff);result.scrollIntoView({{block:'start'}});}}
function showIndependentSlice(slice){{
  addText('result-row','Independent work can be planned now. Unanswered questions stay open. Resume the interview to continue.');
  guidedButton('Plan only '+slice.requirements.join(', '),async()=>{{
    const next=await sendGuided({{action:'product-grill-plan-slice',session_path:guidedSession.path,session_sha256:guidedSession.session_sha256,slice_id:slice.id,confirmed:true}});
    if(next){{renderMission(next);addText('result-row','Only this slice is planned. The full PRD still needs your review.');}}
  }});
}}
async function confirmGuided(){{const payload=await sendGuided({{action:'product-grill-confirm',session_path:guidedSession.path,session_sha256:guidedSession.session_sha256,confirmed:true}});if(!payload)return;guidedConfirmation=payload.confirmation;result.textContent='';addText('result-title','PRD confirmed. Prepare the first mission.');addText('result-row',`Confirmed PRD: ${{payload.source_sha256}}`);addText('result-row','The next step prepares a bounded mission for separate execution approval.');guidedButton('Compile reviewed PRD',compileGuided);}}
async function compileGuided(){{const payload=await sendGuided({{action:'product-guided-compile',confirmation_path:guidedConfirmation.path,confirmation_sha256:guidedConfirmation.sha256,owner:document.getElementById('owner').value,executor:document.getElementById('executor').value,resolution_mode:document.getElementById('resolution-mode').value}});if(payload)renderMission(payload);}}
document.getElementById('resume-guided').onclick=resumeGuided;
['prompt','name'].forEach(id=>document.getElementById(id).addEventListener('input',()=>{{guidedGeneration++;guidedSession=null;guidedConfirmation=null;guidedDraft=null;if(mode==='mission'){{result.textContent='Draft changed. Start the PRD interview again before confirming.';currentMission=null;}}}}));
form.addEventListener('submit',async(event)=>{{event.preventDefault();button.disabled=true;result.className='';result.textContent=mode==='mission'?'Preparing your PRD questions...':'Compiling locally...';
const target=new FormData(form).get('target'); const body=mode==='mission'?{{action:'product-grill-start',prompt:document.getElementById('prompt').value,name:document.getElementById('name').value,mode:'deep'}}:{{action:'create',target,prompt:document.getElementById('prompt').value,name:document.getElementById('name').value,purpose:document.getElementById('purpose').value,trigger:document.getElementById('trigger').value,deployment_profile:document.getElementById('deployment-profile').value}};
try{{if(mode==='mission'){{guidedGeneration++;const payload=await sendGuided(body);if(payload)renderGuided(payload);return;}}const response=await fetch('/api/create',{{method:'POST',headers:{{'Content-Type':'application/json','X-Factory-Studio-Token':token}},body:JSON.stringify(body)}});const payload=await response.json();if(!response.ok){{renderFailure(payload);return;}}result.textContent=`Compiled ${{payload.target_kind}}\n${{payload.out_dir}}\nDeployment: ${{payload.deployment.profile.label}}\nApproval: ${{payload.deployment.profile.approval}}\nExternal effects authorized: ${{payload.deployment.external_effects_authorized}}\nReceipt: ${{payload.receipt}}\nState: ${{payload.status}}`;}}
catch(error){{renderFailure({{code:'NETWORK_ERROR',message:String(error)}});}}finally{{button.disabled=false;}}}});
const requestedMode=new URLSearchParams(location.search).get('mode');if(requestedMode==='dashboard')setMode('dashboard');else if(requestedMode==='product')setMode('mission');else if(requestedMode==='assembly')setMode('assembly');else if(requestedMode==='savings')setMode('savings');else setMode('starter');
</script><script src="/studio_audit.js" defer></script></body></html>"""


def _audit(root: Path, payload: dict[str, Any], fields: set[str]) -> dict[str, Any]:
    if set(payload) != fields:
        raise StudioRequestError("AUDIT_REQUEST_INVALID", "invalid request fields")
    projection = deep_scan_projection(root)[0]
    if payload.get("run_id") != projection.get("run_id") or payload.get(
        "expected_state_content_sha256"
    ) != projection.get("state_content_sha256"):
        raise StudioRequestError("AUDIT_STALE", "audit changed; refresh", 409)
    return projection


def prepare_studio_repair_scope(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Prepare a sealed local proposal from current selected audit findings."""
    projection = _audit(
        root, payload, {"run_id", "expected_state_content_sha256", "finding_ids"}
    )
    if projection.get("observed_state") in {"RUNNING", "PAUSE_REQUESTED"}:
        raise StudioRequestError(
            "AUDIT_ACTIVE", "stop the audit before proposal preparation", 409
        )
    ids = payload["finding_ids"]
    if not isinstance(ids, list) or len(ids) > 20:
        raise StudioRequestError("FINDINGS_INVALID", "select at most 20 findings", 400)
    try:
        scope = create_repair_scope(
            root,
            "Studio selected audit findings",
            audit_run_id=projection["run_id"],
            finding_ids=ids,
        )
        artifacts = write_repair_scope_artifacts(
            scope, root, Path(root) / ".factory/repair-scopes"
        )
    except (RepairSandboxError, OSError, ValueError) as exc:
        raise StudioRequestError("REPAIR_SCOPE_REJECTED", str(exc), 409) from exc
    base = Path(root).resolve()
    paths = {
        key: Path(value).resolve().relative_to(base).as_posix()
        for key, value in artifacts["paths"].items()
    }
    return {
        "scope_id": scope["scope_id"],
        "finding_ids": scope["finding_ids"],
        "paths": paths,
    }


def request_studio_audit_pause(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Request runner cooperation to pause the exact current audit origin."""
    projection = _audit(root, payload, {"run_id", "expected_state_content_sha256"})
    if projection.get("observed_state") != "RUNNING":
        raise StudioRequestError("AUDIT_NOT_RUNNING", "audit is not running", 409)
    return pause_deep_run(root, projection["run_id"])


def _janitor_html(token: str) -> str:
    source = Path(__file__).with_name("studio_janitor.html").read_text(encoding="utf-8")
    return source.replace("__JANITOR_TOKEN__", json.dumps(token))


def _linear_integration_html(token: str) -> str:
    source = (
        Path(__file__).with_name("studio_integrations.html").read_text(encoding="utf-8")
    )
    return source.replace("__FACTORY_STUDIO_TOKEN__", json.dumps(token))


_TRACKER_WORK = threading.Lock()


def _studio_tracker_target(provider, payload):
    """Use the operator's pinned site. The browser never supplies an origin or a secret."""
    from . import integrations as api

    if provider == "linear":
        alias = api._linear_alias(payload["connection"])
        state = api.linear_connection_status(alias)
        if state.get("state") not in ("CONNECTED", "EXPIRED"):
            raise StudioRequestError(
                "CONNECTION_REQUIRED", "Connect Linear or check the saved name.", 409
            )
        return {"connection": alias}
    site = os.environ.get("FACTORY_JIRA_SITE", "").strip().rstrip("/")
    try:
        api._issue_target("jira", "CF-1", site)
        api._issue_credentials("jira")
    except api.IssueIntegrationError as exc:
        raise StudioRequestError(
            "JIRA_SETUP_REQUIRED",
            "Set FACTORY_JIRA_SITE, FACTORY_JIRA_EMAIL and FACTORY_JIRA_TOKEN on the Studio host and restart Studio.",
            409,
        ) from exc
    return {"site": site}


def _tracker_import(root, provider, target, issue, criteria):
    from contextlib import nullcontext
    from . import integrations as api

    site = target.get("site", "")
    api._issue_target(provider, issue, site)
    grant = (
        api.use_linear_connection(target["connection"])
        if provider == "linear"
        else nullcontext()
    )
    with grant:
        saved = api.import_issue(
            root,
            provider,
            issue,
            site=site,
            criteria=criteria,
            web=target.get("web", False),
        )
    result = {"state": "IMPORTED", "receipt": saved["path"], "issue": issue}
    if criteria:
        result["command"] = (
            f"factory issues draft --imported .factory/issues/import-{saved['sha256']}.json"
            " --contract checks.json --observations observations.json --json"
        )
    return result


def _tracker_preview(root, provider, target, payload):
    from collections import Counter
    from .integrations import sync_proof_issues

    fields = ("team",) if provider == "linear" else ("project", "issue_type")
    options = {key: payload[key] for key in (*fields, "completed_state")}
    saved = sync_proof_issues(root, provider=provider, apply=False, **target, **options)
    counts = Counter(row["action"] for row in saved["actions"])
    # Only copy the validated, non-mutating preview. User input is never executed.
    argv = (
        ["--connection", target["connection"], "--team", options["team"]]
        if provider == "linear"
        else [
            "--provider",
            "jira",
            "--expert-token",
            "--site",
            target["site"],
            "--project",
            options["project"],
            "--issue-type",
            options["issue_type"],
        ]
    )
    return {
        "command": " ".join(
            [
                "factory",
                "issues",
                "sync",
                *argv,
                "--completed-state",
                options["completed_state"],
                "--json",
            ]
        ),
        "state": saved["state"],
        "receipt": saved["path"],
        "head": saved["head"][:12],
        "track": counts["PROPOSE_TRACK"],
        "verify": counts["PROPOSE_VERIFY_CLOSE"],
        "review": saved["review_required"],
        "gate": saved["proof_outcome"],
    }


def _tracker_inputs(payload):
    fields = payload.copy()
    criteria = (
        fields.pop("criteria", [])
        if fields.get("action") in ("import", "web-import")
        else []
    )
    if (
        not isinstance(criteria, list)
        or len(criteria) > 64
        or not all(isinstance(c, str) and 0 < len(c.strip()) <= 2048 for c in criteria)
        or not all(
            isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}", v)
            for v in fields.values()
        )
    ):
        raise StudioRequestError(
            "TRACKER_REQUEST_INVALID",
            "Check the fields and enter one criterion per line.",
        )
    return fields, criteria


def _tracker_read(root, provider, action, payload, criteria):
    from . import integrations as api

    if action == "destinations":
        return {
            "state": "DESTINATIONS",
            "choices": api.linear_issue_destinations(payload["connection"]),
        }
    if action == "connect":
        return api.jira_web_connect(root)
    if action == "web-import":
        site = "https://" + payload["tenant"] + ".atlassian.net"
        return _tracker_import(
            root, provider, {"site": site, "web": True}, payload["issue"], criteria
        )
    target = _studio_tracker_target(provider, payload)
    if action == "status":
        return {"state": "CONFIGURED", **target}
    if action == "import":
        return _tracker_import(root, provider, target, payload["issue"], criteria)
    return _tracker_preview(root, provider, target, payload)


def _studio_tracker_request(root, payload):
    payload, criteria = _tracker_inputs(payload)
    provider = payload.get("provider")
    action = payload.get("action")
    fields = {"action", "provider"}
    if provider == "linear":
        fields.add("connection")
    if action == "web-import":
        fields.update({"issue", "tenant"})
    elif action == "import":
        fields.add("issue")
    elif action == "preview":
        fields.add("completed_state")
        fields.update({"team"} if provider == "linear" else {"project", "issue_type"})
    common = ("status", "preview", "import")
    valid = (provider == "linear" and action in (*common, "destinations")) or (
        provider == "jira" and action in (*common, "connect", "web-import")
    )
    if not valid or set(payload) != fields:
        raise StudioRequestError(
            "TRACKER_REQUEST_INVALID", "Check the provider and required fields."
        )
    if not _TRACKER_WORK.acquire(blocking=False):
        raise StudioRequestError(
            "TRACKER_BUSY",
            "A tracker request is already running. Wait for its receipt.",
            409,
        )
    try:
        return _tracker_read(root, provider, action, payload, criteria)
    except StudioRequestError:
        raise
    except (ValueError, OSError, KeyError, TypeError) as exc:
        message = {
            "ISSUE_SYNC_REQUIRES_CLEAN_WORKTREE": "Commit or stash changes, then preview again.",
            "ISSUE_SYNC_CHECKOUT_CHANGED": "The branch changed. Run a fresh preview.",
            "LINEAR_SYNC_UUID_INVALID": "Enter the team and completed state UUIDs.",
            "JIRA_CLI_REQUIRED": "Install Atlassian CLI outside this project, restart Studio and choose Connect Jira.",
            "JIRA_CLI_INCOMPLETE": "Jira did not complete the request. Check the Atlassian CLI sign-in, site and ticket permissions.",
            "JIRA_SITE_MISMATCH": "The returned ticket did not match the Jira site. Select the correct site in Atlassian CLI.",
            "LINEAR_DESTINATIONS_INCOMPLETE": "The team list is incomplete. Enter the team and state IDs directly.",
            "ISSUE_IDENTIFIER_INVALID": "Use the issue key, for example APP-123.",
            "ISSUE_SYNC_REQUIRES_REPO_ROOT": "Start Studio at the Git repository root.",
        }.get(
            str(exc).split(":")[0],
            "Check the tracker permissions, project and identifiers, then retry.",
        )
        raise StudioRequestError("TRACKER_UNAVAILABLE", message, 422) from exc
    finally:
        _TRACKER_WORK.release()


def _linear_connection_from_studio(payload: dict[str, Any]) -> dict[str, Any]:
    from .integrations import (
        IssueIntegrationError,
        connect_linear_connection,
        linear_connection_status,
    )

    action, alias = payload.get("action"), payload.get("connection")
    enable_sync = payload.get("enable_sync", False)
    if action not in ("status", "connect") or type(enable_sync) is not bool:
        raise StudioRequestError(
            "LINEAR_REQUEST_INVALID", "Choose a Linear connection action."
        )
    try:
        current = linear_connection_status(alias)
        if action == "connect":
            if current["state"] != "NOT_CONNECTED":
                raise StudioRequestError(
                    "LINEAR_CONNECTION_EXISTS",
                    "Use a new connection name or disconnect the saved grant with Factory CLI.",
                    409,
                )
            if not _LINEAR_CONSENT_LOCK.acquire(blocking=False):
                raise StudioRequestError(
                    "LINEAR_CONSENT_BUSY",
                    "Complete the open Linear consent before retrying.",
                    409,
                )
            try:
                connect_linear_connection(
                    alias, enable_sync=enable_sync, announce=False
                )
                current = linear_connection_status(alias)
            finally:
                _LINEAR_CONSENT_LOCK.release()
    except IssueIntegrationError as exc:
        errors = {
            "LINEAR_CONNECTION_INVALID": "Enter a connection name using letters, numbers, dots, underscores or hyphens.",
            "LINEAR_SECURE_VAULT_UNAVAILABLE": "Install the Factory issues extra and unlock your operating system’s secure vault.",
        }
        message = errors.get(
            str(exc),
            "Linear connection could not be completed. Check the connection before retrying.",
        )
        raise StudioRequestError("LINEAR_CONNECTION_FAILED", message, 422) from exc
    except StudioRequestError:
        raise
    except (ValueError, OSError) as exc:
        raise StudioRequestError(
            "LINEAR_CONNECTION_FAILED",
            "Linear consent did not complete. Check the connection before retrying.",
            422,
        ) from exc
    return {
        "connection": current["connection"],
        "state": current["state"],
        "sync_enabled": current.get("sync_enabled") is True,
    }


class _StudioHandler(BaseHTTPRequestHandler):
    server_version = "FactoryStudio/1"
    studio_root = Path(".")
    studio_token = ""
    activity_entrypoint = False
    status_payload: dict[str, Any] = {}
    frame_ancestors = "'none'"
    image_sources = "'self'"

    def _headers(
        self,
        status: int,
        content_type: str,
        content_length: int = 0,
        *,
        etag: str | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_length))
        if etag is not None:
            self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; "
            f"img-src {self.image_sources}; frame-ancestors {self.frame_ancestors}",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.frame_ancestors == "'none'":
            self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def _json(self, status: int, value: dict[str, Any]) -> None:
        self._json_body(status, json.dumps(value, sort_keys=True).encode("utf-8"))

    def _json_body(self, status: int, body: bytes, tag: str | None = None) -> None:
        unchanged = tag is not None and self.headers.get("If-None-Match") == tag
        self._headers(
            304 if unchanged else status,
            "application/json; charset=utf-8",
            len(body),
            etag=tag,
        )
        if not unchanged:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.close_connection = True  # Client closed a pending status read.

    def _error(self, status: int, code: str, message: str) -> None:
        self._json(
            status,
            {
                "schema": "factory.studio.error.v1",
                "code": code,
                "message": message,
                "failure": explain_failure(code, message),
            },
        )

    def _has_valid_token(self) -> bool:
        return secrets.compare_digest(
            self.headers.get("X-Factory-Studio-Token", ""), self.studio_token
        )

    def _has_local_host(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        port = self.server.server_port
        return len(hosts) == 1 and hosts[0] in {
            f"{LOOPBACK_HOST}:{port}",
            f"localhost:{port}",
        }

    def _serve_favicon(self) -> None:
        self._headers(204, "image/x-icon")

    def _janitor_payload(self, root: Path) -> dict[str, Any]:
        from .cli_ops import janitor_workspace_summary

        return janitor_workspace_summary(root)

    def _serve_html(self, renderer: Callable[[str], str]) -> None:
        if not self._has_local_host():
            self._error(403, "ORIGIN_REJECTED", "Use the local Studio URL")
            return
        body = renderer(self.studio_token).encode("utf-8")
        self._headers(200, "text/html; charset=utf-8", len(body))
        self.wfile.write(body)

    def _serve_audit_asset(self) -> None:
        body = Path(__file__).with_name("studio_audit.js").read_bytes()
        self._headers(200, "text/javascript; charset=utf-8", len(body))
        self.wfile.write(body)

    def _serve_status(self) -> None:
        payload = dict(self.status_payload)
        payload["listener"] = {**payload["listener"], "port": self.server.server_port}
        self._json(200, payload)

    def _serve_token_json(
        self, operation: Callable[[Path], dict[str, Any] | tuple[bytes, str]]
    ) -> None:
        if not self._has_valid_token():
            self._error(403, "TOKEN_REQUIRED", "valid Studio session token required")
            return
        value = operation(self.studio_root)
        if isinstance(value, tuple):
            self._json_body(200, *value)
        else:
            self._json(200, value)

    def _graph_ops_payload(self, root: Path) -> dict[str, Any]:
        payload = graph_ops_snapshot(root)
        stages = MeterLog(root).stages()
        payload["live_telemetry"] = {
            "activity": activity_snapshot(root),
            "meter": live_snapshot(root, stages=stages),
            "recent_runs": _recent_run_stats(root, limit=3, stages=stages),
            "refresh_interval_ms": 1000,
            "scope_limits": [
                "Live telemetry is local and aggregate-safe.",
                "Unknown usage, cost, queue, and productivity values remain unavailable.",
            ],
        }
        return payload

    def _serve_activity(self) -> None:
        template = (
            Path(__file__).with_name("studio_activity.html").read_text(encoding="utf-8")
        )
        self._serve_html(
            lambda token: template.replace(
                "__FACTORY_STUDIO_TOKEN__", json.dumps(token)
            )
        )

    def _get_route_handler(self) -> Callable[[], None] | None:
        if self.path == "/activity" or (self.path == "/" and self.activity_entrypoint):
            return self._serve_activity
        if self.path == "/favicon.ico":
            return self._serve_favicon
        if self.path == "/studio_audit.js":
            return self._serve_audit_asset
        page_routes = {
            "/": _studio_html,
            "/graph-ops": graph_ops_html,
            "/janitor": _janitor_html,
            "/integrations": _linear_integration_html,
        }
        renderer = page_routes.get(self.path.split("?", 1)[0])
        if renderer is not None:
            return lambda: self._serve_html(renderer)
        api_routes: dict[str, Callable[[], None]] = {
            "/api/status": self._serve_status,
            "/api/dashboard": lambda: self._serve_token_json(studio_dashboard),
            "/api/delivery-evidence": lambda: self._serve_token_json(
                studio_delivery_evidence
            ),
            "/api/activity": lambda: self._serve_token_json(activity_snapshot),
            "/api/savings": lambda: self._serve_token_json(public_savings_report),
            "/api/developer-memory": lambda: self._serve_token_json(
                developer_memory_snapshot
            ),
            "/api/graph-ops": lambda: self._serve_token_json(self._graph_ops_payload),
            "/api/janitor": lambda: self._serve_token_json(self._janitor_payload),
            "/api/studio-audit": lambda: self._serve_token_json(
                lambda root: deep_scan_projection(root)[0]
            ),
            "/api/test-report": lambda: self._serve_token_json(read_junit_report),
            "/api/coverage-report": lambda: self._serve_token_json(
                lambda root: read_runtime_coverage_report(root, include_files=True)
            ),
        }
        return api_routes.get(self.path)

    def do_GET(self) -> None:
        """Serve only the Studio shell and its public boundary status."""
        handler = self._get_route_handler()
        if handler is None:
            self._error(404, "NOT_FOUND", "route not found")
            return
        handler()

    def _content_length(self) -> int | None:
        try:
            return int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._error(400, "LENGTH_INVALID", "invalid content length")
            return None

    def _is_post_route(self) -> bool:
        return self.path in {
            "/api/create",
            "/api/product",
            "/api/product-grill",
            "/api/journey",
            "/api/mission-decision",
            "/api/continue",
            "/api/savings",
            "/api/graph-ops-authorize",
            "/api/graph-ops-run",
            "/api/activity/stop",
            "/api/studio-audit/prepare",
            "/api/studio-audit/pause",
            "/api/integrations/linear",
            "/api/integrations/issues",
        }

    def _drain_rejected_body(self, content_length: int) -> None:
        if 0 < content_length <= MAX_BODY_BYTES:
            self.connection.settimeout(UNAUTHORIZED_DRAIN_TIMEOUT_SECONDS)
            try:
                self.rfile.read(content_length)
            except (TimeoutError, socket.timeout, OSError):
                pass

    def _reject_post(self, status: int, code: str, message: str) -> None:
        # Closing with unread request bytes can reset the socket on Windows.
        self.close_connection = True
        rejected_length = self._content_length()
        if rejected_length is not None:
            self._drain_rejected_body(rejected_length)
            self._error(status, code, message)

    def _read_post_payload(self) -> dict[str, Any] | None:
        length = self._content_length()
        if length is None:
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            self.close_connection = True
            self._error(413, "BODY_LIMIT", f"body must be 1-{MAX_BODY_BYTES} bytes")
            return None
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(payload, dict):
            raise StudioRequestError(
                "JSON_OBJECT_REQUIRED", "request must be a JSON object"
            )
        return payload

    def _stop_activity_from_studio(self, payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("action") != "request-stop":
            raise StudioRequestError(
                "ACTION_UNSUPPORTED", "activity stop endpoint requires request-stop"
            )
        try:
            return request_stop(self.studio_root)
        except ValueError as exc:
            raise StudioRequestError("NO_ACTIVE_ASSEMBLY", str(exc), 409) from exc

    def _dispatch_post_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.path == "/api/integrations/issues":
            return _studio_tracker_request(self.studio_root, payload)
        if self.path == "/api/integrations/linear":
            return _linear_connection_from_studio(payload)
        if self.path == "/api/activity/stop":
            return self._stop_activity_from_studio(payload)
        if self.path == "/api/studio-audit/prepare":
            return prepare_studio_repair_scope(self.studio_root, payload)
        if self.path == "/api/studio-audit/pause":
            return request_studio_audit_pause(self.studio_root, payload)
        handlers: dict[str, Callable[[Path, dict[str, Any]], dict[str, Any]]] = {
            "/api/create": create_from_studio,
            "/api/product": create_product_mission_from_studio,
            "/api/product-grill": product_grill_from_studio,
            "/api/journey": journey_from_studio,
            "/api/mission-decision": decide_product_mission_from_studio,
            "/api/continue": continue_from_studio,
            "/api/savings": savings_from_studio,
            "/api/graph-ops-authorize": authorize_graph_ops_from_studio,
            "/api/graph-ops-run": run_graph_ops_reality_check_from_studio,
        }
        return handlers[self.path](self.studio_root, payload)

    def do_POST(self) -> None:
        """Accept one token-bound target creation request within the size limit."""
        if not self._is_post_route():
            self._reject_post(404, "NOT_FOUND", "route not found")
            return
        if not self._has_valid_token():
            self._reject_post(
                403, "TOKEN_REQUIRED", "valid Studio session token required"
            )
            return
        if self.path in {"/api/integrations/linear", "/api/integrations/issues"}:
            origins = self.headers.get_all("Origin")
            if not self._has_local_host() or (
                origins and origins != [f"http://{self.headers['Host']}"]
            ):
                self.close_connection = True
                length = self._content_length()
                if length is not None:
                    self._drain_rejected_body(length)
                    self._error(403, "ORIGIN_REJECTED", "Use the local Studio URL")
                return
        try:
            payload = self._read_post_payload()
            if payload is None:
                return
            result = self._dispatch_post_payload(payload)
        except StudioRequestError as exc:
            self._json(
                exc.status,
                {
                    "schema": "factory.studio.error.v1",
                    "code": exc.code,
                    "message": exc.message,
                    "failure": exc.guidance,
                },
            )
            return
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._error(400, "JSON_INVALID", "request body must be valid UTF-8 JSON")
            return
        except Exception as exc:
            self._error(
                500,
                "INTERNAL_ERROR",
                f"{type(exc).__name__}: request failed before an artifact was committed",
            )
            return
        self._json(201, result)

    def log_message(self, format: str, *args: object) -> None:
        """Suppress the default request log so request data stays out of stdout."""
        return


def _appforge_gallery_html(token: str) -> str:
    asset = (
        Path(__file__).with_name("appforge_gallery.html").read_text(encoding="utf-8")
    )
    return asset.replace("__FACTORY_TOKEN__", json.dumps(token))


_MEDIA_ID = re.compile(r"[A-Za-z0-9._-]{1,120}")


def _activity_html(token: str) -> str:
    asset = Path(__file__).with_name("studio_live.html").read_text(encoding="utf-8")
    return asset.replace("__FACTORY_TOKEN__", json.dumps(token))


# The activity viewer is read-only (POST is refused), so IDE and agent panes
# may embed it. Only loopback pages and local webview schemes qualify; Studio,
# which accepts writes, keeps frame-ancestors 'none'.
ACTIVITY_FRAME_ANCESTORS = (
    "'self' http://127.0.0.1:* http://localhost:* "
    "vscode-webview: vscode-file: tauri: http://tauri.localhost"
)


_FRAME_LOCK = threading.Lock()


class _ActivityHandler(_StudioHandler):
    frame_ancestors = ACTIVITY_FRAME_ANCESTORS
    image_sources = "'self' blob:"

    def handle(self):
        from .live_activity import app_scope

        with app_scope(getattr(self.server, "workflow_scope", None)):
            super().handle()

    def _snapshot(self, root):
        from .worker_budget import shared_resource_budget

        data = live_view_snapshot(root)
        active = len(data["active_by_brick"])
        if active:
            limit = os.environ.get("FACTORY_MODEL_TOKEN_BUDGET", "")
            tokens = int(limit) if re.fullmatch("[0-9]{1,12}", limit) else None
            data["resources"] = shared_resource_budget(active, model_tokens=tokens)
        return data

    def _shared_snapshot(self, root):
        """Join overlapping, authenticated reads on this server. Never reuse a past frame."""
        from concurrent.futures import Future

        with _FRAME_LOCK:
            pending = getattr(self.server, "live_frame", None)
            if pending is None:
                self.server.live_frame = frame = Future()
        if pending is not None:
            return pending.result(timeout=2.5)
        try:
            body = json.dumps(self._snapshot(root), sort_keys=True).encode("utf-8")
            result = body, f'"{hashlib.sha256(body).hexdigest()}"'
        except BaseException as exc:
            frame.set_exception(exc)
            raise
        else:
            frame.set_result(result)
            return result
        finally:
            with _FRAME_LOCK:
                self.server.live_frame = None

    def _serve_reporting(self):
        from .live_activity import reporting_snapshot

        if (
            not self._has_local_host()
            or not self._has_valid_token()
            or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"
        ):
            self._error(403, "TOKEN_REQUIRED", "Use the local activity tab")
            return
        self._json(
            200,
            reporting_snapshot(self.studio_root, read=self.path.endswith("/summary")),
        )

    def _package_status(self, root):
        """Check only the selected Assembly on explicit request, never on a poll."""
        from .continuation import persisted_intent_view
        from .live_activity import _assembly_view

        from . import compat_sha

        assembly = _assembly_view(root) or {}
        feature = assembly.get("feature")
        if not isinstance(feature, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", feature
        ):
            return {"status": "NO_MISSION"}
        view = persisted_intent_view(root, feature)
        if (
            not view
            or not view.get("run_id")
            or compat_sha(view["run_id"]) != assembly.get("run_sha256")
            or (
                view["status"] == "LOCAL_PACKAGE_READY"
                and assembly.get("status") != "completed"
            )
            or (
                view["status"] == "WAITING_FOR_HUMAN"
                and assembly.get("status") != "waiting_for_human"
            )
        ):
            return {"status": "UNVERIFIED"}
        return {
            "status": view["status"],
            "feature": feature,
            "receipt": view["state_sha256"],
            "run_sha256": assembly["run_sha256"],
            **({"checkpoint": view["checkpoint"]} if "checkpoint" in view else {}),
        }

    def _serve_appforge_media(self, capture_id: str) -> None:
        from .appforge_design import appforge_gallery_media

        if not self._has_valid_token():
            self._error(403, "TOKEN_REQUIRED", "valid Studio session token required")
            return
        found = (
            appforge_gallery_media(self.studio_root, capture_id)
            if _MEDIA_ID.fullmatch(capture_id)
            else None
        )
        if found is None:
            self._error(404, "NOT_FOUND", "No verified screenshot with that id")
            return
        body, content_type = found
        self._headers(200, content_type, len(body))
        self.wfile.write(body)

    def do_GET(self) -> None:
        from .live_activity import activity_identity

        if not self._has_local_host():
            self._error(403, "ORIGIN_REJECTED", "Use the local activity URL")
            return
        self.server.last_view = monotonic()
        if self.path == "/api/live/health":
            self._json(200, activity_identity(self.studio_root))
        elif self.path.partition("?")[0] in {"/", "/activity"}:
            self._serve_html(_activity_html)
        elif self.path in ("/api/live/reporting", "/api/live/reporting/summary"):
            self._serve_reporting()
        elif self.path == "/api/live":
            try:
                self._serve_token_json(self._shared_snapshot)
            except TimeoutError:
                self._error(503, "BUSY", "Activity refresh is busy. Retry shortly.")
        elif self.path == "/api/live/package":
            self._serve_token_json(self._package_status)
        elif self.path == "/favicon.ico":
            self._serve_favicon()
        else:
            self._activity_gallery()

    def _activity_gallery(self):
        if self.path.partition("?")[0] == "/appforge":
            self._serve_html(_appforge_gallery_html)
        elif self.path == "/api/appforge/gallery":
            from .appforge_design import appforge_gallery_snapshot

            self._serve_token_json(appforge_gallery_snapshot)
        elif self.path.startswith("/api/appforge/media/"):
            self._serve_appforge_media(self.path.removeprefix("/api/appforge/media/"))
        else:
            self._error(404, "NOT_FOUND", "Activity route not found")

    def do_POST(self) -> None:
        self._error(405, "READ_ONLY", "The activity viewer cannot run commands")


class _AssistedActivityHandler(_ActivityHandler):
    """An explicitly started standalone viewer can request one fixed local check."""

    frame_ancestors = "'none'"

    def _snapshot(self, root):
        frame = super()._snapshot(root)
        command = frame["active_by_brick"].get("factory", {})
        busy = command.get("action") in ("scan", "check")
        frame["assistant"] = self.assistant.status(foreground=busy)
        return frame

    def do_POST(self) -> None:
        self.close_connection = True
        if self.path != "/api/live/recheck":
            return super().do_POST()
        if not (
            self._has_local_host()
            and self.headers.get_all("Origin") == ["http://" + self.headers["Host"]]
            and self.headers.get_all("Sec-Fetch-Site") == ["same-origin"]
            and self.headers.get_all("Content-Length") == ["0"]
            and "Transfer-Encoding" not in self.headers
            and self._has_valid_token()
        ):
            self._error(403, "REFUSED", "Use the local assisted tab.")
            return
        accepted = self.assistant.recheck()
        self._json(202 if accepted else 409, {"accepted": accepted})


def serve_activity(
    root: Path, directory: Path, port: int, *, background: bool, assistant=None
) -> None:
    """Serve local activity. Only foreground assisted sessions permit staged checks."""
    from .live_activity import live_app, write_live_record

    if background and assistant is not None:
        raise ValueError("Assisted checking requires a foreground session")
    base = _AssistedActivityHandler if assistant is not None else _ActivityHandler
    handler = type(
        "LocalActivity",
        (base,),
        {
            "studio_root": root,
            "studio_token": secrets.token_urlsafe(32),
            "assistant": assistant,
        },
    )
    with ThreadingHTTPServer((LOOPBACK_HOST, port), handler) as server:
        server.workflow_scope = live_app()
        server.daemon_threads = True
        server.last_view = monotonic()
        print(f"http://{LOOPBACK_HOST}:{server.server_port}/activity", flush=True)
        try:
            if background:
                write_live_record(
                    directory / "viewer.json", {"port": server.server_port}
                )
                server.timeout = 1
                while monotonic() - server.last_view < 600:
                    server.handle_request()
            else:
                server.serve_forever()
        except KeyboardInterrupt:
            pass


def make_handler(
    root: Path, token: str, *, activity: bool = False
) -> type[BaseHTTPRequestHandler]:
    """Bind immutable root and session data to a request handler class."""
    return type(
        "StudioHandler",
        (_StudioHandler,),
        {
            "studio_root": root,
            "studio_token": token,
            "activity_entrypoint": activity,
            "status_payload": studio_status(root, 0),
        },
    )


def create_server(
    root: Path, port: int = 0, *, activity: bool = False
) -> tuple[ThreadingHTTPServer, str]:
    """Create a loopback-only threaded development server and session token."""
    if port < 0 or port > 65535:
        raise StudioRequestError("PORT_INVALID", "port must be between 0 and 65535")
    resolved = Path(root).resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    server = ThreadingHTTPServer(
        (LOOPBACK_HOST, port), make_handler(resolved, token, activity=activity)
    )
    server.daemon_threads = True
    return server, token


def serve_studio(
    root: Path,
    port: int = 0,
    open_browser: bool = True,
    on_started: Callable[[str], None] | None = None,
    *,
    activity: bool = False,
) -> None:
    """Run Factory Studio until interrupted and always close its listener."""
    server, _token = create_server(root, port, activity=activity)
    route = "/activity" if activity else "/"
    url = f"http://{LOOPBACK_HOST}:{server.server_port}{route}"
    print(f"Factory Studio: {url}", flush=True)
    print(
        "Boundary: loopback development server; no deploy, publish, sign, credential, connector, or external-message authority.",
        flush=True,
    )
    if on_started:
        on_started(url)
    if open_browser:
        threading.Timer(0.2, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _studio_file(path: Path, anchor: Path, maximum: int) -> Path:
    """Resolve one regular file under anchor while rejecting links and reparse points."""
    anchor = anchor.resolve(strict=True)
    raw = Path(os.path.abspath(path))
    if not raw.is_relative_to(anchor):
        raise ValueError("Studio file must be beneath its declared root")
    current = anchor
    for part in raw.relative_to(anchor).parts:
        current = current / part
        info = current.lstat()
        if current.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Studio files cannot traverse links or reparse points")
    info = raw.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
        raise ValueError("Studio file must be a bounded regular file")
    return raw


def _studio_evidence_dir(root: Path, *, create: bool = False) -> Path:
    root = root.resolve(strict=True)
    factory_dir = root / ".factory"
    directory = factory_dir / "studio-journey"
    for path in (factory_dir, directory):
        if path.exists() and (
            path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 0x400
        ):
            raise ValueError("Studio evidence directory cannot be a link")
    if create:
        directory.mkdir(parents=True, exist_ok=True)
    if not directory.exists() or not directory.resolve(strict=True).is_relative_to(
        root
    ):
        raise ValueError(
            "Studio evidence directory is unavailable or outside the workspace"
        )
    return directory.resolve(strict=True)


def _studio_retained_attempts(root: Path) -> list[dict]:
    from .app_builder import _studio_sha

    raw_directory = root.resolve() / ".factory" / "studio-journey"
    directory = _studio_evidence_dir(root) if raw_directory.exists() else None
    attempts = []
    if directory is not None:
        for path in sorted(directory.glob("attempt-*.json"))[-24:]:
            try:
                receipt_path = _studio_file(path, directory.resolve(), 65_536)
                envelope = json.loads(receipt_path.read_text(encoding="utf-8"))
                attempt = envelope["receipt"]
                if envelope.get("receipt_sha256") == _studio_sha(attempt):
                    attempts.append(attempt)
            except (OSError, ValueError, KeyError, TypeError):
                continue
    return attempts[-24:]


def studio_journey_status(root: Path, payload: dict) -> dict:
    """Read journey receipts and current candidate binding without dispatch."""
    from .app_builder import (
        STUDIO_JOURNEY_MARKERS,
        STUDIO_JOURNEY_SCHEMA,
        _studio_binding,
        _studio_json,
    )

    _, _, verification, binding = _studio_binding(root, payload)
    attempts = _studio_retained_attempts(root)
    stages = {
        name: {"state": "missing_evidence", "attempts": []}
        for name in ("build", "preview", "verification", "repair")
    }
    for attempt in attempts:
        stage = attempt.get("stage")
        if stage == "verify":
            stage = "verification"
        if (
            stage in stages
            and attempt.get("candidate_sha256") == verification["candidate_sha256"]
            and attempt.get("binding_sha256") == verification["binding_sha256"]
        ):
            stages[stage]["attempts"].append(
                {
                    key: attempt.get(key)
                    for key in (
                        "stage",
                        "candidate_sha256",
                        "binding_sha256",
                        "plan_sha256",
                        "exit_code",
                        "ok",
                        "timed_out",
                        "cleanup_confirmed",
                        "container_removed",
                        "candidate_unchanged",
                        "path",
                    )
                }
            )
            stages[stage]["state"] = "executed" if attempt.get("ok") else "failed"
    for stage in stages.values():
        stage["attempts"] = stage["attempts"][-8:]
    response = {
        "schema": STUDIO_JOURNEY_SCHEMA,
        "candidate_sha256": verification["candidate_sha256"],
        "binding_sha256": verification["binding_sha256"],
        "stages": stages,
        "commands": [row["argv"] for row in binding["declaration"]["commands"]],
        "complete_application": False,
        "markers": list(STUDIO_JOURNEY_MARKERS),
        "invariants": {
            marker: "checked"
            if marker
            in {
                "STUDIO_JOURNEY_R1",
                "STUDIO_JOURNEY_R2",
                "STUDIO_JOURNEY_R8",
                "STUDIO_JOURNEY_R9",
            }
            else "not_applicable"
            for marker in STUDIO_JOURNEY_MARKERS
        },
        "limits": [
            "Status reads retained local receipts only; it does not execute project commands."
        ],
    }
    if len(_studio_json(response)) > 65_536:
        raise ValueError(
            "approved command manifest exceeds the Studio status response bound"
        )
    return response


def studio_journey_plan(root: Path, payload: dict) -> dict:
    """Create a digest-bound plan for one exact approved candidate argv."""
    from .app_builder import (
        STUDIO_ACTION_PLAN_SCHEMA,
        _STUDIO_MAX_LOG,
        _STUDIO_MAX_MEMORY,
        _STUDIO_MAX_PIDS,
        _STUDIO_MAX_TIME,
        _studio_argv,
        _studio_binding,
        _studio_sha,
        _studio_write,
    )

    binding_path, _, verification, binding = _studio_binding(root, payload)
    stage = payload.get("stage")
    if stage not in {"build", "verify"}:
        raise ValueError("stage must be build or verify")
    commands = binding["declaration"]["commands"]
    index = payload.get("command_index")
    if type(index) is not int or not 0 <= index < len(commands):
        raise ValueError("command_index is outside the approved manifest")
    command = commands[index]
    _studio_argv(command["argv"])
    if command.get("stage") not in {None, stage}:
        raise ValueError("selected command is not declared for this stage")
    image = payload.get("image")
    if not isinstance(image, str) or not re.fullmatch(
        r"[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}", image
    ):
        raise ValueError("image must be digest-pinned")
    plan = {
        "schema": STUDIO_ACTION_PLAN_SCHEMA,
        "stage": stage,
        "binding_path": str(binding_path),
        "binding_sha256": verification["binding_sha256"],
        "candidate_sha256": verification["candidate_sha256"],
        "candidate_files": binding["files"],
        "workspace": binding["workspace"],
        "command_id": command["id"],
        "argv": command["argv"],
        "image": image,
        "limits": {
            "timeout_seconds": _STUDIO_MAX_TIME,
            "memory_mib": _STUDIO_MAX_MEMORY,
            "pids": _STUDIO_MAX_PIDS,
            "network": "none",
            "workspace_mount": "read-only",
            "logs_per_stream_bytes": _STUDIO_MAX_LOG,
        },
    }
    plan["plan_sha256"] = _studio_sha(plan)
    path = _studio_write(root, "plan", plan)
    return {
        **plan,
        "path": str(path),
        "confirmation_required": {
            "argv": command["argv"],
            "candidate_sha256": verification["candidate_sha256"],
            "image": image,
        },
    }


def _studio_read_plan(root: Path, payload: dict) -> tuple[dict, str]:
    from .app_builder import (
        STUDIO_ACTION_PLAN_SCHEMA,
        _STUDIO_MAX_LOG,
        _STUDIO_MAX_MEMORY,
        _STUDIO_MAX_PIDS,
        _STUDIO_MAX_TIME,
        _studio_evidence_dir,
        _studio_file,
        _studio_sha,
    )

    plan_input = payload.get("plan_path") or payload.get("plan")
    if not isinstance(plan_input, str) or not plan_input:
        raise ValueError("plan_path is required")
    raw_plan = Path(plan_input)
    evidence_dir = _studio_evidence_dir(root)
    plan_path = _studio_file(
        raw_plan if raw_plan.is_absolute() else root / raw_plan, evidence_dir, 65_536
    )
    stored = json.loads(plan_path.read_text(encoding="utf-8"))
    plan = stored.get("receipt") if isinstance(stored, dict) else None
    if not isinstance(plan, dict) or stored.get("receipt_sha256") != _studio_sha(plan):
        raise ValueError("action plan receipt integrity differs")
    plan = dict(plan)
    digest = plan.pop("plan_sha256", None)
    if digest != payload.get("plan_sha256") or _studio_sha(plan) != digest:
        raise ValueError("action plan digest differs")
    plan["plan_sha256"] = digest
    required = {
        "schema",
        "stage",
        "binding_path",
        "binding_sha256",
        "candidate_sha256",
        "candidate_files",
        "workspace",
        "command_id",
        "argv",
        "image",
        "limits",
        "plan_sha256",
    }
    if set(plan) != required or plan.get("schema") != STUDIO_ACTION_PLAN_SCHEMA:
        raise ValueError("action plan schema or fields are invalid")
    if (
        plan["stage"] not in {"build", "verify"}
        or not isinstance(plan["image"], str)
        or not re.fullmatch(r"[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}", plan["image"])
    ):
        raise ValueError("action plan stage or pinned image is invalid")
    expected_limits = {
        "timeout_seconds": _STUDIO_MAX_TIME,
        "memory_mib": _STUDIO_MAX_MEMORY,
        "pids": _STUDIO_MAX_PIDS,
        "network": "none",
        "workspace_mount": "read-only",
        "logs_per_stream_bytes": _STUDIO_MAX_LOG,
    }
    if plan["limits"] != expected_limits:
        raise ValueError("action plan limits differ from enforced constants")
    return plan, digest


def _studio_bind_plan(root: Path, payload: dict, plan: dict) -> tuple[dict, dict]:
    from .app_builder import _studio_argv, _studio_revalidate

    if payload.get("confirmed") is not True:
        raise ValueError(
            "explicit confirmation of exact argv, candidate and image is required"
        )
    supplied_binding = payload.get("binding_path")
    if (
        supplied_binding is not None
        and (
            Path(supplied_binding)
            if Path(supplied_binding).is_absolute()
            else root / supplied_binding
        ).resolve()
        != Path(plan["binding_path"]).resolve()
    ):
        raise ValueError("confirmed binding differs from the planned candidate")
    binding_payload = {
        "binding_path": plan["binding_path"],
        "owner": payload.get("owner"),
    }
    _, _, verification, binding = _studio_revalidate(
        root, binding_payload, plan["binding_sha256"]
    )
    if (
        verification["candidate_sha256"] != plan["candidate_sha256"]
        or binding["files"] != plan["candidate_files"]
    ):
        raise ProductMissionError(
            "MISSION_CANDIDATE_INVALID",
            "candidate source hashes changed after planning",
        )
    command = next(
        (
            row
            for row in binding["declaration"]["commands"]
            if row["id"] == plan["command_id"]
        ),
        None,
    )
    if command is None or command["argv"] != plan["argv"]:
        raise ValueError("planned argv is no longer approved")
    _studio_argv(plan["argv"])
    return verification, binding


def _studio_bound_preview_bytes(
    binding: dict, relative_path: str, content: bytes
) -> None:
    from hashlib import sha256

    bound_file = next(
        (item for item in binding["files"] if item["path"] == relative_path), None
    )
    if (
        bound_file is None
        or bound_file["state"] != "existing"
        or sha256(content).hexdigest() != bound_file["sha256"]
    ):
        raise ProductMissionError(
            "MISSION_CANDIDATE_INVALID",
            "preview asset differs from bound candidate bytes",
        )


def serve_studio_preview_asset(
    root: Path,
    binding_path: Path,
    owner: str,
    relative_path: str,
    *,
    max_bytes: int = 524_288,
) -> dict:
    """Read one current, declared regular-file preview asset from the candidate."""
    from .app_builder import (
        _STUDIO_MAX_PREVIEW,
        _studio_file,
        verify_mission_candidate,
    )

    root = Path(root).resolve(strict=True)
    binding_given = Path(binding_path)
    binding_path = _studio_file(
        binding_given if binding_given.is_absolute() else root / binding_given,
        root,
        1_048_576,
    )
    verification = verify_mission_candidate(binding_path, root, owner=owner)
    binding = json.loads(binding_path.read_text(encoding="utf-8"))
    if (
        not isinstance(relative_path, str)
        or relative_path not in binding["declaration"]["paths"]
    ):
        raise ValueError("preview asset is not declared by the current candidate")
    candidate = Path(binding["workspace"]).resolve(strict=True)
    path = _studio_file(
        candidate / relative_path, candidate, min(max_bytes, _STUDIO_MAX_PREVIEW)
    )
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("preview asset must be a bounded regular candidate file")
    content = path.read_bytes()
    _studio_bound_preview_bytes(binding, relative_path, content)
    after = verify_mission_candidate(binding_path, root, owner=owner)
    if after["candidate_sha256"] != verification["candidate_sha256"]:
        raise ProductMissionError(
            "MISSION_CANDIDATE_INVALID", "candidate changed while reading preview"
        )
    text_extensions = {".html", ".htm", ".css", ".js", ".json", ".svg", ".txt", ".md"}
    if path.suffix.lower() not in text_extensions:
        raise ValueError("binary preview assets are not returned as text")
    try:
        text = content.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("preview asset must be UTF-8 text") from error
    media = {
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
    }
    csp = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'"
    if path.suffix.lower() in {".html", ".htm"}:
        meta = f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
        referrer = '<meta name="referrer" content="no-referrer">'
        text = re.sub(
            r"<head\b[^>]*>",
            lambda match: match.group(0) + meta,
            text,
            count=1,
            flags=re.IGNORECASE,
        )
        text = re.sub(
            r"<head\b[^>]*>",
            lambda match: match.group(0) + referrer,
            text,
            count=1,
            flags=re.IGNORECASE,
        )
        if meta not in text:
            text = f"<!doctype html><html><head>{meta}{referrer}</head><body>{text}</body></html>"
    return {
        "candidate_sha256": verification["candidate_sha256"],
        "path": relative_path,
        "content_type": media.get(path.suffix.lower(), "text/plain; charset=utf-8"),
        "content": text,
        "sandbox": "allow-scripts",
        "parent_origin_access": False,
        "csp": csp,
    }
