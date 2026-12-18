"""Deterministic AppForge narrative and iOS design-contract compiler."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from functools import lru_cache
import hashlib
import json
import re
from os.path import lexists
from collections.abc import Callable, Iterator

from . import canonical_sha, compat_sha, file_sha256
from .protocol import APPFORGE_SHORT_NAMES
from .revenueforge import AUTHORITY, RevenueForgeError
from .revenue_evidence import _atomic_json, _local, _read_json, _seal
from .app_review_gate import app_review_gate_projection
from .appforge_quality_audit import quality_audit_projection
from .appforge_submission_assurance import submission_assurance_projection
from .appforge_evidence_kit import appforge_init_projection, _mobile_workflow
from .appforge_oracle import appforge_oracle_projection
from .appforge_eas import appforge_eas_projection
from .appforge_device_reality import device_reality_projection
from .appforge_release_rehearsal import release_rehearsal_projection
from .appforge_native_surface import native_surface_projection
from .appforge_native_surface import surface_matrix_projection
from .appforge_storefront_story import storefront_story_projection
from .appforge_fastlane_capture import fastlane_capture_projection
from .appforge_submission_integrity import submission_integrity_projection
from .appforge_mobile_evidence import (
    _mobile_projection_result,
    mobile_evidence_projection,
)
from .revenue_evidence import read_receipt, receipt_paths, receipts_by_age


SCHEMA = "factory.appforge.design-director.v1"
DISCIPLINES = (
    "visual_direction",
    "accessibility",
    "swiftui_design",
    "motion",
    "gestures",
    "performance",
    "color_psychology",
)
NARRATIVE_BEATS = (
    "mission",
    "tension",
    "guidance",
    "agency",
    "transformation",
    "celebration",
)
BANNED_PATTERNS = {
    "purple_blue_gradient",
    "emoji_functional_icon",
    "hidden_cancel",
    "gesture_only_action",
    "color_only_status",
    "fixed_readable_text",
    "unbounded_animation",
    "generic_centered_hero",
}


def _design_status(workspace: Path) -> dict[str, Any]:
    current = 0
    invalid = 0
    latest: dict[str, Any] | None = None
    base = workspace / ".factory" / "appforge"
    for path in receipts_by_age(base.glob("*/appforge-design-receipt.json"))[-100:]:
        try:
            value = read_receipt(workspace, path)
            expected = value.pop("receipt_sha256")
            valid = (
                value.get("schema") == "factory.appforge.design-receipt.v1"
                and isinstance(expected, str)
                and len(expected) == 64
                and hashlib.sha256(
                    json.dumps(
                        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                    ).encode("utf-8")
                ).hexdigest()
                == expected
            )
            value["receipt_sha256"] = expected
        except (OSError, ValueError, KeyError, TypeError):
            valid = False
            value = None
        if valid:
            current += 1
            latest = value
        else:
            invalid += 1
    return {
        "schema": "factory.appforge.design-projection.v1",
        "marker": "APPFORGE_DESIGN_READ_ONLY",
        "action_summary": "Read hash-verified local AppForge design receipts and report the latest review state; do not create, approve, render, or release a design.",
        "current_count": current,
        "invalid_count": invalid,
        "latest": latest,
        "authority": {
            **AUTHORITY,
            "design_intent_override": False,
            "app_store_claim_publish": False,
        },
        "claim_boundary": "local design-receipt projection; not rendered UI, device proof, accessibility certification, performance proof, or App Review approval",
    }


# `factory appforge status --stage` accepts the short command name as well as the stage name.
_STAGE_ALIASES = {
    "rehearse": "release-rehearsal",
    "eas": "eas-preflight",
    "oracle": "oracle-authority",
    "device-reality": "device-reality",
    "kit": "evidence-kit",
}


def _command_argv(command: str) -> list[str]:
    """The one documented spelling: `factory appforge <short>` (`factory revenue <long>` still works)."""

    short = {long: name for name, long in APPFORGE_SHORT_NAMES.items()}.get(command)
    return ["factory", "appforge", short] if short else ["factory", "revenue", command]


def _receipt_only_stage(workspace: Path, stage: str) -> dict[str, Any]:
    """Status for the chain stages that have a receipt but no projection of their own (kit, store media)."""
    status = _receipt_only_status(workspace, _RECEIPT_ONLY[stage.replace("-", "_")])
    command = {"evidence-kit": "evidence-kit", "store-media": "store-media-gate"}[stage]
    return {
        "schema": "factory.appforge.stage-projection.v1",
        "marker": "APPFORGE_STAGE_READ_ONLY",
        "stage": stage,
        "status": status,
        "repair_messages": _focused_repair_messages(workspace, status),
        "help_command": _command_argv(command) + ["--help"],
    }


_STAGES: dict[str, tuple[Callable[..., dict[str, Any]], str]] = {
    "init": (appforge_init_projection, "appforge-init"),
    "design": (_design_status, "appforge-design"),
    "native_surface": (native_surface_projection, "appforge-native-surface"),
    "surface_matrix": (surface_matrix_projection, "appforge-surface-matrix"),
    "device_reality": (device_reality_projection, "device-reality-gate"),
    "eas_preflight": (appforge_eas_projection, "appforge-eas"),
    "mobile_evidence": (mobile_evidence_projection, "appforge-mobile-evidence"),
    "fastlane_capture": (fastlane_capture_projection, "appforge-fastlane-capture"),
    "storefront_story": (storefront_story_projection, "appforge-storefront-story"),
    "app_review": (app_review_gate_projection, "app-review-gate"),
    "quality_audit": (quality_audit_projection, "quality-audit"),
    "oracle_authority": (appforge_oracle_projection, "appforge-oracle"),
    "submission_integrity": (
        submission_integrity_projection,
        "appforge-submission-integrity",
    ),
    "submission_assurance": (submission_assurance_projection, "submission-assurance"),
    "release_rehearsal": (release_rehearsal_projection, "appforge-rehearse"),
}


def appforge_stage_status(root: Path, stage: str) -> dict[str, Any]:
    """Read a single registered projection without running repair or inventory work."""
    project, _ = _STAGES[stage]
    return project(root)


def appforge_design_projection(
    root: Path, *, stage: str | None = None, inventory: tuple[Path, ...] | None = None
) -> dict[str, Any]:
    """Inspect one AppForge stage or reuse one path inventory for full status."""
    workspace = Path(root).resolve()
    if stage is not None:
        stage = _STAGE_ALIASES.get(stage, stage)
        if stage.replace("-", "_") in _RECEIPT_ONLY:
            return _receipt_only_stage(workspace, stage)
        selected = _STAGES.get(stage.replace("-", "_"))
        if selected is None:
            choices = ", ".join(name.replace("_", "-") for name in _STAGES)
            raise RevenueForgeError(
                "APPFORGE_STATUS_STAGE_UNKNOWN",
                f"Unknown AppForge stage. Choose from {choices}.",
            )
        project, command = selected
        status = (
            _mobile_stage_status(workspace)
            if stage == "mobile-evidence"
            else project(workspace)
        )
        return {
            "schema": "factory.appforge.stage-projection.v1",
            "marker": "APPFORGE_STAGE_READ_ONLY",
            "stage": stage.replace("_", "-"),
            "status": status,
            "repair_messages": _focused_repair_messages(workspace, status),
            "help_command": _command_argv(command) + ["--help"],
        }
    return _all_stage_statuses(workspace, inventory)


def _all_stage_statuses(workspace: Path, inventory: tuple[Path, ...] | None) -> dict:
    if inventory is None:
        inventory = tuple(receipt_paths(workspace, "*.json"))
    init = appforge_init_projection(workspace, inventory=inventory)
    return {
        **_design_status(workspace),
        "init": init,
        "mobile_evidence": _mobile_stage_status(workspace, inventory, init),
        **{
            name: project(workspace, inventory=inventory)
            for name, (project, _) in _STAGES.items()
            if name not in {"design", "init", "mobile_evidence"}
        },
    }


def _repair_messages(findings: object) -> Iterator[str]:
    if not isinstance(findings, list):
        return
    for finding in findings[:10]:
        if not isinstance(finding, dict):
            continue
        for key in ("detail", "message", "remediation", "repair"):
            value = finding.get(key)
            if isinstance(value, str) and value.strip():
                yield value[:500]


def _focused_repair_messages(workspace: Path, status: dict[str, Any]) -> list[str]:
    latest = status.get("latest") or {}
    findings = latest.get("findings")
    if findings:
        return list(dict.fromkeys(_repair_messages(findings)))
    path = latest.get("path")
    if (
        not isinstance(path, str)
        or latest.get("ok") is not False
        and "BLOCKED" not in str(latest.get("marker", ""))
    ):
        return []
    try:
        receipt, _ = _read_json(workspace, Path(path))
    except (RevenueForgeError, OSError, RuntimeError, ValueError):
        return []
    seal = receipt.pop("receipt_sha256", None)
    if seal == latest.get("receipt_sha256") and seal in (
        canonical_sha(receipt),
        compat_sha(receipt),
    ):
        return list(dict.fromkeys(_repair_messages(receipt.get("findings"))))
    return []


def _stage_status_lines(label: str, status: dict[str, Any]) -> Iterator[str]:
    latest = status.get("latest") or {}
    marker = latest.get("marker")
    if status.get("invalid_count"):
        yield f"{label} needs evidence review"
        yield from status.get("blockers", {}).values()
        invalid = status.get("invalid")
        if isinstance(invalid, list):
            yield from (f"Stale or invalid receipt {path}" for path in invalid[:10])
    if isinstance(marker, str):
        path = latest.get("path")
        yield f"{label}  {marker}" + (f"  {path}" if isinstance(path, str) else "")
    elif status.get("current_count"):
        yield f"{label} has {status['current_count']} local receipts"
    elif not status.get("invalid_count"):
        yield f"{label} has no local receipts"


def _ascii_bar(done: int, total: int, width: int = 12) -> str:
    if total <= 0:
        return "[" + ("-" * width) + "]"
    filled = max(0, min(width, round((done / total) * width)))
    return "[" + ("#" * filled) + ("-" * (width - filled)) + "]"


def _stage_badge(state: str) -> str:
    return {
        "done": "[PASS]",
        "blocked": "[BLOCKED]",
        "stale": "[STALE]",
    }.get(state, "[TODO]")


def _readiness_stages(
    statuses: dict[str, Any], stale_set: set[str]
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    stages: list[dict[str, Any]] = []
    blockers: list[dict[str, str]] = []
    seen_blockers: set[tuple[str, str]] = set()
    for name, *_ in _NEXT_CHAIN:
        label = name.replace("_", "-")
        tier = "dossier" if name in _DOSSIER_STAGES else "supporting"
        status = statuses[name]
        state = "stale" if label in stale_set else _stage_state(status)
        latest = status.get("latest") or {}
        stage_msgs = list(dict.fromkeys(_repair_messages(latest.get("findings"))))
        for msg in stage_msgs:
            key = (label, msg)
            if key not in seen_blockers and len(blockers) < 8:
                seen_blockers.add(key)
                blockers.append({"stage": label, "detail": msg})
        stages.append(
            {
                "stage": label,
                "tier": tier,
                "state": state,
                "marker": latest.get("marker"),
                "path": latest.get("path"),
                "blockers": stage_msgs[:4],
            }
        )
    return stages, blockers


def appforge_readiness_summary(
    root: Path,
    projection: dict[str, Any] | None = None,
    inventory: tuple[Path, ...] | None = None,
) -> dict[str, Any]:
    """Compute a read-only executive AppForge readiness summary across all stages."""
    workspace = Path(root).resolve()
    inv = tuple(receipt_paths(workspace, "*.json")) if inventory is None else inventory
    proj = projection or appforge_design_projection(workspace, inventory=inv)
    kit = _selected_kit(workspace, proj.get("init", {}), inv)
    statuses = _next_statuses(workspace, proj, inv, kit)
    init_latest = statuses["init"].get("latest") or {}
    candidate = init_latest.get("candidate")
    stale_set = set(_candidate_drift(statuses, candidate))
    stages, blockers = _readiness_stages(statuses, stale_set)
    dossier_rows = [s for s in stages if s["tier"] == "dossier"]
    support_rows = [s for s in stages if s["tier"] == "supporting"]
    dossier_done = sum(s["state"] == "done" for s in dossier_rows)
    dossier_total = len(dossier_rows)
    step = appforge_next(workspace, proj, inv)
    return {
        "schema": "factory.appforge.readiness-summary.v1",
        "candidate": candidate if isinstance(candidate, dict) else None,
        "dossier": {
            "done": dossier_done,
            "total": dossier_total,
            "completion_pct": round((dossier_done / dossier_total) * 100)
            if dossier_total
            else 0,
            "blocked": [s["stage"] for s in dossier_rows if s["state"] == "blocked"],
            "missing": [s["stage"] for s in dossier_rows if s["state"] == "missing"],
            "stale": [s["stage"] for s in dossier_rows if s["state"] == "stale"],
        },
        "supporting": {
            "done": sum(s["state"] == "done" for s in support_rows),
            "total": len(support_rows),
            "blocked": [s["stage"] for s in support_rows if s["state"] == "blocked"],
            "missing": [s["stage"] for s in support_rows if s["state"] == "missing"],
        },
        "stages": stages,
        "top_blockers": blockers,
        "next": {
            key: step.get(key)
            for key in (
                "stage",
                "state",
                "why",
                "argv",
                "inputs_missing",
                "human_required",
            )
        },
    }


def appforge_status_brief(
    root: Path, payload: dict[str, Any], inventory: tuple[Path, ...] | None = None
) -> dict[str, Any]:
    """The compact status: one row per stage that has receipts, plus the next command."""
    stages = {}
    for name in _STAGES:
        status = payload if name == "design" else payload.get(name, {})
        latest = status.get("latest") or {}
        if status.get("current_count") or status.get("invalid_count"):
            stages[name.replace("_", "-")] = {
                "marker": latest.get("marker"),
                "ok": _stage_state(status) == "done",
                "path": latest.get("path"),
            }
    summary = appforge_readiness_summary(root, payload, inventory)
    return {
        "schema": "factory.appforge.status-brief.v1",
        "marker": "APPFORGE_DESIGN_READ_ONLY",
        "stages": stages,
        "next": summary["next"],
    }


def _next_line(payload: dict[str, Any]) -> Iterator[str]:
    step = payload if "argv" in payload else payload.get("next")
    if not isinstance(step, dict):
        return
    if step.get("argv"):
        missing = step.get("inputs_missing") or []
        yield (
            "next: "
            + " ".join(step["argv"])
            + (f"  (also supply: {' '.join(missing)})" if missing else "")
        )
    elif step.get("stage") == "complete":
        yield "next: every AppForge stage has a current receipt"
        yield (
            "then: factory appforge mobile-evidence --help, and bind it with factory release-contract template"
            " --stage appforge:mobile-evidence --evidence appforge:mobile-evidence=.factory/appforge/mobile-evidence.json"
        )
    dossier = payload.get("dossier_next") if isinstance(payload, dict) else None
    if isinstance(dossier, dict) and dossier.get("argv"):
        yield (
            "next for the dossier (the supporting lane above stays open): "
            + " ".join(dossier["argv"])
        )


def _summary_header_lines(summary: dict[str, Any]) -> Iterator[str]:
    dossier = summary.get("dossier")
    if isinstance(dossier, dict):
        cand = summary.get("candidate")
        if isinstance(cand, dict) and cand.get("app_name"):
            yield (
                f"candidate   : {cand['app_name']} "
                f"({cand.get('bundle_identifier', '?')} v{cand.get('version', '?')} "
                f"#{cand.get('build_number', '?')})"
            )
        support = summary.get("supporting") or {}
        done, total = int(dossier.get("done", 0)), int(dossier.get("total", 0))
        pct = int(dossier.get("completion_pct", 0))
        blocked_n = len(dossier.get("blocked") or []) + len(
            support.get("blocked") or []
        )
        stale_n = len(dossier.get("stale") or [])
        yield (
            f"readiness   : {_ascii_bar(done, total)} {done}/{total} dossier ({pct}%) | "
            f"supporting {support.get('done', 0)}/{support.get('total', 0)} | "
            f"blocked {blocked_n} | stale {stale_n}"
        )
        return
    done, total = int(summary.get("done", 0)), int(summary.get("total", 0))
    pct = int(summary.get("pct", 0))
    cand_name = summary.get("candidate")
    prefix = f"{cand_name} | " if cand_name else ""
    yield (
        f"readiness   : {prefix}{_ascii_bar(done, total)} {done}/{total} dossier ({pct}%) | "
        f"supporting {summary.get('sup_done', 0)}/{summary.get('sup_total', 0)} | "
        f"blockers {summary.get('blockers', 0)}"
    )


def _compact_lines(payload: dict[str, Any]) -> Iterator[str]:
    summary = payload.get("summary")
    stages = payload.get("stages") or {}
    if isinstance(summary, dict):
        yield from _summary_header_lines(summary)
    elif stages:
        done = sum(1 for row in stages.values() if row.get("ok"))
        total = len(stages)
        pct = int(round(100 * done / total))
        yield f"readiness   : {_ascii_bar(done, total)} {done}/{total} stages ({pct}%)"
    for name, row in stages.items():
        badge = "[PASS]" if row.get("ok") else "[BLOCKED]"
        yield f"{badge} {name:<22} {row['marker']}  {row['path']}"
    if isinstance(summary, dict) and summary.get("top_blockers"):
        for item in summary["top_blockers"][:5]:
            yield f"  ! [{item['stage']}] {item['detail']}"
    if payload.get("stage") and payload.get("why"):
        yield f"{payload['stage']}: {payload['why']}"
    yield from _next_line(payload)


def _full_status_lines(payload: dict[str, Any]) -> Iterator[str]:
    found = False
    for name in _STAGES:
        status = payload if name == "design" else payload[name]
        if status.get("current_count") or status.get("invalid_count"):
            found = True
            badge = _stage_badge(_stage_state(status))
            for idx, line in enumerate(
                _stage_status_lines(name.replace("_", "-"), status)
            ):
                yield f"{badge} {line}" if idx == 0 else line
            yield from _repair_messages((status.get("latest") or {}).get("findings"))
    if not found:
        yield "No local AppForge receipts. Start with factory appforge init --help."
    yield from _next_line(payload)


def appforge_status_lines(payload: dict[str, Any]) -> Iterator[str]:
    """Render evidence status without treating an inspection as a readiness gate."""
    if payload.get("schema") in {
        "factory.appforge.next.v1",
        "factory.appforge.status-brief.v1",
    }:
        yield from _compact_lines(payload)
        return
    stage = payload.get("stage")
    if stage is not None:
        yield from _stage_status_lines(stage, payload["status"])
        yield from payload.get("repair_messages", [])
        yield " ".join(payload["help_command"])
        return
    yield from _full_status_lines(payload)


def _validated_brief(brief: dict[str, Any]) -> set[str]:
    required = ("app_name", "audience", "primary_job", "desired_emotion", "screens")
    if (
        any(not brief.get(key) for key in required)
        or not isinstance(brief["screens"], list)
        or not 1 <= len(brief["screens"]) <= 30
    ):
        raise RevenueForgeError(
            "APPFORGE_DESIGN_BRIEF_INVALID",
            "app_name, audience, primary_job, desired_emotion, and 1-30 screens are required",
        )
    if not all(
        isinstance(screen, dict) and screen.get("id") and screen.get("user_goal")
        for screen in brief["screens"]
    ):
        raise RevenueForgeError(
            "APPFORGE_DESIGN_BRIEF_INVALID", "each screen requires id and user_goal"
        )
    if len({str(row["id"]) for row in brief["screens"]}) != len(brief["screens"]):
        raise RevenueForgeError(
            "APPFORGE_DESIGN_BRIEF_INVALID", "Screen IDs must be unique."
        )
    prohibited = {str(value) for value in brief.get("prohibited_patterns", [])}
    if prohibited - BANNED_PATTERNS:
        raise RevenueForgeError(
            "APPFORGE_DESIGN_BRIEF_INVALID",
            "prohibited_patterns contains an unknown pattern",
        )
    return prohibited


def _selected_design_rules(brief):
    catalogue = {item["id"] for item in PRESTIGE_CATALOGUE}
    rules = brief.get("prestige_selected_rules", sorted(catalogue))
    if (
        not isinstance(rules, list)
        or not rules
        or not all(isinstance(r, str) and r in catalogue for r in rules)
        or len(set(rules)) != len(rules)
    ):
        raise RevenueForgeError(
            "APPFORGE_DESIGN_BRIEF_INVALID",
            "Select unique rule IDs from the Prestige catalogue.",
        )
    return sorted(rules)


def _design_palette(brief: dict[str, Any]) -> dict[str, Any]:
    brand = brief.get("brand")
    if not isinstance(brand, dict):
        brand = {}
    return {
        "contrast_pairs": brand.get("contrast_pairs", []),
        "primary_intent": str(brand.get("primary_intent") or "trust"),
        "accent_intent": str(brand.get("accent_intent") or brief["desired_emotion"]),
        "semantic_tokens_required": [
            "background",
            "surface",
            "text_primary",
            "text_secondary",
            "accent",
            "success",
            "warning",
            "error",
            "info",
        ],
        "constraints": {
            "normal_text_contrast": "4.5:1",
            "large_text_contrast": "3:1",
            "ui_component_contrast": "3:1",
            "color_only_meaning": False,
            "dark_mode_independent": True,
        },
    }


def _design_storyboard(brief: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "sequence": index + 1,
            "screen_id": str(screen["id"]),
            "user_goal": str(screen["user_goal"]),
            "narrative_beat": NARRATIVE_BEATS[min(index, len(NARRATIVE_BEATS) - 1)],
            "emotional_job": str(
                screen.get("emotional_job") or brief["desired_emotion"]
            ),
            "primary_action": str(screen.get("primary_action") or "continue"),
            "system_state": str(screen.get("system_state") or "ready"),
            "required_states": ["loading", "empty", "error", "success", "offline"],
            "human_review": True,
        }
        for index, screen in enumerate(brief["screens"])
    ]


def _design_gates(
    storyboards: list[dict[str, Any]], brief: dict[str, Any]
) -> dict[str, bool]:
    return {
        "user_intent_bound": True,
        "narrative_spine_complete": len(storyboards) == len(brief["screens"]),
        "seven_discipline_review_required": len(DISCIPLINES) == 7,
        "dynamic_type_required": True,
        "voiceover_and_focus_required": True,
        "reduce_motion_required": True,
        "gesture_alternatives_required": True,
        "release_device_profile_required": True,
        "dark_mode_required": True,
        "performance_claims_require_trace": True,
        "app_store_claims_require_task_matrix": True,
        "app_review_rejection_regression_gate_required": True,
    }


def _design_contract(
    brief: dict[str, Any], source: Path, prohibited: set[str]
) -> dict[str, Any]:
    storyboards = _design_storyboard(brief)
    contract = {
        "schema": SCHEMA,
        "marker": "APPFORGE_DESIGN_CONTRACT_COMPILED",
        "action_summary": "Turn confirmed user intent into a story-led iOS storyboard and seven-discipline review contract; do not render, release, or override human design approval.",
        "app": {
            "name": str(brief["app_name"]),
            "audience": str(brief["audience"]),
            "primary_job": str(brief["primary_job"]),
            "desired_emotion": str(brief["desired_emotion"]),
        },
        "nanna_storytelling": {
            "beats": list(NARRATIVE_BEATS),
            "rule": "story clarifies user agency; it never hides price, consequence, system state, or recovery",
        },
        "disciplines": list(DISCIPLINES),
        "palette": _design_palette(brief),
        "storyboard": storyboards,
        "prestige_selected_rules": _selected_design_rules(brief),
        "prohibited_patterns": sorted(BANNED_PATTERNS | prohibited),
        "gates": _design_gates(storyboards, brief),
        "authority": {
            **AUTHORITY,
            "design_intent_override": False,
            "app_store_claim_publish": False,
        },
        "claim_boundary": "compiled design and review contract; not rendered UI, device proof, accessibility certification, performance proof, or App Review approval",
    }
    contract["brief_sha256"] = hashlib.sha256(source.read_bytes()).hexdigest()
    if "mobile_workflow" in brief:
        contract.update(_mobile_workflow(None, None, brief["mobile_workflow"]))
        contract["disciplines"] = [
            "platform_design" if name == "swiftui_design" else name
            for name in DISCIPLINES
        ]
        contract["action_summary"] = (
            "Compile the mobile storyboard and review requirements for the selected targets."
        )
        contract["gates"].pop("voiceover_and_focus_required")
        contract["gates"]["screen_reader_and_focus_required"] = True
    return contract


def compile_appforge_design(
    root: Path, brief_path: Path, out_dir: Path
) -> dict[str, Any]:
    """Compile user design intent into a story-led, reviewable iOS design system."""
    workspace = Path(root).resolve()
    brief, source = _read_json(workspace, brief_path)
    contract = _design_contract(brief, source, _validated_brief(brief))
    storyboards = contract["storyboard"]
    gates = contract["gates"]
    destination = _local(workspace, out_dir, exists=False)
    contract_path = destination / "appforge-design-contract.json"
    mobile = contract.get("mobile_workflow")
    storyboard_path = destination / (
        "mobile-storyboard.json" if mobile else "ios-storyboard.json"
    )
    skill_path = destination / "APPFORGE_DESIGN_DIRECTOR.md"
    _atomic_json(contract_path, contract)
    _atomic_json(
        storyboard_path,
        {"schema": "factory.appforge.storyboard.v1", "screens": storyboards},
    )
    skill = f"""# AppForge Design Director\n\n## Ten-second value\nDescribe who the app serves, what they need to accomplish, and how the experience should feel. AppForge turns that intent into a reviewable iOS storyboard, design contract, and exact next checks without hiding uncertainty or taking release authority.\n\n## Start here\n1. **Describe the mission** — audience, primary job, desired emotion, brand constraints, and screen goals.\n2. **Choose a direction** — compare 2-3 materially different concepts; a color swap is not a new direction.\n3. **Review the story** — follow {" -> ".join(NARRATIVE_BEATS)}.\n4. **Inspect every state** — ready, loading, empty, error, success, and offline.\n5. **Approve or revise** — the human keeps design, monetization, release, and publication authority.\n\n## Recognizable actions\n- **Build storyboard**: turn approved intent into ordered screens and user goals.\n- **Review design**: examine visual direction, accessibility, SwiftUI design, motion, gestures, performance, and color psychology.\n- **Check purchase reality**: compare the observed purchase lifecycle with the reviewed product manifest.\n- **Open TestFlight inbox**: normalize an authorized local feedback export without contacting Apple or replying to testers.\n- **Run failure matrix**: challenge ten monetization failure paths; unknown never becomes pass.\n- **Check policy drift**: identify which reviewed conclusions require human reassessment after an official-source hash changes.\n- **Use evidence memory**: retrieve an unexpired, human-approved exact-app lesson as guidance, never as proof of the current build.\n\n## Nanna narrative discipline\nUse story to make the user's journey easier to understand: establish the mission, name the tension, provide guidance, return agency, show transformation, and end with a calm celebration. Each beat must clarify the user's choice or system state. Never manufacture urgency, shame, dependency, or emotional pressure.\n\n## Operating order\n1. Bind the user's audience, job, desired emotion, brand constraints, and screen goals.\n2. Apply the Nanna narrative spine: {" -> ".join(NARRATIVE_BEATS)}.\n3. Present 2-3 design directions before selection; never treat a color swap as a distinct direction.\n4. Compile semantic design tokens, screen storyboard, real system states, and one signature detail per screen.\n5. Review all seven disciplines: {", ".join(DISCIPLINES)}.\n6. Block on missing human intent, gesture-only actions, color-only meaning, inaccessible motion, unmeasured performance claims, or unsupported App Store claims.\n7. End with a human review packet: what changed, why it serves the user, unresolved evidence, and exact next validation.\n\n## Stop and recovery\nEvery blocked or unknown result must name: what is missing, why it matters, the smallest safe next action, who must approve it, and which receipt will show completion. Never end with a generic error or ask a novice to infer the next command.\n\n## Non-negotiable boundary\nStorytelling may improve comprehension and emotional coherence. It may never hide price, risk, cancellation, recovery, system state, or consequential action. Current-build device, accessibility, performance, and App Store evidence must be collected separately.\n"""
    skill += "\n## Function summaries\nBefore executing any action, show a one-sentence Action summary stating what will happen, which inputs will be read, which artifacts may be written, and which external actions remain locked. After execution, repeat the summary with the status, evidence, changes, untouched boundaries, and next safe action.\n"
    if mobile:
        skill = (
            "# Mobile design review\n\n"
            f"Review the {mobile['framework']} storyboard for {mobile['platform']}. Walk each screen's primary action, "
            "loading, empty, failure and offline recovery states. Check large text, screen reader order, contrast, "
            "reduced motion and gesture alternatives on each selected target.\n\n"
            "Record the approved reference screenshot and accessibility tree for each device flow. "
            "Import the device test exports and compare restored observations with both references.\n"
        )
    skill_path.parent.mkdir(parents=True, exist_ok=True)
    skill_bytes = skill.encode("utf-8")
    try:
        unchanged_skill = (
            skill_path.is_file()
            and not skill_path.is_symlink()
            and skill_path.stat().st_nlink == 1
            and skill_path.read_bytes() == skill_bytes
        )
    except OSError:
        unchanged_skill = False
    if not unchanged_skill:
        skill_path.write_text(skill, encoding="utf-8", newline="\n")
    receipt = {
        "schema": "factory.appforge.design-receipt.v1",
        "marker": "APPFORGE_DESIGN_WORKSPACE_WRITTEN",
        "action_summary": contract["action_summary"],
        "contract_sha256": hashlib.sha256(contract_path.read_bytes()).hexdigest(),
        "artifacts": {
            "contract": contract_path.relative_to(workspace).as_posix(),
            "storyboard": storyboard_path.relative_to(workspace).as_posix(),
            "skill": skill_path.relative_to(workspace).as_posix(),
        },
        "gates": gates,
        "authority": contract["authority"],
        "claim_boundary": contract["claim_boundary"],
    }
    return _seal(workspace, destination / "appforge-design-receipt.json", receipt)


# Ordered AppForge chain for `factory appforge next`. Flag sources: "init:<artifact>" and "kit:<artifact>" come
# from the latest init / evidence-kit receipt; "out:<path>" is the producing stage's default --out; None means a
# person must supply it. human=True marks stages that need observed evidence, not just a command.
_O = ".factory/appforge/"
_NEXT_CHAIN: tuple[tuple[str, str, dict[str, str | None], bool], ...] = (
    (
        "init",
        "appforge-init",
        {
            "--out-dir": None,
            "--app-name": None,
            "--bundle-identifier": None,
            "--version": None,
            "--build-number": None,
            "--audience": None,
            "--primary-job": None,
            "--desired-emotion": None,
        },
        True,
    ),
    (
        "design",
        "appforge-design",
        {"--brief": "init:design_brief", "--out-dir": f"out:{_O}design"},
        False,
    ),
    (
        "evidence_kit",
        "evidence-kit",
        {
            "--candidate": "init:candidate",
            "--design-input": "init:user_design_input",
            "--out-dir": f"fresh:{_O}evidence",
        },
        False,
    ),
    (
        "native_surface",
        "appforge-native-surface",
        {
            "--candidate": "kit:candidate",
            "--contract": None,
            "--evidence": None,
            "--out": f"fresh:{_O}native-surface.json",
        },
        True,
    ),
    (
        "surface_matrix",
        "appforge-surface-matrix",
        {
            "--candidate": "kit:candidate",
            "--native-surface": "receipt:native_surface",
        },
        False,
    ),
    (
        "app_review",
        "app-review-gate",
        {
            "--contract": "kit:app_review_contract",
            "--evidence": "kit:app_review_evidence",
        },
        True,
    ),
    (
        "store_media",
        "store-media-gate",
        {
            "--contract": "kit:store_media_contract",
            "--evidence": "kit:store_media_evidence",
        },
        True,
    ),
    (
        "storefront_story",
        "appforge-storefront-story",
        {
            "--candidate": "kit:candidate",
            "--store-media": "receipt:store_media",
            "--contract": None,
            "--evidence": None,
        },
        True,
    ),
    (
        "fastlane_capture",
        "appforge-fastlane-capture",
        {
            "--candidate": "kit:candidate",
            "--surface-matrix": "receipt:surface_matrix",
            "--storefront-story": "receipt:storefront_story",
            "--contract": None,
            "--out": f"fresh:{_O}fastlane-capture.json",
        },
        True,
    ),
    (
        "submission_integrity",
        "appforge-submission-integrity",
        {"--candidate": "kit:candidate", "--contract": None},
        True,
    ),
    (
        "quality_audit",
        "quality-audit",
        {"--contract": "kit:quality_contract", "--evidence": "kit:quality_evidence"},
        True,
    ),
    (
        "oracle_authority",
        "appforge-oracle",
        {
            "--authority": "kit:oracle_authority",
            "--out": f"fresh:{_O}oracle-authority.json",
        },
        True,
    ),
    (
        "eas_preflight",
        "appforge-eas",
        {
            "--candidate": "kit:candidate",
            "--eas-json": None,
            "--build-profile": None,
            "--submit-profile": None,
            "--out": f"fresh:{_O}eas-preflight.json",
        },
        False,
    ),
    (
        "submission_assurance",
        "submission-assurance",
        {
            "--contract": "kit:assurance_contract",
            "--app-review": "receipt:app_review",
            "--store-media": "receipt:store_media",
            "--saas-proof": "out:.factory/saas-proof/latest.json",
            "--quality-audit": "receipt:quality_audit",
            "--out": f"fresh:{_O}submission-assurance.json",
        },
        True,
    ),
    (
        "release_rehearsal",
        "appforge-rehearse",
        {
            "--candidate": "kit:candidate",
            "--submission-assurance": "receipt:submission_assurance",
            "--out": f"fresh:{_O}release-rehearsal.json",
            "--profile": None,
        },
        False,
    ),
)
# Stages the dossier and the rehearsal consume. The others are supporting lanes: still open and still gated,
# but `next` also names the next dossier stage so a project without that lane is not stuck (e.g. Expo, no Swift).
_DOSSIER_STAGES = frozenset(
    {
        "init",
        "design",
        "evidence_kit",
        "app_review",
        "store_media",
        "quality_audit",
        "oracle_authority",
        "submission_assurance",
        "release_rehearsal",
    }
)
_RECEIPT_ONLY = {
    "evidence_kit": "appforge-evidence-kit-receipt.json",
    "store_media": "store-media*.json",
}


def _sealed_receipt(workspace: Path, path: Path) -> dict[str, Any] | None:
    try:
        value = read_receipt(workspace, path)
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    seal = value.pop("receipt_sha256", None)
    return (
        {**value, "receipt_sha256": seal}
        if seal in (canonical_sha(value), compat_sha(value)) and seal is not None
        else None
    )


def _receipt_only_status(
    workspace: Path,
    pattern: str,
    inventory: tuple[Path, ...] | None = None,
    *,
    candidate: dict | None = None,
    workflow: dict | None = None,
) -> dict[str, Any]:
    current = [
        (path, value)
        for path in receipts_by_age(receipt_paths(workspace, pattern, inventory))[-100:]
        if (value := _sealed_receipt(workspace, path)) is not None
    ]
    if not current:
        return {"current_count": 0}
    matching = [item for item in current if item[1].get("candidate") == candidate]
    if workflow:
        matching = [
            item for item in matching if item[1].get("mobile_workflow") == workflow
        ]
        if not matching:
            return {"current_count": 0}
    path, value = (matching or current)[-1] if candidate is not None else current[-1]
    latest = {
        "path": path.relative_to(workspace).as_posix(),
        "ok": value.get("ok"),
        "marker": value.get("marker"),
        "artifacts": value.get("artifacts"),
        "candidate": value.get("candidate"),
        "findings": value.get("findings"),
    }
    if value.get("mobile_workflow"):
        latest.update(
            mobile_workflow=value["mobile_workflow"],
            user_design_input=value.get("user_design_input"),
        )
    return {"current_count": len(current), "latest": latest}


def _stage_state(status: dict[str, Any]) -> str:
    latest = status.get("latest") or {}
    if not status.get("current_count") or not latest:
        return "missing"
    if latest.get("ok") is False or "BLOCKED" in str(latest.get("marker", "")):
        return "blocked"
    return "done"


def _fresh_output(workspace: Path, value: str) -> str | None:
    path = Path(value)
    if not lexists(workspace / path):
        return value
    for attempt in range(1, 101):
        retry = path.with_name(f"{path.stem}_{attempt:03d}{path.suffix}")
        if not lexists(workspace / retry):
            return retry.as_posix()
    return None


def _flag_value(
    workspace: Path, source: str | None, artifacts: dict[str, dict[str, Any]]
) -> str | None:
    if source is None:
        return None
    kind, _, value = source.partition(":")
    if kind == "out":
        return value
    if kind == "fresh":
        return _fresh_output(workspace, value)
    path = (artifacts.get(kind) or {}).get(value)
    return path if isinstance(path, str) else None


def _next_argv(
    workspace: Path,
    command: str,
    flags: dict[str, str | None],
    artifacts: dict[str, dict[str, Any]],
):
    argv, missing = [*_command_argv(command), "--root", "."], []
    for flag, source in flags.items():
        value = _flag_value(workspace, source, artifacts)
        if value is None:
            missing.append(flag)
        else:
            argv += [flag, value]
    return argv + ["--json"], missing


def _candidate_drift(statuses: dict[str, dict[str, Any]], current: object) -> list[str]:
    """Stages whose latest receipt binds a different release candidate than the newest one."""
    stale = []
    for name, status in statuses.items():
        bound = (status.get("latest") or {}).get("candidate")
        if isinstance(bound, dict) and isinstance(current, dict) and bound != current:
            stale.append(name.replace("_", "-"))
    return stale


def _next_statuses(
    workspace: Path, projection: dict[str, Any], inventory: tuple[Path, ...], kit: dict
) -> dict[str, dict]:
    def status(name: str) -> dict[str, Any]:
        if name == "design":
            return projection
        if name == "evidence_kit":
            return kit
        if name in _RECEIPT_ONLY:
            return _receipt_only_status(workspace, _RECEIPT_ONLY[name], inventory)
        return projection.get(name, {})

    return {name: status(name) for name, *_ in _NEXT_CHAIN}


def _selected_kit(workspace: Path, init: dict, inventory: tuple[Path, ...]) -> dict:
    current = init.get("latest") or {}
    candidate = current.get("candidate")
    if not isinstance(candidate, dict):
        return _receipt_only_status(workspace, _RECEIPT_ONLY["evidence_kit"], inventory)
    return _receipt_only_status(
        workspace,
        _RECEIPT_ONLY["evidence_kit"],
        inventory,
        candidate=candidate,
        workflow=current.get("mobile_workflow"),
    )


def _selected_portable_kit(status: dict, candidate: dict | None) -> dict | None:
    kit = status.get("latest") or {}
    if kit.get("mobile_workflow") and (
        candidate is None or kit.get("candidate") == candidate
    ):
        return kit
    return None


def _next_artifacts(
    workspace: Path, statuses: dict[str, dict]
) -> dict[str, dict[str, Any]]:
    path = (statuses["init"].get("latest") or {}).get("path")
    receipt = _sealed_receipt(workspace, workspace / path) if path else None
    return {
        "init": (receipt or {}).get("artifacts") or {},
        "kit": (statuses["evidence_kit"].get("latest") or {}).get("artifacts") or {},
        "receipt": {
            name: (status.get("latest") or {}).get("path")
            for name, status in statuses.items()
            if _stage_state(status) == "done"
        },
    }


def _next_step(
    workspace: Path,
    name: str,
    command: str,
    flags: dict,
    human: bool,
    status: dict,
    artifacts: dict,
) -> dict:
    state = _stage_state(status)
    argv, missing = _next_argv(workspace, command, flags, artifacts)
    findings = "; ".join(
        _repair_messages((status.get("latest") or {}).get("findings"))
    )[:500]
    why = (
        f"latest receipt is blocked: {findings}"
        if state == "blocked"
        else "no current valid receipt"
    )
    return {
        "stage": name.replace("_", "-"),
        "state": state,
        "why": why,
        "argv": argv,
        "inputs_missing": missing,
        "human_required": human or bool(missing),
    }


def _portable_inputs_match(workspace: Path, kit: dict, receipt: dict) -> bool:
    from .appforge_evidence_kit import _candidate_input
    from .appforge_mobile_evidence import CONTRACT_SCHEMA, _read

    files = kit["artifacts"]
    expected = kit["mobile_workflow"]["platform"]
    platforms = ["android", "ios"] if expected == "both" else [expected]
    if (
        receipt.get("candidate"),
        *(
            _receipt_input_path(receipt, key)
            for key in ("candidate_source", "contract", "evidence_source")
        ),
    ) != (
        kit["candidate"],
        files["candidate"],
        files["mobile_contract"],
        files["mobile_input"],
    ):
        return False
    try:
        candidate, _ = _candidate_input(workspace, Path(files["candidate"]))
        contract, _ = _read(workspace, Path(files["mobile_contract"]), CONTRACT_SCHEMA)
    except (RevenueForgeError, OSError, ValueError):
        return False
    return (
        candidate.get("mobile_workflow") == kit["mobile_workflow"]
        and contract.get("candidate_reports_required") is True
        and contract.get("release_workflow_required") is True
        and contract.get("platforms") in (platforms, platforms[::-1])
        and contract.get("user_design_input_sha256")
        == kit["user_design_input"]["sha256"]
    )


def _receipt_input_path(receipt: dict, key: str) -> object:
    value = receipt.get(key)
    return value.get("path") if isinstance(value, dict) else None


def _latest_portable_receipt(
    workspace: Path, directory: Path, inventory: tuple[Path, ...]
) -> tuple[Path | None, dict]:
    """Read the newest immutable attempt in this candidate's kit, including a blocked attempt."""
    receipts = receipts_by_age(
        path
        for path in inventory
        if path.parent == workspace / directory
        and path.match("mobile-evidence-receipt*.json")
    )
    if not receipts:
        return None, {}
    latest = receipts[-1]
    try:
        if latest.stat().st_size <= 1_048_576:
            return latest, _sealed_receipt(workspace, latest) or {}
    except OSError:
        pass
    return latest, {}


def _dossier_handoff(workspace: Path, directory: Path, files: dict) -> dict:
    """Hand off sealing or verification without replacing an existing dossier or trusting its own root."""
    path = (directory / "dossier.json").as_posix()
    if lexists(workspace / path):
        return {
            "stage": "dossier",
            "state": "awaiting_review",
            "human_required": True,
            "why": "Verify the existing dossier against an independently obtained root.",
            "argv": ["factory", "appforge", "dossier", path, "--json"],
            "inputs_missing": ["--expected-root"],
        }
    return {
        "stage": "dossier",
        "state": "awaiting_review",
        "human_required": True,
        "why": f"Mobile evidence verified. Review the lane references in {files['dossier_input']} before sealing.",
        "argv": [
            "factory",
            "appforge",
            "dossier",
            files["dossier_input"],
            "--out",
            path,
            "--json",
        ],
        "inputs_missing": ["reviewed dossier inputs"],
    }


def _portable_next(
    workspace: Path, kit: dict, inventory: tuple[Path, ...], projection: dict
) -> dict:
    """Return the next local import or reviewed dossier handoff for a platform-selected kit."""
    files = kit["artifacts"]
    directory = Path(kit["path"]).parent
    latest, receipt = _latest_portable_receipt(workspace, directory, inventory)
    status = {}
    if latest:
        evidence = _portable_next_evidence(workspace, kit, latest, receipt, projection)
        if evidence:
            return {
                **_dossier_handoff(workspace, directory, files),
                "delivery_state": "verified",
                "selected_delivery_evidence": evidence,
            }
        status = {
            "current_count": 1,
            "latest": {
                "ok": False,
                "findings": receipt.get("findings")
                or [
                    {
                        "detail": "the receipt or its evidence files no longer match this kit"
                    }
                ],
            },
        }
    flags = {
        "--candidate": "kit:candidate",
        "--contract": "kit:mobile_contract",
        "--evidence": "kit:mobile_input",
        "--out": f"fresh:{directory.as_posix()}/mobile-evidence-receipt.json",
    }
    step = _next_step(
        workspace,
        "mobile_evidence",
        "appforge-mobile-evidence",
        flags,
        True,
        status,
        {"kit": files},
    )
    step["why"] = (
        step["why"] + ". " if latest else ""
    ) + f"Review the candidate exports listed in {files['readme']}."
    return {**step, "delivery_state": "blocked" if latest else "awaiting_evidence"}


def _portable_next_evidence(
    workspace: Path, kit: dict, latest: Path, receipt: dict, projection: dict
) -> dict | None:
    status = projection.get("mobile_evidence") or {}
    relative = latest.relative_to(workspace).as_posix()
    if relative in status.get("invalid", ()):
        return None
    if receipt.get("ok") is not True or not _portable_inputs_match(
        workspace, kit, receipt
    ):
        return None
    trusted = status.get("latest") or {}
    if (
        trusted.get("path") == relative
        and trusted.get("receipt_sha256") == receipt["receipt_sha256"]
    ):
        return trusted
    return _verified_portable_projection(workspace, latest, receipt)


def _verified_portable_projection(
    workspace: Path, latest: Path, receipt: dict
) -> dict | None:
    """Return only the native verifier's allowlisted mobile receipt projection."""
    checked = mobile_evidence_projection(workspace, inventory=(latest,)).get("latest")
    if checked and checked["receipt_sha256"] == receipt["receipt_sha256"]:
        return checked
    return None


def _mobile_stage_status(
    workspace: Path, inventory: tuple[Path, ...] | None = None, init: dict | None = None
) -> dict:
    if inventory is None:
        inventory = tuple(receipt_paths(workspace, "*.json"))
    if init is None:
        init = appforge_init_projection(workspace, inventory=inventory)
    current = init.get("latest") or {}
    kit = _selected_portable_kit(
        _selected_kit(workspace, init, inventory), current.get("candidate")
    )
    if kit:
        return _portable_mobile_status(workspace, kit, inventory)
    if current.get("mobile_workflow"):
        return _mobile_projection_result([], [])
    return mobile_evidence_projection(workspace, inventory=inventory)


def _portable_mobile_status(
    workspace: Path, kit: dict, inventory: tuple[Path, ...]
) -> dict:
    latest, receipt = _latest_portable_receipt(
        workspace, Path(kit["path"]).parent, inventory
    )
    if latest is None:
        return _mobile_projection_result([], [])
    evidence = (
        _verified_portable_projection(workspace, latest, receipt)
        if receipt.get("ok") is True and _portable_inputs_match(workspace, kit, receipt)
        else None
    )
    if evidence is None:
        return _mobile_projection_result([], [latest.relative_to(workspace).as_posix()])
    return _mobile_projection_result([evidence], [])


def appforge_next(
    root: Path,
    projection: dict[str, Any] | None = None,
    inventory: tuple[Path, ...] | None = None,
    *,
    include_delivery: bool = False,
) -> dict[str, Any]:
    """The first AppForge stage without a current valid receipt, and the command that produces it. Runs nothing."""
    workspace = Path(root).resolve()
    inventory = (
        tuple(receipt_paths(workspace, "*.json")) if inventory is None else inventory
    )
    init = (
        projection["init"]
        if projection and "init" in projection
        else appforge_init_projection(workspace, inventory=inventory)
    )
    kit_status = _selected_kit(workspace, init, inventory)
    result: dict[str, Any] = {
        "schema": "factory.appforge.next.v1",
        "marker": "APPFORGE_NEXT_READ_ONLY",
        "stale_for_candidate": [],
        "authority": "none",
        "runs_nothing": True,
    }
    candidate = (init.get("latest") or {}).get("candidate")
    kit = _selected_portable_kit(kit_status, candidate)
    if kit:
        return result | _portable_next(workspace, kit, inventory, projection or {})
    if (init.get("latest") or {}).get("mobile_workflow"):
        return result | _await_mobile_kit(workspace, init)
    projection = projection or appforge_design_projection(
        workspace, inventory=inventory
    )
    return result | _legacy_workflow_next(
        workspace, projection, inventory, kit_status, include_delivery
    )


def _legacy_workflow_next(
    workspace: Path,
    projection: dict,
    inventory: tuple[Path, ...],
    kit: dict,
    include_delivery: bool,
) -> dict:
    statuses = _next_statuses(workspace, projection, inventory, kit)
    candidate = (statuses["init"].get("latest") or {}).get("candidate")
    stale = _candidate_drift(statuses, candidate)
    for name in stale:
        statuses[name.replace("-", "_")] = {}
    step = _legacy_next(workspace, statuses, _next_artifacts(workspace, statuses))
    step["stale_for_candidate"] = stale
    if include_delivery:
        step.update(_delivery_state(projection.get("mobile_evidence", {}), candidate))
    return step


def _delivery_state(mobile: dict, candidate: dict | None) -> dict:
    latest = mobile.get("latest")
    if mobile.get("invalid_count"):
        return {"delivery_state": "blocked"}
    if not latest:
        return {"delivery_state": "awaiting_evidence"}
    if candidate and latest["candidate"] != candidate:
        return {"delivery_state": "drifted"}
    return {"delivery_state": "verified", "selected_delivery_evidence": latest}


def _await_mobile_kit(workspace: Path, init: dict) -> dict:
    name, command, flags, human = next(
        row for row in _NEXT_CHAIN if row[0] == "evidence_kit"
    )
    artifacts = _next_artifacts(workspace, {"init": init, "evidence_kit": {}})
    step = _next_step(workspace, name, command, flags, human, {}, artifacts)
    return {**step, "delivery_state": "awaiting_evidence"}


def appforge_checkpoint_delivery(workspace: Path, current: dict) -> dict:
    """Use the selected kit's evidence for a previously verified T3 candidate."""
    return _delivery_state(
        _mobile_stage_status(workspace, init={"latest": current}), current["candidate"]
    )


def _legacy_next(workspace: Path, statuses: dict, artifacts: dict) -> dict:
    open_stages = [
        stage for stage in _NEXT_CHAIN if _stage_state(statuses[stage[0]]) != "done"
    ]
    if open_stages:
        name, command, flags, human = open_stages[0]
        step = _next_step(
            workspace, name, command, flags, human, statuses[name], artifacts
        )
        dossier = [stage for stage in open_stages if stage[0] in _DOSSIER_STAGES]
        if name not in _DOSSIER_STAGES and dossier:
            name, command, flags, human = dossier[0]
            step["dossier_next"] = _next_step(
                workspace, name, command, flags, human, statuses[name], artifacts
            )
        return step
    return {
        "stage": "complete",
        "state": "done",
        "why": "every stage has a current valid receipt",
        "argv": None,
        "inputs_missing": [],
        "human_required": False,
    }


# ---------------------------------------------------------------------------
# AppForge design gallery: a read-only projection for the Live viewer's
# /appforge page (T3 Code, IDE and agent browser panes). It shows the latest
# hash-verified design contract and storyboard, checks each screen against the
# Prestige pattern catalogue, and lists hash-verified store screenshots. It
# never renders, approves, or claims device, accessibility, or App Review proof.

GALLERY_SCHEMA = "factory.appforge.gallery.v1"
STORE_MEDIA_SCHEMA = "factory.appforge.store-media-receipt.v1"

# Prestige pattern catalogue. "law" entries come from Prestige's Five Laws and
# mobile rules; "banned" entries are AppForge's prohibited patterns. Status is
# derived only from contract facts: "pass" (contract satisfies it), "declared"
# (contract requires it but nothing here measures it), "review" (a person must
# look), "guarded" (prohibited by the contract; not detected in pixels).
PRESTIGE_CATALOGUE: tuple[dict[str, str], ...] = (
    {
        "id": "halo-first-screen",
        "kind": "law",
        "law": "Law 1 · 50ms halo",
        "title": "First screen states the mission",
        "rule": "The first screen names who it serves and the job in one glance.",
    },
    {
        "id": "one-primary-action",
        "kind": "law",
        "law": "Law 2 · Cognitive fluency",
        "title": "One named primary action",
        "rule": "Each screen has one specific primary action, not a generic 'continue'.",
    },
    {
        "id": "real-states",
        "kind": "law",
        "law": "Law 2 · Cognitive fluency",
        "title": "Every real state is designed",
        "rule": "Loading, empty, error, success and offline states exist for each screen.",
    },
    {
        "id": "trust-at-decision",
        "kind": "law",
        "law": "Law 3 · Trust signals",
        "title": "No hidden price, risk or cancellation",
        "rule": "Story never hides price, consequence, system state or recovery.",
    },
    {
        "id": "peak-end",
        "kind": "law",
        "law": "Law 4 · Peak-end rule",
        "title": "Journey ends on a calm celebration",
        "rule": "The last screen lands on the celebration beat, never a dead end.",
    },
    {
        "id": "consistency-tokens",
        "kind": "law",
        "law": "Law 5 · Ruthless consistency",
        "title": "Semantic colour tokens",
        "rule": "Colour comes from semantic tokens shared by every screen.",
    },
    {
        "id": "contrast",
        "kind": "law",
        "law": "Mobile",
        "title": "Contrast 4.5:1 text, 3:1 large text and controls",
        "rule": "Text and controls meet WCAG contrast in light and dark mode.",
    },
    {
        "id": "dynamic-type",
        "kind": "law",
        "law": "Mobile",
        "title": "Large text and screen reader order",
        "rule": "Layouts survive Dynamic Type; focus order matches reading order.",
    },
    {
        "id": "reduce-motion",
        "kind": "law",
        "law": "Mobile",
        "title": "Reduced motion honoured",
        "rule": "Motion is bounded and has a reduced-motion alternative.",
    },
    {
        "id": "gesture-alternative",
        "kind": "law",
        "law": "Mobile",
        "title": "Every gesture has a visible control",
        "rule": "No action is gesture-only.",
    },
    {
        "id": "color-only-status",
        "kind": "banned",
        "law": "AppForge banned",
        "title": "Colour-only status",
        "rule": "Status is never shown by colour alone.",
    },
    {
        "id": "hidden-cancel",
        "kind": "banned",
        "law": "AppForge banned",
        "title": "Hidden cancel",
        "rule": "Cancel and back are always visible.",
    },
    {
        "id": "purple-blue-gradient",
        "kind": "banned",
        "law": "AppForge banned",
        "title": "Default purple-blue gradient",
        "rule": "No template gradient hero.",
    },
    {
        "id": "generic-centered-hero",
        "kind": "banned",
        "law": "AppForge banned",
        "title": "Generic centred hero",
        "rule": "No stock centred headline with a generic CTA.",
    },
    {
        "id": "emoji-functional-icon",
        "kind": "banned",
        "law": "AppForge banned",
        "title": "Emoji as functional icon",
        "rule": "Functional icons are real glyphs with labels.",
    },
    {
        "id": "unbounded-animation",
        "kind": "banned",
        "law": "AppForge banned",
        "title": "Unbounded animation",
        "rule": "No infinite decorative motion.",
    },
)
_SCREEN_CHECKS = ("halo-first-screen", "one-primary-action", "real-states", "peak-end")


def _verified_design(workspace: Path) -> dict[str, Any] | None:
    latest = _design_status(workspace).get("latest")
    if not isinstance(latest, dict):
        return None
    artifacts = latest.get("artifacts") or {}
    try:
        contract_source = _local(workspace, Path(str(artifacts["contract"])))
        if hashlib.sha256(contract_source.read_bytes()).hexdigest() != latest.get(
            "contract_sha256"
        ):
            return None
        contract, _ = _read_json(workspace, Path(str(artifacts["contract"])))
    except (KeyError, OSError, ValueError, RevenueForgeError):
        return None
    return contract if contract.get("schema") == SCHEMA else None


def _store_media_receipt(workspace: Path) -> dict[str, Any] | None:
    for path in reversed(receipts_by_age(receipt_paths(workspace, "*.json"))[-200:]):
        try:
            value = read_receipt(workspace, path)
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        if value.get("schema") != STORE_MEDIA_SCHEMA:
            continue
        expected = value.pop("receipt_sha256", None)
        if isinstance(expected, str) and compat_sha(value) == expected:
            return value
    return None


def _gallery_captures(
    workspace: Path, intent=None, candidate=None
) -> list[dict[str, str]]:
    receipt = _store_media_receipt(workspace)
    if receipt is None:
        return []
    bound = (
        receipt.get("ok") is True
        and intent
        and receipt.get("intent_sha256") == intent
        and candidate
        and receipt.get("candidate") == candidate
    )
    captures = []
    for set_id, media in sorted((receipt.get("media_sets") or {}).items()):
        for capture in (media or {}).get("captures") or []:
            if isinstance(capture, dict) and isinstance(capture.get("id"), str):
                captures.append(
                    {
                        "id": capture["id"],
                        "state": _captured_state(workspace, capture) if bound else "",
                        "set": str(set_id),
                        "route": str(capture.get("route", "")),
                        "journey": str(capture.get("journey", "")),
                    }
                )
    return captures[:80]


def _captured_state(workspace, capture):
    state = capture.get("state")
    if state in _SIX_CORE_STATES and _verified_gallery_image(workspace, capture):
        return state
    return ""


def _check(rule_id: str, status: str, note: str) -> dict[str, str]:
    return {"id": rule_id, "status": status, "note": note}


def _screen_checks(screen: dict[str, Any], index: int, total: int) -> list[dict]:
    states = set(screen.get("captured_states") or [])
    action = str(screen.get("primary_action", ""))
    beat = screen.get("narrative_beat")
    checks = [
        _check(
            "one-primary-action",
            "review" if action in {"", "continue"} else "pass",
            f"Primary action: {action or 'none'}",
        ),
        _check(
            "real-states",
            "pass" if states >= set(_SIX_CORE_STATES) else "review",
            "Captured states: " + (", ".join(sorted(states)) or "none"),
        ),
    ]
    if index == 0:
        checks.insert(
            0,
            _check(
                "halo-first-screen",
                "pass" if beat == "mission" else "review",
                f"Opens on the {beat} beat",
            ),
        )
    if index == total - 1:
        checks.append(
            _check(
                "peak-end",
                "pass" if beat == "celebration" else "review",
                f"Ends on the {beat} beat",
            )
        )
    return checks


def _app_checks(contract: dict[str, Any]) -> list[dict[str, str]]:
    gates = contract.get("gates") or {}
    constraints = (contract.get("palette") or {}).get("constraints") or {}
    prohibited = {
        str(item).replace("_", "-")
        for item in contract.get("prohibited_patterns") or []
    }
    declared = lambda flag: "declared" if flag else "review"  # noqa: E731
    checks = [
        _check(
            "trust-at-decision",
            "declared",
            (contract.get("nanna_storytelling") or {}).get(
                "rule", "Story rule missing"
            ),
        ),
        _check(
            "consistency-tokens",
            declared(
                bool((contract.get("palette") or {}).get("semantic_tokens_required"))
            ),
            "Semantic tokens required by the contract",
        ),
        _check(
            "contrast",
            declared(constraints.get("normal_text_contrast") == "4.5:1"),
            "Declared "
            + str(constraints.get("normal_text_contrast", "—"))
            + "; not measured here",
        ),
        _check(
            "dynamic-type",
            declared(gates.get("dynamic_type_required") is True),
            "Required by contract gates",
        ),
        _check(
            "reduce-motion",
            declared(gates.get("reduce_motion_required") is True),
            "Required by contract gates",
        ),
        _check(
            "gesture-alternative",
            declared(gates.get("gesture_alternatives_required") is True),
            "Required by contract gates",
        ),
    ]
    for rule in PRESTIGE_CATALOGUE:
        if rule["kind"] == "banned":
            guarded = rule["id"] in prohibited or (
                rule["id"] == "color-only-status"
                and constraints.get("color_only_meaning") is False
            )
            checks.append(
                _check(
                    rule["id"],
                    "guarded" if guarded else "review",
                    "Prohibited by the contract; not detected in pixels"
                    if guarded
                    else "Not prohibited by this contract",
                )
            )
    return checks


_SIX_CORE_STATES = ("ready", "loading", "empty", "error", "success", "offline")
_HEX_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")


def _hex_to_rgb(color: str) -> tuple[float, float, float] | None:
    text = color.strip()
    if not _HEX_COLOR_RE.fullmatch(text):
        return None
    raw = text[1:]
    if len(raw) == 3:
        raw = "".join(ch * 2 for ch in raw)
    return tuple(int(raw[i : i + 2], 16) / 255.0 for i in (0, 2, 4))


def _relative_luminance(rgb: tuple[float, float, float]) -> float:
    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (lin(v) for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(hex_a: str, hex_b: str) -> float | None:
    rgb_a, rgb_b = _hex_to_rgb(hex_a), _hex_to_rgb(hex_b)
    if rgb_a is None or rgb_b is None:
        return None
    la, lb = _relative_luminance(rgb_a), _relative_luminance(rgb_b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def _wcag_grade(ratio: float) -> str:
    if ratio >= 7.0:
        return "AAA"
    if ratio >= 4.5:
        return "AA"
    if ratio >= 3.0:
        return "AA-Large"
    return "FAIL"


def _contrast_record(pair):
    if not isinstance(pair, dict) or pair.get("theme") not in ("light", "dark"):
        return None
    fg, bg = pair.get("foreground"), pair.get("background")
    if not isinstance(fg, str) or not isinstance(bg, str):
        return None
    ratio = _contrast_ratio(fg, bg)
    if ratio is None:
        return None
    return {
        "token": str(pair.get("token") or "Text")[:80],
        "theme": pair["theme"],
        "hex": fg.strip(),
        "background": bg.strip(),
        "ratio": round(ratio, 3),
        "grade": _wcag_grade(ratio),
    }


def _wcag_palette_audit(palette):
    """Measure declared normal-text pairs independently in every declared theme."""
    pairs = palette.get("contrast_pairs") if isinstance(palette, dict) else None
    pairs = pairs if isinstance(pairs, list) else []
    rows = [r for p in pairs[:256] if (r := _contrast_record(p))]
    skipped = len(pairs) - len(rows)
    unchecked = sorted({"light", "dark"} - {r["theme"] for r in rows})
    passing = sum(r["grade"] in {"AA", "AAA"} for r in rows)
    status = (
        "FAIL"
        if passing < len(rows)
        else "INCOMPLETE"
        if skipped or unchecked
        else "PASS"
    )
    return dict(
        checked=len(rows),
        passing_aa=passing,
        skipped=skipped,
        unchecked=len(unchecked),
        unchecked_themes=unchecked,
        status=status,
        tokens=rows,
    )


def _state_completeness_matrix(screens: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    total_captured = 0
    total_slots = len(screens) * len(_SIX_CORE_STATES)
    for screen in screens:
        raw_states = screen.get("captured_states") or []
        declared = {str(s).strip().lower() for s in raw_states if isinstance(s, str)}
        present = [s for s in _SIX_CORE_STATES if s in declared]
        missing = [s for s in _SIX_CORE_STATES if s not in declared]
        total_captured += len(present)
        rows.append(
            {
                "screen_id": screen.get("screen_id"),
                "sequence": screen.get("sequence"),
                "present": present,
                "missing": missing,
                "complete": not missing,
            }
        )
    return {
        "states": list(_SIX_CORE_STATES),
        "screens": rows,
        "coverage_pct": 100 * total_captured // total_slots if total_slots else 0,
        "complete_screens": sum(r["complete"] for r in rows),
        "total_screens": len(rows),
    }


def _inventory_key(root, paths):
    records = []
    for path in paths:
        source = _local(root, path)
        digest = file_sha256(source)
        records.append(
            (path.relative_to(root).as_posix(), source.stat().st_mtime_ns, digest)
        )
    return compat_sha(records)


@lru_cache(maxsize=8)
def _cached_readiness(workspace, inventory, digest):
    result = appforge_readiness_summary(workspace, inventory=inventory)
    if digest != _inventory_key(workspace, inventory):
        raise ValueError("Inventory changed during review")
    return json.dumps(dict(result, inventory_sha256=digest))


def _safe_gallery_readiness(workspace: Path) -> dict:
    try:
        inventory = tuple(sorted(receipt_paths(workspace, "*.json")))
        digest = _inventory_key(workspace, inventory)
        result = json.loads(_cached_readiness(workspace, inventory, digest))
        if not result["next"].get("argv"):
            result["next"]["argv"] = [
                "factory",
                "appforge",
                "next",
                "--root",
                ".",
                "--json",
            ]
        return result
    except (OSError, ValueError, KeyError, TypeError, RevenueForgeError):
        return {
            "error": "Readiness unavailable. Check the local receipt files and retry.",
            "top_blockers": [
                {
                    "stage": "inventory",
                    "detail": "Receipt inventory could not be verified.",
                }
            ],
            "next": {"argv": ["factory", "appforge", "next", "--root", ".", "--json"]},
        }


def _screen_captures(screen_id, captures):
    shots = [
        c["id"] for c in captures if screen_id in {c["route"].strip("/"), c["journey"]}
    ]
    states = {c["state"] for c in captures if c["state"] and c["journey"] == screen_id}
    return shots, sorted(states)


def appforge_gallery_snapshot(root: Path) -> dict[str, Any]:
    """Project the latest verified AppForge design for the Live /appforge page."""
    workspace = Path(root).resolve()
    readiness = _safe_gallery_readiness(workspace)
    contract = _verified_design(workspace)
    captures = _gallery_captures(
        workspace, (contract or {}).get("brief_sha256"), readiness.get("candidate")
    )
    screens = []
    if contract is not None:
        storyboard = [
            s for s in contract.get("storyboard") or [] if isinstance(s, dict)
        ][:30]
        for index, screen in enumerate(storyboard):
            screen_id = str(screen.get("screen_id", index + 1))
            shots, captured = _screen_captures(screen_id, captures)
            screen = dict(screen, captured_states=captured)
            screens.append(
                {
                    **{
                        key: screen.get(key)
                        for key in (
                            "sequence",
                            "screen_id",
                            "user_goal",
                            "narrative_beat",
                            "emotional_job",
                            "primary_action",
                            "system_state",
                            "required_states",
                        )
                    },
                    "captures": shots,
                    "captured_states": captured,
                    "checks": _screen_checks(screen, index, len(storyboard)),
                }
            )
    palette = (contract or {}).get("palette")
    return {
        "schema": GALLERY_SCHEMA,
        "available": contract is not None,
        "app": (contract or {}).get("app"),
        "mobile_workflow": (contract or {}).get("mobile_workflow"),
        "palette": palette,
        "screens": screens,
        "state_matrix": _state_completeness_matrix(screens),
        "wcag_audit": _wcag_palette_audit(palette),
        "readiness": readiness,
        "app_checks": _app_checks(contract) if contract else [],
        "captures": captures,
        "catalogue": list(PRESTIGE_CATALOGUE),
        "next_action": None
        if contract
        else "factory appforge design --brief <brief.json> --out-dir .factory/appforge/design",
        "authority": {
            **AUTHORITY,
            "design_intent_override": False,
            "app_store_claim_publish": False,
        },
        "claim_boundary": "local design-contract projection; not rendered UI, device proof, accessibility certification, performance proof, or App Review approval",
    }


def _verified_gallery_image(workspace: Path, capture: dict) -> tuple[bytes, str] | None:
    try:
        source = _local(workspace, Path(str(capture["path"])))
        raw = source.read_bytes()
    except (KeyError, OSError, ValueError, RevenueForgeError):
        return None
    if hashlib.sha256(raw).hexdigest() != capture.get("sha256"):
        return None
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return raw, "image/png"
    if raw.startswith(b"\xff\xd8"):
        return raw, "image/jpeg"
    return None


def appforge_gallery_media(root: Path, capture_id: str) -> tuple[bytes, str] | None:
    """Return a hash-verified store screenshot named by the latest media receipt."""
    workspace = Path(root).resolve()
    receipt = _store_media_receipt(workspace)
    for media in ((receipt or {}).get("media_sets") or {}).values():
        for capture in (media or {}).get("captures") or []:
            if not isinstance(capture, dict) or capture.get("id") != capture_id:
                continue
            return _verified_gallery_image(workspace, capture)
    return None
