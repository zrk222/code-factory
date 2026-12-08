"""State-aware continuation of the Code Factory assembly line."""

from __future__ import annotations

import json
from pathlib import Path
import re
import time
from typing import Any

from .assembly import assemble
from .run_metrics import _normalize_usage, retry_count, write_run_receipt


FEATURE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}")


class ContinuationError(ValueError):
    def __init__(self, code: str, message: str, candidates: list[str] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.candidates = candidates or []


def discover_features(root: Path) -> list[str]:
    """Return exact feature identifiers found in specs or Forge state directories."""
    root = Path(root).resolve()
    names = {
        path.stem
        for path in (root / "specs").glob("*.md")
        if FEATURE_PATTERN.fullmatch(path.stem)
    }
    names.update(
        path.name
        for path in (root / ".forge").glob("*")
        if path.is_dir() and FEATURE_PATTERN.fullmatch(path.name)
    )
    return sorted(names)


def resolve_feature(root: Path, feature: str | None) -> tuple[str, bool]:
    """Validate an explicit feature or infer one only from a single exact candidate."""
    if feature:
        if not FEATURE_PATTERN.fullmatch(feature):
            raise ContinuationError(
                "FEATURE_INVALID",
                "feature must use letters, digits, hyphens, or underscores",
            )
        return feature, False
    candidates = discover_features(root)
    if len(candidates) != 1:
        raise ContinuationError(
            "FEATURE_SELECTION_REQUIRED",
            f"expected exactly one discoverable feature; found {len(candidates)}",
            candidates,
        )
    return candidates[0], True


def resolve_ssat(root: Path, feature: str) -> Path | None:
    """Return the first supported exact SSAT contract path, never a fuzzy match."""
    root = Path(root).resolve()
    for path in (
        root / "specs" / f"{feature}.ssat.yaml",
        root / f"{feature}.ssat.yaml",
        root / f"{feature}.adoption.ssat.yaml",
    ):
        if path.is_file():
            return path
    return None


def _next_action(paused_at: str, feature: str) -> dict[str, Any]:
    actions = {
        "author_spec": ("human", "Complete the feature spec and plan", None),
        "architecture_contract": (
            "human",
            "Complete the SSAT architecture contract",
            None,
        ),
        "architecture_approval": (
            "command",
            "Approve the architecture gate",
            f"forge gate architected {feature}",
        ),
        "implementation_fill": (
            "human",
            "Implement the scaffold and record the fill gate",
            None,
        ),
        "decision_goldens": (
            "human",
            "Review the decision table and supply expected outcomes",
            None,
        ),
        "scrutiny_floor": (
            "command",
            "Scrutiny drift breached the floor; obtain a second independent approver",
            "factory habituation status --allow-block",
        ),
        "nfr_conflict": (
            "command",
            "Resolve the NFR contradiction or record an expiring override",
            f"factory cdte resolve {feature} <conflict-id> --decision ... --approved-by ...",
        ),
    }
    kind, label, command = actions.get(
        paused_at, ("human", "Review the assembly boundary", None)
    )
    return {"kind": kind, "label": label, "command": command, "requires_human": True}


def assembly_outcome(report: dict, feature: str) -> dict:
    """Use the same explicit status and recovery action in CLI and Studio."""
    import os
    import shlex
    import subprocess

    command_line = subprocess.list2cmdline if os.name == "nt" else shlex.join
    if report.get("halted_at"):
        stage = report["halted_at"]
        commands = {
            "specline:strict": ["specline", "strict", feature, "--root", "."],
            "specline:intent": ["specline", "strict", feature, "--root", "."],
        }
        argv = report.get("next_argv") or commands.get(stage)
        return {
            "status": "halted",
            "next_action": _halted_assembly_action(report, stage, argv, command_line),
        }
    if report.get("paused_at"):
        action = _next_action(report["paused_at"], feature)
        action["next_argv"] = report.get("next_argv")
        if action["next_argv"]:
            action["command"] = command_line(action["next_argv"])
        else:
            action["command"] = report.get("next_command") or action["command"]
        action["resume_argv"] = [
            "factory",
            "continue",
            feature,
            "--root",
            report.get("root", "."),
        ]
        return {"status": "waiting_for_human", "next_action": action}
    if report.get("dry_run"):
        return {"status": "planned", "next_action": None}
    return {"status": "completed", "next_action": None}


def _halted_assembly_action(report, stage, argv, command_line):
    return {
        "kind": "command" if argv else "inspect",
        "label": report.get("next_command") or f"Inspect failed stage {stage}",
        "command": command_line(argv) if argv else None,
        "next_argv": argv,
        "requires_human": True,
    }


def continuation_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Project an existing assembly result for a caller with a small context."""
    stage_fields = (
        "module",
        "stage",
        "status",
        "evidence_complete",
        "receipt",
        "intent_receipt",
        "prior_receipt",
    )
    resumed = (report.get("resumed_sequence") or {}).get("receipts", [])
    if report.get("resume_refusal"):
        resumed = []
    action = report["next_action"]
    if action and action.get("resume_argv"):
        action = {**action, "resume_argv": [*action["resume_argv"], "--summary-json"]}
    return {
        "schema": "factory.assembly-continuation.summary.v1",
        "feature": report["feature"],
        "run_id": report["run_id"],
        "status": report["status"],
        "halted_at": report.get("halted_at"),
        "paused_at": report.get("paused_at"),
        "next_action": action,
        "receipt": report.get("receipt"),
        "stages": [
            {key: stage[key] for key in stage_fields if key in stage}
            for stage in (*resumed, *report["stages"])
        ],
    }


def print_continuation_report(args, report: dict[str, Any]) -> None:
    """Render one presentation of the authoritative continuation outcome."""
    if args.summary_json:
        print(json.dumps(continuation_summary(report), separators=(",", ":")))
        return
    if args.json:
        print(json.dumps(report, indent=2))
        return
    print("factory continuation")
    print(f"feature : {report['feature']}")
    print(f"status  : {report['status']}")
    print(f"stages  : {len(report['stages'])}")
    action = report.get("next_action")
    if action:
        print(f"next    : {action['label']}")
        if action.get("command"):
            print(f"command : {action['command']}")
    if report.get("receipt"):
        print(f"receipt : {report['receipt']}")


def continue_assembly(
    root: Path,
    feature: str | None = None,
    *,
    dry_run: bool = False,
    usage: dict[str, Any] | None = None,
    release_contract_path: Path | str | None = None,
) -> dict[str, Any]:
    """Run installed safe stages and return at completion, failure, or a human boundary."""
    resolved_root = Path(root).resolve()
    selected, inferred = resolve_feature(resolved_root, feature)
    if usage is not None:
        _normalize_usage(usage)
    started = time.monotonic()
    if release_contract_path is None:
        report = assemble(resolved_root, selected, dry_run=dry_run)
    else:
        report = assemble(
            resolved_root,
            selected,
            dry_run=dry_run,
            release_contract_path=Path(release_contract_path),
        )
    elapsed_ms = round((time.monotonic() - started) * 1000)
    outcome = assembly_outcome(report, selected)
    terminal = outcome["status"]
    result = {
        **report,
        "schema": "factory.assembly-continuation.v1",
        "marker": "ASSEMBLY_CONTINUE_COMMAND",
        "markers": [
            "ASSEMBLY_CONTINUE_COMMAND",
            *([] if not inferred else ["FEATURE_AUTO_SELECTED"]),
            *([] if dry_run else ["SAFE_STAGE_EXECUTED"]),
            {
                "waiting_for_human": "HUMAN_BOUNDARY_EXPLICIT",
                "halted": "ASSEMBLY_HALTED_EXACT",
                "completed": "ASSEMBLY_COMPLETED",
                "planned": "ASSEMBLY_PLANNED",
            }[terminal],
        ],
        **outcome,
        "elapsed_ms": elapsed_ms,
    }
    if not dry_run:
        receipt = write_run_receipt(
            resolved_root,
            {
                "run_id": report["run_id"],
                "feature": selected,
                "terminal": terminal,
                "elapsed_ms": elapsed_ms,
                "command_count": sum(
                    stage.get("status") in {"ok", "failed"}
                    for stage in report["stages"]
                ),
                "stage_count": len(report["stages"]),
                "retry_count": retry_count(resolved_root, selected),
                "result_bytes": len(json.dumps(result, sort_keys=True).encode("utf-8")),
                "usage": usage,
            },
        )
        result["receipt"] = str(receipt)
        result["markers"].append("ASSEMBLY_RUN_RECEIPTED")
    return result


def continue_cli(
    root: Path | str,
    feature: str | None,
    dry_run: bool,
    usage: dict[str, Any] | None,
    release_contract_path: Path | str | None,
) -> dict[str, Any]:
    """Normalize CLI values and forward them to state-aware continuation."""
    return continue_assembly(
        Path(root),
        feature,
        dry_run=dry_run,
        usage=usage,
        release_contract_path=Path(release_contract_path)
        if release_contract_path
        else None,
    )
