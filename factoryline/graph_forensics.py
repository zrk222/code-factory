"""Mission ledger export and compatibility exports for graph forensics."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
from typing import Any

from . import compat_sha as _digest
from . import graph_lineage as _core
from .graph_lineage import (
    _bounded,
    _hash,
    FORENSICS_SCHEMA as FORENSICS_SCHEMA,
    LINEAGE_SCHEMA as LINEAGE_SCHEMA,
    MAX_LINEAGE_BYTES as MAX_LINEAGE_BYTES,
    MAX_STATE_ITEMS as MAX_STATE_ITEMS,
    MAX_STEPS as MAX_STEPS,
    GraphForensicsError as GraphForensicsError,
    absent_proof_artifact as absent_proof_artifact,
    deep_audit_chain_label as deep_audit_chain_label,
    forge_workflow_nodes as forge_workflow_nodes,
    graph_forensics as graph_forensics,
    seal_graph_lineage as seal_graph_lineage,
    unmatched_impact_paths as unmatched_impact_paths,
    verify_graph_lineage as verify_graph_lineage,
)
from . import canonical_json_compat_bytes as _canonical

# Keep mission loading out of the read-only graph projection's dependency chain.
from .senior_assurance import (
    MAX_SCHEDULES as MAX_SCHEDULES,
    RESILIENCE_PLAN_SCHEMA as RESILIENCE_PLAN_SCHEMA,
    ResilienceError as ResilienceError,
    compile_temporal_resilience_plan as compile_temporal_resilience_plan,
    verify_temporal_resilience_plan as verify_temporal_resilience_plan,
)


def mission_history_steps(history: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert a verified native mission event chain into semantic control-state lineage."""
    if history.get("schema") != "factory.mission.graph.history.v1" or not isinstance(
        history.get("events"), list
    ):
        raise GraphForensicsError(
            "GRAPH_LINEAGE_HISTORY_INVALID",
            "mission history schema or events are invalid",
        )
    steps: list[dict[str, Any]] = []
    for offset, event in enumerate(history["events"], 1):
        if not isinstance(event, dict) or event.get("version") != offset:
            raise GraphForensicsError(
                "GRAPH_LINEAGE_HISTORY_INVALID",
                "mission events must be contiguous objects",
            )
        source = _bounded(event.get("source_state"), "event.source_state")
        target = _bounded(event.get("target_state"), "event.target_state")
        event_name = _bounded(event.get("event"), "event.event")
        receipt = event.get("receipt")
        if not isinstance(receipt, dict):
            raise GraphForensicsError(
                "GRAPH_LINEAGE_HISTORY_INVALID", "mission event receipt is missing"
            )
        receipt_path = _bounded(receipt.get("path"), "event.receipt.path", 320)
        receipt_sha = _hash(receipt.get("sha256"), "event.receipt.sha256")
        event_sha = _hash(event.get("event_sha256"), "event.event_sha256")
        previous_tip = event.get("previous_sha256")
        if not previous_tip or previous_tip == "GENESIS":
            previous_tip = _digest("GENESIS")
        previous_tip = _hash(previous_tip, "event.previous_sha256")
        steps.append(
            {
                "sequence": offset,
                "superstep": offset,
                "node_id": f"mission-event:{event_name}",
                "checkpoint_id": event_sha,
                "reads": [
                    {
                        "key": "mission_state",
                        "version": offset - 1,
                        "sha256": _digest(source),
                    },
                    {"key": "event_tip", "version": offset - 1, "sha256": previous_tip},
                ],
                "writes": [
                    {
                        "key": "mission_state",
                        "previous_version": offset - 1,
                        "version": offset,
                        "before_sha256": _digest(source),
                        "after_sha256": _digest(target),
                        "mode": "replace",
                        "reducer": None,
                    },
                    {
                        "key": "event_tip",
                        "previous_version": offset - 1,
                        "version": offset,
                        "before_sha256": previous_tip,
                        "after_sha256": event_sha,
                        "mode": "replace",
                        "reducer": None,
                    },
                ],
                "evidence": [{"path": receipt_path, "sha256": receipt_sha}],
                "side_effects": [],
                "decision": {
                    "route": target,
                    "reason": f"guarded mission event {event_name}",
                },
            }
        )
    if not steps:
        raise GraphForensicsError(
            "GRAPH_LINEAGE_HISTORY_INVALID", "mission history contains no events"
        )
    return steps


def seal_mission_graph_lineage(
    mission_path: Path,
    root: Path,
    run_id: str,
    out: Path,
    candidate_sha256: str | None = None,
) -> dict[str, Any]:
    """Export the verified Code Factory mission ledger as a sealed lineage receipt."""
    from .mission_graph import mission_graph_history

    history = mission_graph_history(mission_path, root)
    steps = mission_history_steps(history)
    destination = Path(out)
    destination.parent.mkdir(parents=True, exist_ok=True)
    step_file: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=destination.parent,
            prefix=".mission-steps.",
            suffix=".json",
            delete=False,
        ) as handle:
            json.dump(steps, handle, ensure_ascii=False, sort_keys=True)
            step_file = Path(handle.name)
        result = seal_graph_lineage(
            run_id, str(history["mission_id"]), step_file, destination, candidate_sha256
        )
    finally:
        if step_file is not None and step_file.exists():
            step_file.unlink()
    return {
        **result,
        "marker": "GRAPH_LINEAGE_MISSION_LEDGER_EXPORTED",
        "mission_id": history["mission_id"],
        "chain_head": history["chain_head"],
    }


def __getattr__(name: str):
    return getattr(_core, name)


def write_temporal_resilience_plan(plan: dict[str, Any], out_path: Path) -> Path:
    """Atomically write a resilience plan to its explicit workspace output path."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(target.suffix + ".tmp")
    temporary.write_bytes(_canonical(plan))
    temporary.replace(target)
    return target
