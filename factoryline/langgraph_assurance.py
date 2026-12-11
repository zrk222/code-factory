"""Declared and locally observed LangGraph receipts with offline replay."""

from __future__ import annotations

from . import canonical_json_bytes as _canonical_encode
from collections.abc import Iterable, Mapping
from hashlib import sha256
import json
from pathlib import Path
import re
import tempfile
from time import monotonic
from typing import Any

from .graph_forensics import (
    GraphForensicsError,
    graph_forensics,
    seal_graph_lineage,
    verify_graph_lineage,
)
from . import CodedMessageError


LANGGRAPH_ASSURANCE_SCHEMA = "factory.langgraph-assurance.v1"
LANGGRAPH_INCIDENT_SCHEMA = "factory.langgraph-incident-capsule.v1"
TRANSITION_MARKER = "LANGGRAPH_TRANSITION_HASH_ONLY"
PARITY_MARKER = "LANGGRAPH_RESUME_PARITY_VERIFIED"
DIVERGENCE_MARKER = "LANGGRAPH_REPLAY_DIVERGENCE"
CAPSULE_MARKER = "LANGGRAPH_INCIDENT_CAPSULE"
INPUT_MARKER = "LANGGRAPH_INPUT_REJECTED"
MCP_MARKER = "LANGGRAPH_MCP_READ_ONLY"
_TEXT = re.compile(r"^[A-Za-z0-9_.:/-]{1,160}$")
_MAX_STATE_ITEMS = 400
_MISSING = {"factory_state": "missing"}
AUTHORITY = {
    "graph_invocation": False,
    "checkpoint_mutation": False,
    "side_effect_replay": False,
    "approval": False,
    "deployment": False,
    "publication": False,
    "credential": False,
    "connector": False,
}


class LangGraphAssuranceError(CodedMessageError):
    """A closed LangGraph assurance input or workspace-boundary failure."""


def _canonical(value: object) -> bytes:
    try:
        return _canonical_encode(value)
    except (TypeError, ValueError) as exc:
        raise LangGraphAssuranceError(
            INPUT_MARKER, "state values must be canonical JSON"
        ) from exc


def _sha(value: object) -> str:
    return sha256(_canonical(value)).hexdigest()


def _identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not _TEXT.fullmatch(value):
        raise LangGraphAssuranceError(
            INPUT_MARKER, f"{label} must use 1-160 safe identifier characters"
        )
    return value


def _state(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping) or len(value) > _MAX_STATE_ITEMS:
        raise LangGraphAssuranceError(
            INPUT_MARKER,
            f"{label} must be an object with at most {_MAX_STATE_ITEMS} keys",
        )
    normalized: dict[str, Any] = {}
    for key, item in value.items():
        normalized[_identifier(key, f"{label} key")] = item
    _canonical(normalized)
    return normalized


def _opaque(value: object, label: str) -> str:
    """Return a digest label so recorder outputs never retain source values."""
    return f"sha256:{_sha({label: value})}"


def _inside(root: Path, value: Path | str, label: str, *, must_exist: bool) -> Path:
    candidate = Path(value)
    if candidate.is_absolute():
        raise LangGraphAssuranceError(
            INPUT_MARKER, f"{label} must be workspace-relative"
        )
    try:
        resolved = (root / candidate).resolve()
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise LangGraphAssuranceError(
            INPUT_MARKER, f"{label} escapes the workspace"
        ) from exc
    if must_exist and not resolved.is_file():
        raise LangGraphAssuranceError(
            INPUT_MARKER, f"{label} must name an existing file"
        )
    return resolved


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            json.dump(payload, handle, ensure_ascii=False, sort_keys=True, indent=2)
            handle.write("\n")
            temporary = Path(handle.name)
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


class LangGraphTransitionRecorder:
    """Record hash-only state transitions supplied by a team-owned harness."""

    def __init__(self, graph_id: str, run_id: str):
        self.graph_id = _identifier(graph_id, "graph_id")
        self.run_id = _identifier(run_id, "run_id")
        self._steps: list[dict[str, Any]] = []
        self._versions: dict[str, tuple[int, str]] = {}
        self._superstep: int | None = None
        self._superstep_snapshot: dict[str, tuple[int, str]] = {}

    def _start_superstep(self, superstep: int) -> None:
        if (
            not isinstance(superstep, int)
            or isinstance(superstep, bool)
            or superstep < 0
        ):
            raise LangGraphAssuranceError(
                INPUT_MARKER, "superstep must be a non-negative integer"
            )
        if self._superstep is not None and superstep < self._superstep:
            raise LangGraphAssuranceError(INPUT_MARKER, "superstep must not decrease")
        if superstep != self._superstep:
            self._superstep = superstep
            self._superstep_snapshot = dict(self._versions)

    def _state_reads_and_writes(
        self, before: dict[str, Any], after: dict[str, Any]
    ) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
        reads: list[dict[str, object]] = []
        writes: list[dict[str, object]] = []
        for key in sorted(set(before) | set(after)):
            prior_version, prior_hash = self._superstep_snapshot.get(
                key, (0, _sha(_MISSING))
            )
            before_hash = _sha(before.get(key, _MISSING))
            if key in self._superstep_snapshot and before_hash != prior_hash:
                raise LangGraphAssuranceError(
                    INPUT_MARKER,
                    f"before_state does not match recorded version for {key}",
                )
            reads.append({"key": key, "version": prior_version, "sha256": before_hash})
            after_hash = _sha(after.get(key, _MISSING))
            if before_hash != after_hash:
                writes.append(
                    {
                        "key": key,
                        "previous_version": prior_version,
                        "version": prior_version + 1,
                        "before_sha256": before_hash,
                        "after_sha256": after_hash,
                        "mode": "delete" if key not in after else "replace",
                        "reducer": None,
                    }
                )
                self._versions[key] = (prior_version + 1, after_hash)
        return reads, writes

    @staticmethod
    def _effects(side_effects: Iterable[Mapping[str, object]]) -> list[dict[str, str]]:
        normalized: list[dict[str, str]] = []
        for index, effect in enumerate(side_effects):
            if not isinstance(effect, Mapping) or set(effect) != {
                "effect_id",
                "idempotency_key",
                "status",
            }:
                raise LangGraphAssuranceError(
                    INPUT_MARKER,
                    f"side_effects[{index}] must contain effect_id, idempotency_key, and status",
                )
            normalized.append(
                {
                    "effect_id": _opaque(effect["effect_id"], "effect_id"),
                    "idempotency_key": _opaque(
                        effect["idempotency_key"], "idempotency_key"
                    ),
                    "status": _identifier(
                        effect["status"], f"side_effects[{index}].status"
                    ),
                }
            )
        return sorted(
            normalized, key=lambda item: (item["effect_id"], item["idempotency_key"])
        )

    @staticmethod
    def _decision(decision: Mapping[str, object]) -> dict[str, str]:
        if not isinstance(decision, Mapping) or set(decision) != {"route", "reason"}:
            raise LangGraphAssuranceError(
                INPUT_MARKER, "decision must contain exactly route and reason"
            )
        return {
            "route": _opaque(decision["route"], "route"),
            "reason": _opaque(decision["reason"], "reason"),
        }

    def record_transition(
        self,
        node_id: str,
        *,
        superstep: int,
        checkpoint_id: str,
        before_state: Mapping[str, object],
        after_state: Mapping[str, object],
        decision: Mapping[str, object],
        side_effects: Iterable[Mapping[str, object]] = (),
    ) -> dict[str, object]:
        """Record one local, hash-only transition without invoking a graph."""
        self._start_superstep(superstep)
        before = _state(before_state, "before_state")
        after = _state(after_state, "after_state")
        node = _identifier(node_id, "node_id")
        checkpoint = _identifier(checkpoint_id, "checkpoint_id")
        reads, writes = self._state_reads_and_writes(before, after)
        step = {
            "sequence": len(self._steps) + 1,
            "superstep": superstep,
            "node_id": node,
            "checkpoint_id": checkpoint,
            "reads": reads,
            "writes": writes,
            "evidence": [],
            "side_effects": self._effects(side_effects),
            "decision": self._decision(decision),
        }
        self._steps.append(step)
        return {
            "marker": TRANSITION_MARKER,
            "sequence": step["sequence"],
            "node_id": node,
            "state_keys": sorted(set(before) | set(after)),
        }

    def seal(
        self, root: Path, out: Path | str, *, candidate_sha256: str | None = None
    ) -> dict[str, object]:
        """Seal the recorded steps below one explicit workspace root."""
        workspace = Path(root).resolve()
        if not workspace.is_dir():
            raise LangGraphAssuranceError(
                INPUT_MARKER, "workspace root must be an existing directory"
            )
        destination = _inside(workspace, out, "out", must_exist=False)
        if not self._steps:
            raise LangGraphAssuranceError(
                INPUT_MARKER, "at least one transition is required before sealing"
            )
        temporary: Path | None = None
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=destination.parent,
                prefix=".langgraph-steps.",
                suffix=".json",
                delete=False,
            ) as handle:
                json.dump(
                    {"steps": self._steps}, handle, ensure_ascii=False, sort_keys=True
                )
                temporary = Path(handle.name)
            sealed = seal_graph_lineage(
                self.run_id, self.graph_id, temporary, destination, candidate_sha256
            )
        except GraphForensicsError as exc:
            raise LangGraphAssuranceError(INPUT_MARKER, str(exc)) from exc
        finally:
            if temporary is not None and temporary.exists():
                temporary.unlink()
        return {"marker": TRANSITION_MARKER, "lineage": sealed}


def _anomaly_cone(
    steps: list[dict[str, Any]], anomaly: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    sequence = anomaly.get("sequence")
    node = anomaly.get("node_id")
    if not isinstance(sequence, int):
        writers = anomaly.get("writers")
        node = (
            writers[0] if isinstance(writers, list) and writers else "parallel-writers"
        )
        sequence = next(
            (step["sequence"] for step in steps if step["node_id"] == node), 1
        )
    start = next(
        (index for index, step in enumerate(steps) if step["sequence"] == sequence), 0
    )
    keys = (
        {str(anomaly["state_key"])}
        if isinstance(anomaly.get("state_key"), str)
        else set()
    )
    sequences: list[int] = []
    nodes: list[str] = []
    for step in steps[start:]:
        reads = {item["key"] for item in step["reads"]}
        writes = {item["key"] for item in step["writes"]}
        if not keys or reads & keys or writes & keys:
            sequences.append(step["sequence"])
            nodes.append(step["node_id"])
            keys.update(writes)
    divergence = {
        "index": start,
        "sequence": sequence,
        "baseline_node": None,
        "candidate_node": node,
        "changed_state_keys": sorted(keys),
        "causal_sequences": sequences,
        "causal_nodes": list(dict.fromkeys(nodes)),
        "anomaly": anomaly["code"],
    }
    recovery = {
        "action": "review_counterfactual_fork",
        "reason": "review the first deterministic anomaly and rerun only its causal cone",
        "checkpoint_id": steps[start - 1]["checkpoint_id"] if start else None,
        "rerun_nodes": list(dict.fromkeys(nodes)),
        "invalidated_evidence": [],
        "requires_human_approval": True,
        "execute": False,
    }
    return divergence, recovery


def _mermaid(divergence: dict[str, Any] | None, recovery: dict[str, Any]) -> str:
    if divergence is None:
        return 'flowchart LR\n    R["Reference"] -->|resume parity verified| S["Resumed"]\n'
    node = str(divergence.get("candidate_node") or "anomaly").replace('"', "'")[:100]
    lines = [
        "flowchart LR",
        '    R["Reference lineage"] --> D["First divergence"]',
        f'    D --> N["{node}"]',
        '    D --> H["Human review required"]',
    ]
    for index, item in enumerate(recovery.get("rerun_nodes", [])[:12], 1):
        label = str(item).replace('"', "'")[:100]
        lines.append(f'    N --> C{index}["{label}"]')
    return "\n".join(lines) + "\n"


def _incident_capsule(
    graph_id: str,
    reference: dict[str, Any],
    resumed: dict[str, Any],
    divergence: dict[str, Any] | None,
    anomalies: list[dict[str, Any]],
    recovery: dict[str, Any],
) -> dict[str, Any]:
    core = {
        "schema": LANGGRAPH_INCIDENT_SCHEMA,
        "marker": CAPSULE_MARKER,
        "graph_id": graph_id,
        "reference_lineage_sha256": reference["lineage_sha256"],
        "resumed_lineage_sha256": resumed["lineage_sha256"],
        "first_divergence": divergence,
        "anomalies": anomalies,
        "recovery_plan": recovery,
        "authority": AUTHORITY,
        "scope_limits": [
            "hashes, node identifiers, and state-key identifiers only",
            "no raw state values, prompts, or secrets",
            "no graph invocation, checkpoint mutation, or side-effect replay",
            "no time, token, cost, quality, or productivity estimate",
        ],
    }
    return {
        **core,
        "mermaid": _mermaid(divergence, recovery),
        "capsule_sha256": _sha(core),
    }


def _verified_comparison(
    reference_file: Path, resumed_file: Path
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    try:
        reference = verify_graph_lineage(reference_file)
        resumed = verify_graph_lineage(resumed_file)
        if not reference["valid"] or not resumed["valid"]:
            raise GraphForensicsError(
                "GRAPH_LINEAGE_INVALID",
                "reference and resumed lineages must both verify",
            )
        if reference["graph_id"] != resumed["graph_id"]:
            raise GraphForensicsError(
                "GRAPH_LINEAGE_GRAPH_MISMATCH",
                "reference and resumed graph_id values differ",
            )
        return (
            reference,
            resumed,
            graph_forensics(reference_file, resumed_file),
            graph_forensics(reference_file, reference_file),
        )
    except GraphForensicsError as exc:
        raise LangGraphAssuranceError(INPUT_MARKER, str(exc)) from exc


def _assurance_payload(
    reference: dict[str, Any],
    resumed: dict[str, Any],
    comparison: dict[str, Any],
    baseline: dict[str, Any],
) -> dict[str, Any]:
    anomalies = sorted(
        [*baseline["anomalies"], *comparison["anomalies"]],
        key=lambda item: (
            item.get("sequence", 0),
            item["code"],
            item.get("state_key", ""),
        ),
    )
    divergence = comparison["divergence"]
    recovery = comparison["recovery_plan"]
    verified = divergence is None and not anomalies
    if not verified and divergence is None:
        divergence, recovery = _anomaly_cone(resumed["steps"], anomalies[0])
    marker = PARITY_MARKER if verified else DIVERGENCE_MARKER
    core = {
        "schema": LANGGRAPH_ASSURANCE_SCHEMA,
        "marker": marker,
        "markers": [TRANSITION_MARKER, marker] + ([] if verified else [CAPSULE_MARKER]),
        "verdict": "VERIFIED" if verified else "REVIEW_REQUIRED",
        "graph_id": reference["graph_id"],
        "reference": {
            "run_id": reference["run_id"],
            "lineage_sha256": reference["lineage_sha256"],
        },
        "resumed": {
            "run_id": resumed["run_id"],
            "lineage_sha256": resumed["lineage_sha256"],
        },
        "first_divergence": divergence,
        "anomalies": anomalies,
        "recovery_plan": recovery,
        "mermaid": _mermaid(divergence, recovery),
        "authority": AUTHORITY,
        "scope_limits": [
            "supplied sealed lineages only",
            "does not invoke LangGraph or a graph application",
            "does not establish production resilience or correctness beyond supplied transitions",
            "does not estimate time, tokens, cost, quality, or productivity",
        ],
    }
    payload = {**core, "assurance_sha256": _sha(core)}
    if not verified:
        payload["incident_capsule"] = _incident_capsule(
            payload["graph_id"], reference, resumed, divergence, anomalies, recovery
        )
    return payload


def verify_langgraph_resume_parity(
    root: Path,
    reference_path: Path | str,
    resumed_path: Path | str,
    out: Path | str | None = None,
) -> dict[str, Any]:
    """Compare two sealed run receipts without executing either graph."""
    workspace = Path(root).resolve()
    if not workspace.is_dir():
        raise LangGraphAssuranceError(
            INPUT_MARKER, "workspace root must be an existing directory"
        )
    reference_file = _inside(workspace, reference_path, "reference", must_exist=True)
    resumed_file = _inside(workspace, resumed_path, "resumed", must_exist=True)
    destination = (
        _inside(workspace, out, "out", must_exist=False) if out is not None else None
    )
    reference, resumed, comparison, baseline = _verified_comparison(
        reference_file, resumed_file
    )
    payload = _assurance_payload(reference, resumed, comparison, baseline)
    if destination is not None:
        _atomic_json(destination, payload)
        payload = {
            **payload,
            "path": str(destination.relative_to(workspace).as_posix()),
        }
    return payload


_RUNTIME_SCHEMA = "factory.langgraph-runtime-observation.v1"
_EVALUATION_SCHEMA = "factory.langgraph-frozen-evaluation.v1"
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise LangGraphAssuranceError(INPUT_MARKER, f"{label} must be a SHA-256 digest")
    return value


def _observe_task(
    event: dict[str, Any],
    pending: dict[str, str],
    finished: list[tuple[str, tuple[str, ...]]],
) -> None:
    task_id, node = event["id"], event["name"]
    if "input" in event:
        if task_id in pending:
            raise LangGraphAssuranceError(INPUT_MARKER, "duplicate task start")
        pending[task_id] = node
    elif (
        pending.pop(task_id, None) == node
        and not event["error"]
        and not event["interrupts"]
    ):
        finished.append((node, tuple(_state(event["result"], "task result"))))
    else:
        raise LangGraphAssuranceError(
            INPUT_MARKER, "task failed, interrupted, or lacked a start"
        )


def _record_checkpoint_tasks(
    recorder: LangGraphTransitionRecorder,
    finished: list[tuple[str, tuple[str, ...]]],
    before: dict[str, Any],
    after: dict[str, Any],
    checkpoint_id: str,
    step: int,
) -> None:
    keys = [key for _, writes in finished for key in writes]
    changed = {
        key
        for key in before.keys() | after.keys()
        if _sha(before.get(key, _MISSING)) != _sha(after.get(key, _MISSING))
    }
    if (
        len(set(keys)) != len(keys)
        or not changed <= set(keys)
        or not set(keys) <= after.keys()
    ):
        raise LangGraphAssuranceError(
            INPUT_MARKER, "checkpoint writes cannot be attributed to individual tasks"
        )
    for node, writes in sorted(finished):
        observed = {**before, **{key: after[key] for key in writes}}
        recorder.record_transition(
            node,
            superstep=step,
            checkpoint_id=checkpoint_id,
            before_state=before,
            after_state=observed,
            decision={"route": node, "reason": "observed_task"},
        )


def _checkpoint_observation(
    recorder: LangGraphTransitionRecorder,
    checkpoint: dict[str, Any] | None,
    event: dict[str, Any],
    finished: list[tuple[str, tuple[str, ...]]],
) -> dict[str, Any]:
    config = event["config"]["configurable"]
    checkpoint_id = _identifier(config["checkpoint_id"], "checkpoint_id")
    step = event["metadata"]["step"]
    before = _state(checkpoint["values"], "previous checkpoint") if checkpoint else {}
    after = _state(event["values"], "checkpoint")
    if len(_canonical(after)) > 1_000_000:
        raise LangGraphAssuranceError(INPUT_MARKER, "checkpoint exceeds state budget")
    if checkpoint is not None:
        previous = checkpoint["config"]["configurable"]
        parent = (event["parent_config"] or {}).get("configurable", {})
        if any(
            parent.get(key) != previous[key]
            for key in ("checkpoint_id", "checkpoint_ns", "thread_id")
        ) or any(
            config[key] != previous[key] for key in ("checkpoint_ns", "thread_id")
        ):
            raise LangGraphAssuranceError(
                INPUT_MARKER, "checkpoint parent or thread differs"
            )
    if finished:
        _record_checkpoint_tasks(recorder, finished, before, after, checkpoint_id, step)
    return {
        "checkpoint_id": checkpoint_id,
        "checkpoint_namespace_sha256": _sha(config["checkpoint_ns"]),
        "state_sha256": _sha(after),
        "step": step,
    }


def _runtime_paths(root: Path, out: Path | str) -> tuple[Path, Path]:
    destination = _inside(root, out, "out", must_exist=False)
    lineage_path = _inside(
        root,
        destination.with_suffix(".lineage.json").relative_to(root),
        "runtime lineage output",
        must_exist=False,
    )
    if destination == lineage_path or destination.exists() or lineage_path.exists():
        raise LangGraphAssuranceError(
            INPUT_MARKER, "runtime and lineage require distinct new paths"
        )
    return destination, lineage_path


def _runtime_receipt(
    recorder: LangGraphTransitionRecorder,
    root: Path,
    out: Path | str,
    candidate: str,
    namespace: str,
    stream: Iterable[tuple[str, dict[str, Any]]],
    max_events: int,
    max_seconds: float,
    *,
    terminal_required: bool,
) -> dict[str, Any]:
    destination, lineage_path = _runtime_paths(root, out)
    checkpoint = None
    start_mode = None
    pending: dict[str, str] = {}
    finished: list[tuple[str, tuple[str, ...]]] = []
    checkpoints: list[dict[str, Any]] = []
    start = monotonic()
    events = 0
    try:
        for mode, event in stream:
            events += 1
            if events > max_events or monotonic() - start > max_seconds:
                raise LangGraphAssuranceError(
                    "LANGGRAPH_RUNTIME_BUDGET_EXCEEDED", "stream budget exceeded"
                )
            if mode == "tasks":
                _observe_task(event, pending, finished)
                continue
            if mode != "checkpoints":
                raise LangGraphAssuranceError(INPUT_MARKER, "unexpected stream event")
            if pending:
                raise LangGraphAssuranceError(
                    INPUT_MARKER, "checkpoint has unfinished tasks"
                )
            if checkpoint is None:
                start_mode = (
                    "new_input"
                    if event["metadata"]["source"] == "input"
                    else "checkpoint_resume"
                )
            checkpoints.append(
                _checkpoint_observation(recorder, checkpoint, event, finished)
            )
            finished.clear()
            checkpoint = event
    finally:
        close = getattr(stream, "close", None)
        if close is not None:
            close()
    elapsed = monotonic() - start
    if elapsed > max_seconds:
        raise LangGraphAssuranceError(
            "LANGGRAPH_RUNTIME_BUDGET_EXCEEDED", "stream budget exceeded"
        )
    if (
        not checkpoints
        or pending
        or finished
        or (terminal_required and checkpoint["next"])
    ):
        raise LangGraphAssuranceError(
            INPUT_MARKER, "stream ended without the required checkpoint"
        )
    relative_lineage = lineage_path.relative_to(root).as_posix()
    lineage = recorder.seal(root, relative_lineage, candidate_sha256=candidate)[
        "lineage"
    ]
    core = {
        "schema": _RUNTIME_SCHEMA,
        "evidence_source": "local_in_process_stream",
        "external_runtime_attestation": False,
        "graph_id": recorder.graph_id,
        "run_id": recorder.run_id,
        "candidate_sha256": candidate,
        "namespace": namespace,
        "event_count": events,
        "max_events": max_events,
        "max_seconds": max_seconds,
        "elapsed_ms": round(elapsed * 1000, 3),
        "checkpoints": checkpoints,
        "start_mode": start_mode,
        "terminal": not checkpoint["next"],
        "output_sha256": checkpoints[-1]["state_sha256"],
        "lineage_path": relative_lineage,
        "lineage_sha256": lineage["lineage_sha256"],
    }
    receipt = {**core, "runtime_sha256": _sha(core)}
    _atomic_json(destination, receipt)
    return receipt


def observe_langgraph_run(
    root: Path,
    out: Path | str,
    *,
    graph_id: str,
    run_id: str,
    candidate_sha256: str,
    namespace: str,
    stream: Iterable[tuple[str, dict[str, Any]]],
    max_events: int = 128,
    max_seconds: float = 5,
    terminal_required: bool = True,
) -> dict[str, Any]:
    """Consume a caller-owned v1 checkpoint/task stream with cooperative bounds."""
    if type(max_events) is not int or not 1 <= max_events <= 2048:
        raise LangGraphAssuranceError(
            INPUT_MARKER, "max_events must be between 1 and 2048"
        )
    if type(max_seconds) not in (int, float) or not 0 < max_seconds <= 60:
        raise LangGraphAssuranceError(
            INPUT_MARKER, "max_seconds must be between 0 and 60"
        )
    return _runtime_receipt(
        LangGraphTransitionRecorder(graph_id, run_id),
        Path(root).resolve(),
        out,
        _digest(candidate_sha256, "candidate_sha256"),
        _identifier(namespace, "namespace"),
        stream,
        max_events,
        max_seconds,
        terminal_required=terminal_required,
    )


def _read_runtime(root: Path, path: Path | str) -> dict[str, Any]:
    source = _inside(root, path, "runtime receipt", must_exist=True)
    try:
        with source.open("rb") as handle:
            data = handle.read(2_000_001)
        if len(data) > 2_000_000:
            raise ValueError("oversized receipt")
        receipt = json.loads(data)
        sealed = receipt.pop("runtime_sha256")
        if receipt["schema"] != _RUNTIME_SCHEMA or sealed != _sha(receipt):
            raise ValueError("receipt seal differs")
        lineage_file = _inside(
            root, receipt["lineage_path"], "lineage", must_exist=True
        )
        lineage = verify_graph_lineage(
            lineage_file, expected_candidate_sha256=receipt["candidate_sha256"]
        )
        if not lineage["valid"] or any(
            lineage[key] != receipt[key]
            for key in ("lineage_sha256", "run_id", "graph_id")
        ):
            raise ValueError("runtime lineage differs")
        return {**receipt, "runtime_sha256": sealed}
    except (
        GraphForensicsError,
        OSError,
        TypeError,
        ValueError,
        KeyError,
        AttributeError,
    ) as exc:
        raise LangGraphAssuranceError(
            INPUT_MARKER, "runtime receipt failed verification"
        ) from exc


def freeze_langgraph_evaluation(
    root: Path,
    out: Path | str,
    *,
    graph_id: str,
    candidate_sha256: str,
    namespace: str,
    runs: Mapping[str, str],
    expected_nodes: list[str],
    expected_output_sha256: str,
) -> dict[str, Any]:
    """Register every run and the exact-output rubric before collecting observations."""
    if not 2 <= len(runs) <= 64 or not 1 <= len(expected_nodes) <= 400:
        raise LangGraphAssuranceError(
            INPUT_MARKER, "register 2-64 runs and 1-400 expected nodes"
        )
    root = Path(root).resolve()
    paths = {
        _identifier(run, "run_id"): _inside(
            root, path, "runtime receipt", must_exist=False
        )
        .relative_to(root)
        .as_posix()
        for run, path in runs.items()
    }
    out = _inside(root, out, "out", must_exist=False)
    if any((root / path).exists() for path in paths.values()):
        raise LangGraphAssuranceError(INPUT_MARKER, "run receipts already exist")
    if (
        len(set(paths.values())) != len(paths)
        or out.relative_to(root).as_posix() in paths.values()
    ):
        raise LangGraphAssuranceError(
            INPUT_MARKER, "plan and run receipt paths must be distinct"
        )
    core = {
        "schema": _EVALUATION_SCHEMA,
        "graph_id": _identifier(graph_id, "graph_id"),
        "candidate_sha256": _digest(candidate_sha256, "candidate_sha256"),
        "namespace": _identifier(namespace, "namespace"),
        "runs": paths,
        "expected_nodes": [_identifier(node, "node_id") for node in expected_nodes],
        "expected_output_sha256": _digest(
            expected_output_sha256, "expected_output_sha256"
        ),
    }
    receipt = {**core, "plan_sha256": _sha(core)}
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("x", encoding="utf-8") as handle:
        json.dump(receipt, handle, sort_keys=True)
    return receipt


def _read_evaluation_plan(root: Path, plan: Path | str, plan_sha256: str) -> dict:
    source = _inside(root, plan, "frozen plan", must_exist=True)
    try:
        with source.open("rb") as handle:
            data = handle.read(100_001)
        if len(data) > 100_000:
            raise ValueError("oversized plan")
        core = json.loads(data)
        sealed = core.pop("plan_sha256")
        if (
            core["schema"] != _EVALUATION_SCHEMA
            or sealed != plan_sha256
            or sealed != _sha(core)
        ):
            raise ValueError("plan seal differs")
    except (OSError, TypeError, ValueError, KeyError, AttributeError) as exc:
        raise LangGraphAssuranceError(
            INPUT_MARKER, "frozen plan failed verification"
        ) from exc
    return core


def _evaluate_runtime_slot(root: Path, core: dict, run: str, path: str) -> dict:
    invalid = {"run_id": run, "status": "INVALID"}
    try:
        if not _inside(root, path, "runtime receipt", must_exist=False).is_file():
            return {"run_id": run, "status": "MISSING"}
        receipt = _read_runtime(root, path)
        lineage = verify_graph_lineage(
            _inside(root, receipt["lineage_path"], "lineage", must_exist=True)
        )
    except (LangGraphAssuranceError, ValueError, OSError):
        return invalid
    if receipt["run_id"] != run or any(
        receipt[key] != core[key]
        for key in ("graph_id", "candidate_sha256", "namespace")
    ):
        return invalid
    checks = {
        "terminal_checkpoint": receipt["terminal"],
        "expected_nodes": [step["node_id"] for step in lineage["steps"]]
        == core["expected_nodes"],
        "expected_output": receipt["output_sha256"] == core["expected_output_sha256"],
    }
    return {
        "run_id": run,
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "runtime_sha256": receipt["runtime_sha256"],
    }


def evaluate_langgraph_runs(
    root: Path, plan: Path | str, *, plan_sha256: str
) -> dict[str, Any]:
    """Score every frozen slot without executing code or mutating checkpoints."""
    root = Path(root).resolve()
    core = _read_evaluation_plan(root, plan, plan_sha256)
    rows = [
        _evaluate_runtime_slot(root, core, run, path)
        for run, path in sorted(core["runs"].items())
    ]
    counts = {
        status.lower(): sum(row["status"] == status for row in rows)
        for status in ("PASS", "FAIL", "MISSING", "INVALID")
    }
    result = {
        "schema": _EVALUATION_SCHEMA,
        "marker": "LANGGRAPH_EVALUATION_PASSED"
        if counts["pass"] == len(rows)
        else "LANGGRAPH_EVALUATION_BLOCKED",
        "plan_sha256": plan_sha256,
        "registered": len(rows),
        "counts": counts,
        "rows": rows,
        "precision": None,
        "rubric": "exact terminal output digest and node order",
        "authority": AUTHORITY,
    }
    return {**result, "evaluation_sha256": _sha(result)}


def replay_langgraph_runs(
    root: Path,
    reference_path: Path | str,
    observed_path: Path | str,
    *,
    expected_nodes: list[str],
) -> dict[str, Any]:
    """Diff two locally observed runs and check identity, terminal output and node order."""
    root = Path(root).resolve()
    reference = _read_runtime(root, reference_path)
    observed = _read_runtime(root, observed_path)
    baseline, candidate, comparison, self_comparison = _verified_comparison(
        _inside(root, reference["lineage_path"], "reference lineage", must_exist=True),
        _inside(root, observed["lineage_path"], "observed lineage", must_exist=True),
    )
    result = _assurance_payload(baseline, candidate, comparison, self_comparison)
    checks = {
        "graph_diff": result["verdict"] == "VERIFIED",
        "independent_runs": reference["run_id"] != observed["run_id"],
        "candidate_and_namespace": all(
            reference[key] == observed[key] for key in ("candidate_sha256", "namespace")
        ),
        "terminal_checkpoints": reference["terminal"] and observed["terminal"],
        "matching_output": reference["output_sha256"] == observed["output_sha256"],
        "expected_node_order": all(
            [step["node_id"] for step in lineage["steps"]] == expected_nodes
            for lineage in (baseline, candidate)
        ),
    }
    core = {
        "schema": "factory.langgraph-runtime-replay.v1",
        "marker": PARITY_MARKER if all(checks.values()) else DIVERGENCE_MARKER,
        "invariants": checks,
        "reference_runtime_sha256": reference["runtime_sha256"],
        "observed_runtime_sha256": observed["runtime_sha256"],
        "first_divergence": result["first_divergence"],
        "anomalies": result["anomalies"],
        "assurance_sha256": result["assurance_sha256"],
        "authority": AUTHORITY,
    }
    return {**core, "replay_sha256": _sha(core)}
