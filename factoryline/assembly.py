"""factoryline.assembly — line the Lego pieces up.

factoryline drives whichever modules are installed by shelling out to their CLIs.
It hard-depends on none of them. A missing module is simply a stud with nothing
plugged in — the chain reports it and continues with what's present. This is what
makes the factory portable: any IDE/agent/OS that can run a subprocess can drive it.
"""

from __future__ import annotations
import json
import hashlib
import os
import re
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from . import contract as stage_contract
from .contract import (
    LAYOUT as LAYOUT,
    MODULES,
    Meter,
    ensure_layout,
    Receipt,
    MAX_RECEIPT_BYTES,
    MAX_RECEIPT_FILES,
    _AssemblyStage,
    _forge_receipt_lines,
    _latest_forge_ship,
    _validated_forge_acceptance as _validated_forge_acceptance,
    _ssat_contract,
    decision_source as decision_source,
    _source_binding,
    _stage_source_inputs,
    _forge_stages_proven as _forge_stages_proven,
    _prior_passing_receipt as _prior_passing_receipt,
    forge_stage_skippable as forge_stage_skippable,
)
from .contract import rollup_receipts as rollup_receipts
from .contract import manual_gate_phase, verify_manual_gate
from .protocol import (
    ASSEMBLY_STAGES as ASSEMBLY_STAGES,
    ASSEMBLY_STAGE_KEYS as ASSEMBLY_STAGE_KEYS,
    DECISION_HANDOFF_ARGS,
    DEFAULT_CHAIN as DEFAULT_CHAIN,
)
from .protocol import (
    companion_binary,
    cli_command,
    package_version,
    receipt_stage as _receipt_stage,
)
from .meter import MeterLog, StageTiming, stopwatch
from .attribution import Attribution, rollup_attributions as rollup_attributions
from .agent_contract import AgentContractError, validate_agent_contract
from .live_activity import LiveActivity
from .assembly_process import run_cli, run_cli_detailed
from .deep_audit import _read_receipt
from .graph_lineage import verify_graph_lineage
from .oracle_firewall import verify_oracle_contract
from . import file_sha256 as _sha_file
from . import CodedError


@dataclass
class ModuleStatus:
    name: str
    cli: str
    installed: bool
    role: str
    cli_reachable: bool | None = None

    def __post_init__(self) -> None:
        if self.cli_reachable is None:
            self.cli_reachable = self.installed


def detect() -> list[ModuleStatus]:
    """Which Lego pieces are plugged in on this machine."""
    out = []
    for name, meta in MODULES.items():
        out.append(
            ModuleStatus(
                name=name,
                cli=meta["cli"],
                installed=package_version(meta["pip"]) is not None,
                cli_reachable=companion_binary(meta["cli"]) is not None,
                role=meta["role"],
            )
        )
    return out


def _run_cli(
    cli: str, args: list[str], cwd: Path, *, heartbeat: Callable[[], bool] | None = None
) -> tuple[bool, str]:
    return run_cli(cli_command(cli), args, cwd, heartbeat=heartbeat)


def _output_objects(output: str):
    """Decode objects at legacy offsets, including nested objects in noisy logs."""
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", output):
        try:
            payload, _ = decoder.raw_decode(output, match.start())
        except ValueError:
            continue
        if isinstance(payload, dict):
            yield payload


def _attribution_block(payload: dict) -> dict | None:
    raw = payload.get("attribution")
    if isinstance(raw, dict):
        Attribution.from_dict(raw)
        return raw
    return None


def _attribution_from_output(output: str) -> dict | None:
    for payload in _output_objects(output):
        if (raw := _attribution_block(payload)) is not None:
            return raw
    return None


def _meter_block(payload: dict) -> Meter | None:
    raw = payload.get("meter")
    if raw is None and isinstance(payload.get("receipt"), dict):
        raw = payload["receipt"].get("meter")
    if not isinstance(raw, dict):
        return None
    values = {key: raw.get(key) for key in ("model_calls", "tokens_in", "tokens_out")}
    if any(type(value) is not int or value < 0 for value in values.values()):
        return None
    if (
        raw.get("token_quality", raw.get("usage_quality", raw.get("quality", "exact")))
        != "exact"
    ):
        return None
    return Meter(0, **values)


def _stage_output_evidence(output: str, *, ship: bool):
    attribution = meter = ship_result = None
    conflicting_meter = False
    for payload in _output_objects(output):
        if attribution is None:
            attribution = _attribution_block(payload)
        if (candidate := _meter_block(payload)) is not None:
            if meter is None:
                meter = candidate
            elif candidate != meter:
                conflicting_meter = True
        if (
            ship
            and isinstance(payload.get("shipped"), bool)
            and isinstance(payload.get("intent_traceable"), bool)
        ):
            ship_result = payload
    return attribution, None if conflicting_meter else meter, ship_result


def _forge_mutation_evidence(
    root: Path, feature: str, output: str | None = None
) -> dict | None:
    """Validate the native challenge receipt, and its stdout binding when supplied."""
    lines = _forge_receipt_lines(root, feature)
    latest = _latest_forge_ship(lines, phase="verify_tests") if lines else None
    if not latest:
        return None
    row, raw = latest
    seal = row.pop("h", None)
    if (
        seal
        != hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()[:12]
    ):
        return None
    fingerprint = row.get("input_fingerprint")
    if (
        row.get("verified") is not True
        or not isinstance(fingerprint, str)
        or not re.fullmatch("[a-f0-9]{64}", fingerprint)
    ):
        return None
    if output is not None and not _forge_verification_matches(output, fingerprint):
        return None
    attribution = row.get("attribution")
    if not isinstance(attribution, dict):
        return None
    killed = _forge_mutants_killed(attribution)
    if not killed:
        return None
    return {
        "receipt": f".forge/{feature}/receipts.jsonl",
        "receipt_line_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        "input_fingerprint": fingerprint,
        "mutants_total": killed,
        "mutants_killed": killed,
    }


def _forge_verification_matches(output: str, fingerprint: str) -> bool:
    results = [row for row in _output_objects(output) if "verified" in row]
    return bool(
        results
        and results[-1].get("verified") is True
        and results[-1].get("input_fingerprint") == fingerprint
    )


def _forge_mutants_killed(attribution: dict) -> int:
    units = attribution.get("units")
    if not isinstance(units, list) or any(
        type(attribution.get(key)) is not int for key in ("n_checked", "n_passed")
    ):
        return 0
    if not len(units) == attribution.get("n_checked") == attribution.get("n_passed"):
        return 0
    if not all(isinstance(unit, dict) and unit.get("passed") is True for unit in units):
        return 0
    return sum(
        isinstance(text := unit.get("evidence"), str)
        and text.startswith("correctly failed on stub: ")
        and bool(text.partition(":")[2].strip())
        for unit in units
    )


def _forge_trace_fields(
    forge_receipt: dict, forge_result: dict
) -> tuple[Any, Any, Any]:
    """Prefer the local ship receipt's identity and timing fields."""
    intent_hash = forge_receipt.get("intent_hash")
    if not isinstance(intent_hash, str):
        intent_hash = (
            forge_result.get("intent_hash")
            if isinstance(forge_result.get("intent_hash"), str)
            else None
        )
    obligations = forge_receipt.get("obligations")
    if not isinstance(obligations, str):
        obligations = forge_result.get("obligations_met")
        if not isinstance(obligations, str):
            obligations = (
                forge_result.get("obligations")
                if isinstance(forge_result.get("obligations"), str)
                else None
            )
    timestamp = forge_receipt.get("ts")
    if not isinstance(timestamp, str):
        timestamp = (
            forge_result.get("ts") if isinstance(forge_result.get("ts"), str) else None
        )
    return intent_hash, obligations, timestamp


def _forge_intent_trace(
    root: Path, feature: str, output: str | dict | None
) -> dict | None:
    """Adapt one explicit Forge ship result into a Code Factory receipt.

    REQ_INTENT_ADAPTER_CAPTURE · REQ_INTENT_ADAPTER_READ_ONLY ·
    REQ_INTENT_ADAPTER_FAIL_CLOSED

    ForgeLine owns its append-only ``.forge`` store.  FactoryLine must not
    rewrite that store or infer a traceability result from a successful exit
    code.  The adapter is emitted only when the CLI explicitly reports both
    boolean fields and the corresponding Forge ship line is readable and
    consistent.  Missing fields therefore leave the legacy fail-closed path
    untouched.
    A true traceability claim also requires current shared SpecLine acceptance
    validation; CLI words, matching receipt text or a checksum alone cannot pass.
    """
    forge_result = output
    if isinstance(output, str):
        forge_result = None
        for payload in _output_objects(output):
            if isinstance(payload.get("shipped"), bool) and isinstance(
                payload.get("intent_traceable"), bool
            ):
                forge_result = payload
    if forge_result is None:  # REQ_INTENT_ADAPTER_FAIL_CLOSED
        return None
    lines = _forge_receipt_lines(root, feature)
    if lines is None:
        return None
    latest = _latest_forge_ship(lines)
    if latest is None:
        return None
    forge_receipt, raw_line = latest
    if not isinstance(forge_receipt.get("shipped"), bool):
        return None
    if forge_receipt["shipped"] is not forge_result["shipped"]:
        return None
    intent_hash, obligations, timestamp = _forge_trace_fields(
        forge_receipt, forge_result
    )
    if forge_result[
        "intent_traceable"
    ] and not stage_contract._validated_forge_acceptance(
        root, feature, forge_result.get("intent_evidence"), intent_hash
    ):
        return None
    return {
        "schema": "factoryline.intent-trace.v1",
        "source": "forgeline-cli",
        "shipped": forge_result["shipped"],
        "intent_traceable": forge_result["intent_traceable"],
        "intent_hash": intent_hash,
        "obligations": obligations,
        "forge_receipt_sha256": hashlib.sha256(raw_line.encode("utf-8")).hexdigest(),
        "ts": timestamp,
        "authority": {
            "execution": False,
            "approval": False,
            "publication": False,
            "deployment": False,
            "signing": False,
            "messaging": False,
            "credential": False,
            "connector": False,
        },
        "execution": False,
    }


_RELEASE_CHECKPOINT_SCHEMA = "factory.assembly-release-checkpoint.v1"
_RELEASE_CHECKPOINT_STAGE = "continuation-release-checkpoint"


def _bounded_json(path: Path) -> tuple[Any, bytes]:
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_RECEIPT_BYTES + 1)
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ValueError("input exceeds the supported size")
    return json.loads(raw.decode("utf-8-sig")), raw


def _release_contract_path_ref(root: Path, path: Path) -> dict[str, str]:
    """Represent a release-contract path without making workspace paths absolute."""
    workspace = Path(root).resolve()
    absolute = Path(os.path.abspath(path if path.is_absolute() else workspace / path))
    try:
        relative = absolute.relative_to(workspace)
    except ValueError:
        return {"kind": "absolute", "value": str(absolute)}
    return {"kind": "workspace_relative", "value": relative.as_posix()}


def _release_contract_path_from_ref(root: Path, reference: object) -> Path:
    if not isinstance(reference, dict) or set(reference) != {"kind", "value"}:
        raise ValueError("continuation release checkpoint is invalid")
    kind, value = reference.get("kind"), reference.get("value")
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("continuation release checkpoint is invalid")
    if kind == "workspace_relative":
        candidate = Path(root).resolve() / value
        absolute = Path(os.path.abspath(candidate))
        try:
            absolute.relative_to(Path(root).resolve())
        except ValueError as exc:
            raise ValueError("continuation release checkpoint is invalid") from exc
        return absolute
    if kind == "absolute" and Path(value).is_absolute():
        return Path(os.path.abspath(value))
    raise ValueError("continuation release checkpoint is invalid")


class _ReleaseEvidenceError(ValueError):
    def __init__(self, issue: dict):
        super().__init__("release contract evidence binding is stale or invalid")
        self.marker = issue["marker"]
        self.reason = issue["reason"]
        self.evidence_complete = issue.get("evidence_complete")


def _validate_release_contract_value(
    root: Path, feature: str, value: object
) -> dict[str, Any]:
    """Validate policy shape and its Oracle/evidence bindings before assembly."""
    from . import release_contract

    declared, issue = release_contract._contract_fields(value, feature, set())
    if issue or declared is None:
        raise ValueError("release contract is malformed or bound to another feature")
    try:
        release_contract._validate_candidate(value.get("candidate"))
        binding, issue = release_contract._oracle_binding(Path(root).resolve(), value)
        if issue or binding is None:
            raise ValueError("release contract Oracle binding is stale or invalid")
        _, issue = release_contract._external_evidence(
            Path(root).resolve(),
            declared,
            value.get("evidence", {}),
            value.get("candidate"),
            feature=feature,
        )
        if issue:
            raise _ReleaseEvidenceError(issue)
    except (OSError, UnicodeDecodeError, TypeError, ValueError, KeyError) as exc:
        if str(exc).startswith("release contract "):
            raise
        raise ValueError("release contract binding is stale or invalid") from exc
    return value


def _read_release_contract(
    root: Path, feature: str, path: Path
) -> tuple[dict[str, Any], str]:
    try:
        value, raw = _bounded_json(path)
        snapshot = _validate_release_contract_value(root, feature, value)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        if str(exc).startswith("release contract "):
            raise
        raise ValueError("release contract is missing, malformed, or invalid") from exc
    return snapshot, hashlib.sha256(raw).hexdigest()


def _release_checkpoint_paths(directory: Path, prefix: str) -> list[Path]:
    try:
        paths = []
        with os.scandir(directory) as entries:
            for inspected, entry in enumerate(entries, start=1):
                if inspected > MAX_RECEIPT_FILES:
                    raise ValueError(
                        "continuation release checkpoint inventory is too large"
                    )
                if entry.name.startswith(prefix) and entry.name.endswith(".json"):
                    paths.append(Path(entry.path))
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise ValueError("continuation release checkpoint is unavailable") from exc
    return paths


def _read_release_checkpoint_record(path: Path, feature: str) -> dict[str, Any]:
    try:
        payload, _ = _bounded_json(path)
        receipt = Receipt.from_dict(payload)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        raise ValueError("continuation release checkpoint is malformed") from exc
    checkpoint = receipt.inputs.get("checkpoint")
    if not _valid_release_checkpoint(receipt, checkpoint, feature):
        raise ValueError("continuation release checkpoint is invalid")
    return {
        **checkpoint,
        "_failed_stage": receipt.outputs.get("halted_at")
        if not receipt.outputs.get("paused_at")
        else None,
    }


def _valid_release_checkpoint(
    receipt: Receipt, checkpoint: object, feature: str
) -> bool:
    return (
        receipt.module == "factoryline"
        and receipt.stage == _RELEASE_CHECKPOINT_STAGE
        and receipt.feature == feature
        and receipt.ok is True
        and isinstance(checkpoint, dict)
        and checkpoint.get("schema") == _RELEASE_CHECKPOINT_SCHEMA
        and type(checkpoint.get("revision")) is int
        and checkpoint["revision"] >= 1
        and checkpoint.get("state") in {"waiting_for_human", "terminal"}
    )


def _fresh_sequence(previous, current):
    return (
        previous.get("_failed_stage") in (previous.get("required_stages") or [])
        and current.get("replaces_failed_run") == previous.get("run_id")
        and bool(previous.get("run_id"))
        and current.get("run_id") != previous["run_id"]
        and current.get("policy_path") == previous.get("policy_path")
        and current.get("required_stages") == previous.get("required_stages")
    )


def _validate_release_checkpoint_history(records: list[dict[str, Any]]) -> None:
    revisions = [record["revision"] for record in records]
    if len(revisions) != len(set(revisions)):
        raise ValueError("continuation release checkpoint history is ambiguous")
    if revisions and sorted(revisions) != list(range(1, len(revisions) + 1)):
        raise ValueError("continuation release checkpoint history is incomplete")
    for record in records:
        parent = record.get("parent_revision", record["revision"] - 1)
        if type(parent) is not int or parent != record["revision"] - 1:
            raise ValueError("continuation release checkpoint parent is stale")
    fields = (
        "policy_path",
        "policy_sha256",
        "policy_digest",
        "oracle_contract_sha256",
        "required_stages",
    )
    ordered = sorted(records, key=lambda record: record["revision"])
    for previous, current in zip(ordered, ordered[1:]):
        if "replaces_failed_run" in current:
            if not _fresh_sequence(previous, current):
                raise ValueError("invalid failed sequence replacement")
            continue
        if previous.get("state") == "waiting_for_human" and tuple(
            previous.get(key) for key in fields
        ) != tuple(current.get(key) for key in fields):
            raise ValueError("paused continuation checkpoint policy has changed")


def _release_checkpoint_records(root: Path, feature: str) -> list[dict[str, Any]]:
    """Read a bounded checkpoint inventory and fail closed on ambiguity."""
    directory = Path(root) / "receipts"
    prefix = f"factoryline-{feature}-{_RELEASE_CHECKPOINT_STAGE}-"
    try:
        paths = _release_checkpoint_paths(directory, prefix)
    except FileNotFoundError:
        return []
    records = [_read_release_checkpoint_record(path, feature) for path in paths]
    _validate_release_checkpoint_history(records)
    return records


def _load_release_checkpoint(root: Path, feature: str) -> dict[str, Any] | None:
    records = _release_checkpoint_records(root, feature)
    if not records:
        return None
    latest = max(records, key=lambda record: record["revision"])
    return latest if latest["state"] == "waiting_for_human" else None


def _resolve_checkpointed_release_contract(
    workspace: Path,
    feature: str,
    requested_path: Path | None,
    checkpoint: dict[str, Any],
) -> tuple[Path, dict[str, Any], str]:
    policy_ref = checkpoint.get("policy_path")
    policy_path = _release_contract_path_from_ref(workspace, policy_ref)
    if (
        requested_path is not None
        and _release_contract_path_ref(workspace, Path(requested_path)) != policy_ref
    ):
        raise ValueError("resume release contract path differs from the paused run")
    expected_hash = checkpoint.get("policy_sha256")
    if not isinstance(expected_hash, str) or not re.fullmatch(
        r"[0-9a-f]{64}", expected_hash
    ):
        raise ValueError("continuation release checkpoint is invalid")
    try:
        snapshot, actual_hash = _read_release_contract(workspace, feature, policy_path)
    except ValueError as exc:
        raise ValueError("resume release contract is missing or invalid") from exc
    if actual_hash != expected_hash or snapshot.get("policy_digest") != checkpoint.get(
        "policy_digest"
    ):
        raise ValueError("resume release contract is missing or has changed")
    return policy_path, snapshot, actual_hash


def _resolve_requested_release_contract(
    workspace: Path, feature: str, requested_path: Path | None
) -> tuple[Path | None, dict[str, Any] | None, str | None]:
    implicit_default = requested_path is None
    if implicit_default:
        candidate = workspace / ".factory" / "release-contracts" / f"{feature}.json"
        if not candidate.exists():
            return None, None, None
        requested_path = candidate
    policy_path = Path(requested_path)
    if not policy_path.is_absolute():
        policy_path = workspace / policy_path
    policy_path = Path(os.path.abspath(policy_path))
    try:
        snapshot, policy_sha256 = _read_release_contract(
            workspace, feature, policy_path
        )
    except ValueError:
        if implicit_default:
            return None, None, None
        raise
    return policy_path, snapshot, policy_sha256


def resolve_continuation_release_contract(
    root: Path, feature: str, requested_path: Path | None
) -> tuple[Path | None, dict[str, Any] | None, str | None]:
    """Resolve and hash-bind the policy that a paused continuation must reuse."""
    workspace = Path(root).resolve()
    checkpoint = _load_release_checkpoint(workspace, feature)
    if checkpoint is None:
        return _resolve_requested_release_contract(workspace, feature, requested_path)
    return _resolve_checkpointed_release_contract(
        workspace, feature, requested_path, checkpoint
    )


def _write_release_checkpoint(
    root: Path,
    feature: str,
    run_id: str,
    policy_path: Path,
    snapshot: dict[str, Any],
    policy_sha256: str,
    report: dict,
    *,
    dry_run: bool,
) -> None:
    if dry_run:
        return
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", feature):
        raise ValueError("feature is invalid for a release-contract checkpoint")
    records = _release_checkpoint_records(root, feature)
    if not report.get("paused_at") and not report.get("halted_at") and not records:
        return
    latest_revision = max((record["revision"] for record in records), default=0)
    parent = report.get("checkpoint_parent_revision")
    if type(parent) is not int or parent != latest_revision:
        raise ValueError("continuation checkpoint changed during assembly")
    reference = _release_contract_path_ref(root, policy_path)
    checkpoint = {
        "schema": _RELEASE_CHECKPOINT_SCHEMA,
        "revision": latest_revision + 1,
        "parent_revision": parent,
        "state": "waiting_for_human"
        if report.get("paused_at") or report.get("halted_at")
        else "terminal",
        "run_id": run_id,
        "policy_path": reference,
        "policy_sha256": policy_sha256,
        "policy_digest": snapshot["policy_digest"],
        "oracle_contract_sha256": snapshot["oracle_contract_sha256"],
        "required_stages": list(snapshot["required_stages"]),
    }
    if "replaces_failed_run" in report:
        checkpoint["replaces_failed_run"] = report["replaces_failed_run"]
    _validate_release_checkpoint_history([*records, checkpoint])
    if report.get("halted_at") in checkpoint["required_stages"] and not report.get(
        "paused_at"
    ):
        _save_failed_policy(root, feature, policy_path, policy_sha256)
    Receipt(
        module="factoryline",
        stage=_RELEASE_CHECKPOINT_STAGE,
        feature=feature,
        ok=True,
        inputs={"checkpoint": checkpoint},
        outputs={
            "paused_at": report.get("paused_at"),
            "halted_at": report.get("halted_at"),
        },
    ).write(root)


def _release_contract_requires(
    root: Path,
    feature: str,
    stage: str,
    path: Path | None = None,
    contract_value: dict[str, Any] | None = None,
) -> bool:
    """Detect a declared required stage without granting the file authority.

    ``factory verify --strict-release`` later validates the exact Oracle-bound
    contract.  Assembly uses this bounded hint only to avoid skipping a gate a
    release owner explicitly listed because an agent omitted its input file.
    """
    if contract_value is not None:
        return stage in contract_value.get("required_stages", [])
    path = path or root / ".factory" / "release-contracts" / f"{feature}.json"
    try:
        if path.stat().st_size > MAX_RECEIPT_BYTES:
            return False
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    required = value.get("required_stages") if isinstance(value, dict) else None
    return isinstance(required, list) and stage in required


def _release_contract_binding(
    root: Path,
    feature: str,
    path: Path | None,
    contract_value: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Carry exact Oracle/policy digests into newly written stage receipts."""
    if contract_value is not None:
        return {
            "oracle_contract_sha256": contract_value["oracle_contract_sha256"],
            "release_contract_policy_digest": contract_value["policy_digest"],
        }
    source = path or root / ".factory" / "release-contracts" / f"{feature}.json"
    try:
        if source.stat().st_size > MAX_RECEIPT_BYTES:
            return {}
        value = json.loads(source.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    if not isinstance(value, dict) or value.get("feature") != feature:
        return {}
    oracle = value.get("oracle_contract_sha256")
    policy = value.get("policy_digest")
    if not isinstance(oracle, str) or not isinstance(policy, str):
        return {}
    return {"oracle_contract_sha256": oracle, "release_contract_policy_digest": policy}


def _finish_activity(report: dict, activity: LiveActivity) -> None:
    """Close the live activity with the report's terminal state."""
    terminal = (
        "halted"
        if report.get("halted_at")
        else "waiting_for_human"
        if report.get("paused_at")
        else "completed"
    )
    activity.finish(
        terminal,
        halted_at=report.get("halted_at"),
        paused_at=report.get("paused_at"),
    )


def _assembly_agent_contract(root: Path, report: dict, activity: LiveActivity) -> bool:
    """Bind a present agent contract or halt before any pipeline stage."""
    contract_path = root / ".factory" / "agent-contract.json"
    if not contract_path.is_file():
        return True
    try:
        contract = validate_agent_contract(contract_path)
    except AgentContractError as exc:
        report["stages"].append(
            {
                "module": "factoryline",
                "stage": "agent-contract",
                "status": "failed",
                "code": exc.code,
                "message": exc.message,
            }
        )
        activity.stage_finished("factoryline", "agent-contract", "failed")
        report["halted_at"] = "factoryline:agent-contract"
        _finish_activity(report, activity)
        return False
    report["agent_contract"] = {
        "path": str(contract_path),
        "digest": contract["contract_digest"],
        "marker": "AGENT_CONTRACT_BOUND",
    }
    report["stages"].append(
        {
            "module": "factoryline",
            "stage": "agent-contract",
            "status": "ok",
            "marker": "AGENT_CONTRACT_BOUND",
        }
    )
    activity.stage_finished("factoryline", "agent-contract", "ok")
    return True


def _bootstrap_step(
    root: Path,
    feature: str,
    args: list[str],
    release_binding: dict[str, str],
    report: dict,
    activity: LiveActivity,
) -> bool:
    """Run one SpecLine bootstrap command and record its receipt and report row."""
    stage = args[0]
    activity.stage_started("specline", stage)
    with stopwatch() as sw:
        ok, out = _run_cli(
            MODULES["specline"]["cli"], args, root, heartbeat=activity.heartbeat
        )
    receipt_path = Receipt(
        module="specline",
        stage=stage,
        feature=feature,
        ok=ok,
        inputs=dict(release_binding),
        outputs={"log_tail": out[-2000:], "assembly_run_id": report["run_id"]},
    ).write(root)
    status = "ok" if ok else "failed"
    report["stages"].append(
        {
            "module": "specline",
            "stage": stage,
            "status": status,
            "wall_ms": sw.wall_ms,
            "receipt": receipt_path.relative_to(root).as_posix(),
        }
    )
    activity.stage_finished("specline", stage, status, wall_ms=sw.wall_ms)
    if not ok:
        report["halted_at"] = f"specline:{stage}"
    return ok


def _assembly_spec_bootstrap(
    root: Path,
    feature: str,
    dry_run: bool,
    installed: dict[str, ModuleStatus],
    release_binding: dict[str, str],
    report: dict,
    activity: LiveActivity,
) -> bool:
    """Create a missing spec (and SpecLine's context files) and pause for its author."""
    spec_path = root / "specs" / f"{feature}.md"
    if (
        dry_run
        or spec_path.exists()
        or not getattr(
            installed["specline"], "cli_reachable", installed["specline"].installed
        )
    ):
        return False
    steps = [["new", feature]]
    if not (root / "context" / "PROGRESS.md").is_file():
        steps.insert(0, ["init"])
    if all(
        _bootstrap_step(root, feature, args, release_binding, report, activity)
        for args in steps
    ):
        report["paused_at"] = "author_spec"
        report["next_argv"] = ["specline", "strict", feature, "--root", str(root)]
        report["next_command"] = (
            f"edit specs/{feature}.md and plans/{feature}.md, then rerun factory assemble {feature}"
        )
    report["rollup"] = rollup_attributions(report["stages"])
    _finish_activity(report, activity)
    return True


def _forge_spec_block(root: Path, feature: str, report: dict) -> bool:
    spec = root / "specs" / f"{feature}.md"
    reason = "SpecLine draft is missing or outside the project"
    command = f"specline new {feature} --root ."
    stage = "draft"
    try:
        if (
            spec.is_file()
            and spec.stat().st_size > 0
            and not spec.is_symlink()
            and spec.resolve().is_relative_to(root)
        ):
            if _current_spec_gate(root, feature):
                return False
            reason = "SpecLine gate is missing or stale for this draft"
            command = f"specline gate spec {feature} --approver <reviewer> --root ."
            stage = "gate-spec"
    except (OSError, ValueError):
        pass
    report["halted_at"] = f"specline:{stage}"
    report["next_command"] = command
    report["stages"].append(
        {
            "module": "specline",
            "stage": stage,
            "status": "blocked",
            "reason": reason,
        }
    )
    return True


def _current_spec_gate(root: Path, feature: str) -> bool:
    """Require independent, current spec approval even for a custom Forge chain."""
    return verify_manual_gate(root, feature, "spec") is not None


def _forge_product_intent(root: Path, feature: str, binding: dict) -> None:
    mission_path = root / ".factory" / "missions" / feature / "mission.json"
    if not mission_path.exists():
        return
    from .product_missions import verify_mission

    if not mission_path.resolve().is_relative_to(root):
        raise ValueError("Studio mission evidence escapes the project")
    raw = mission_path.read_bytes()
    if not verify_mission(mission_path)["valid"] or mission_path.read_bytes() != raw:
        raise ValueError("Studio mission evidence is missing or invalid")
    mission = json.loads(raw)
    packet = mission.get("task_packet") or {}
    digest = packet.get("packet_sha256") or mission["mission_sha256"]
    spec = root / "specs" / f"{feature}.md"
    if (
        f"<!-- Product intent SHA-256: {digest} -->"
        not in spec.read_text(encoding="utf-8").splitlines()
    ):
        raise ValueError(
            "SpecLine draft does not bind the verified Studio mission packet"
        )
    previous = binding.setdefault("product_intent_sha256", digest)
    if previous != digest:
        raise ValueError("Studio intent packet changed during ForgeLine assembly")


def _generation_blocked(root, feature, stage, installed, report, binding) -> bool:
    if getattr(installed["specline"], "cli_reachable", installed["specline"].installed):
        if _forge_spec_block(root, feature, report):
            return True
        if _forge_product_intent_blocks(root, feature, report, binding):
            return True
    if stage.name != "architect" or not getattr(
        installed["prestige"], "cli_reachable", installed["prestige"].installed
    ):
        return False
    return _assembly_prestige_intake_blocked(root, feature, report, binding)


def _assembly_prestige_intake_blocked(root, feature, report, binding) -> bool:
    if not (root / "smoke" / f"{feature}.ui").is_file():
        return False
    from .intake_grill import verify_prestige_intake
    from .product_missions import ProductMissionError

    try:
        intake = verify_prestige_intake(root, feature)
        previous = binding.setdefault("prestige_intake_sha256", intake["sha256"])
        if previous != intake["sha256"]:
            raise ProductMissionError(
                "PRESTIGE_INTAKE_DRIFT",
                "The Prestige intake changed. Restart assembly on the reviewed intake.",
            )
    except ProductMissionError as error:
        report["halted_at"] = "prestige:intake"
        report["next_command"] = str(error)
        report["stages"].append(
            {
                "module": "prestige",
                "stage": "intake",
                "status": "blocked",
                "reason": error.code,
            }
        )
        return True
    report["prestige_intake"] = intake
    return False


def _forge_product_intent_blocks(root, feature, report, binding) -> bool:
    try:
        _forge_product_intent(root, feature, binding)
    except (OSError, ValueError, KeyError) as error:
        report["halted_at"] = "specline:intent"
        report["next_command"] = (
            f"Review the Studio mission draft and run specline strict {feature}"
        )
        report["stages"].append(
            {
                "module": "specline",
                "stage": "intent",
                "status": "blocked",
                "reason": str(error),
            }
        )
        return True
    return False


def _assembly_cdte_gate(
    root: Path, feature: str, dry_run: bool, report: dict, activity: LiveActivity
) -> bool:
    """Pause before build stages when a declared NFR contradiction blocks."""
    if dry_run:
        return False
    cdte_outcome = _cdte_gate(root, feature)
    if cdte_outcome is None:
        return False
    report["stages"].append(cdte_outcome["stage"])
    activity.stage_finished(
        "factoryline", "cdte", "failed" if cdte_outcome["blocking"] else "ok"
    )
    report["cdte"] = cdte_outcome["summary"]
    if not cdte_outcome["blocking"]:
        return False
    report["paused_at"] = "nfr_conflict"
    if "run_id" in cdte_outcome["summary"]:
        report["next_command"] = (
            f"factory cdte resolve {cdte_outcome['summary']['run_id']} "
            f"<conflict-id> --decision ... --approved-by ..."
        )
    else:
        report["next_command"] = (
            f"repair specs/{feature}.nfr.json, then rerun factory assemble {feature}"
        )
    report["rollup"] = rollup_attributions(report["stages"])
    _finish_activity(report, activity)
    return True


def _plan_assembly_stage(
    root: Path,
    feature: str,
    module: str,
    args_tmpl: list[str],
    installed: dict[str, ModuleStatus],
    release_contract_path: Path | None,
    release_contract_value: dict[str, Any] | None,
) -> _AssemblyStage:
    """Resolve one chain command, its exact receipt name, and contract scope."""
    cli = MODULES[module]["cli"]
    args = [arg.replace("{f}", feature) for arg in args_tmpl]
    if module == "forgeline" and len(args) > 2 and args[2] == f"{feature}.ssat.yaml":
        args[2] = str(_ssat_contract(root, feature).relative_to(root))
        if (
            args[0] == "architect"
            and os.getenv("FACTORY_FORGE_ADOPT_EXISTING") == feature
        ):
            if "--adopt-existing" not in args and "--force" not in args:
                args.append("--adopt-existing")
    name = _receipt_stage(module, args)
    stage_id = f"{module}:{name}"
    if stage_id == "hsf:compile" and decision_source(root, feature) == "decision_table":
        # The table compiles through ForgeLine's pinned hand-off; the receipt keeps the hsf:compile id.
        cli = MODULES["forgeline"]["cli"]
        args = [arg.replace("{f}", feature) for arg in DECISION_HANDOFF_ARGS]
    return _AssemblyStage(
        module,
        cli,
        args,
        name,
        stage_id,
        _release_contract_requires(
            root, feature, stage_id, release_contract_path, release_contract_value
        ),
        getattr(installed[module], "cli_reachable", installed[module].installed),
        release_contract_path,
        (release_contract_value or {}).get("policy_digest"),
    )


def _assembly_stage_failure(
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
    reason: str,
    marker: str,
) -> None:
    """Record a contract-required stage that cannot be fulfilled."""
    report["stages"].append(
        {
            "module": stage.module,
            "stage": stage.name,
            "status": "failed",
            "reason": reason,
            "marker": marker,
        }
    )
    activity.stage_finished(stage.module, stage.name, "failed")
    report["halted_at"] = stage.stage_id


def _manual_gate_pause(root, feature, stage, report, activity):
    phase = manual_gate_phase(stage.module, stage.args)
    if phase is None or verify_manual_gate(root, feature, phase) is not None:
        return False
    report["paused_at"] = f"{phase}_approval"
    report["next_command"] = (
        f"Review current {phase} inputs and sign off using specline gate {phase} {feature} "
        "--approver <reviewer> --root ."
    )
    activity.stage_finished(stage.module, stage.name, "skipped")
    return True


def _assembly_scope_blocked(
    root: Path,
    feature: str,
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
) -> bool:
    """Fail before availability checks when a declared UI or spec is absent."""
    if (
        stage.module == "prestige"
        and stage.required
        and not (root / "smoke" / f"{feature}.ui").is_file()
    ):
        _assembly_stage_failure(
            stage,
            report,
            activity,
            "declared_ui_scope_missing",
            "UI_SCOPE_REQUIRED_EVIDENCE_MISSING",
        )
        return True
    if (
        stage.module == "hsf"
        and stage.name == "compile"
        and stage.required
        and decision_source(root, feature) is None
    ):
        _assembly_stage_failure(
            stage,
            report,
            activity,
            "declared_decision_spec_missing",
            "DECISION_SPEC_REQUIRED_EVIDENCE_MISSING",
        )
        return True
    return False


def _prestige_ship_blocked(root, feature, stage, report, activity) -> bool:
    """Verify the declared UI evidence again immediately before ForgeLine ships."""
    if not (
        report.get("prestige_intake") or (root / "smoke" / f"{feature}.ui").exists()
    ):
        return False
    from .verification import _stage_source_blockers, verify_sequence

    sequence = verify_sequence(root, feature, report["run_id"], {"prestige:score"})
    scores = [
        row
        for row in sequence["stages"]
        if (row["module"], row["stage"]) == ("prestige", "score")
    ]
    if sequence["status"] != "unverifiable" and scores:
        score = scores[-1]
        challenge = score["outputs"].get("design_challenge") or {}
        if (
            score["status"] == "ok"
            and challenge.get("passed") is True
            and not _stage_source_blockers(root, feature, [score], strict=True)
        ):
            return False
    _assembly_stage_failure(
        stage,
        report,
        activity,
        "Prestige evidence is missing or stale for the declared UI",
        "PRESTIGE_SHIP_EVIDENCE_REQUIRED",
    )
    report["next_command"] = f"factory assemble {feature}"
    return True


def _assembly_ship_policy_blocked(
    root: Path,
    feature: str,
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
) -> bool:
    if stage.stage_id != "forgeline:ship":
        return False
    if _assembly_release_evidence_blocked(root, feature, stage, report, activity):
        return True
    if _forge_mutation_evidence(root, feature) is None:
        _assembly_stage_failure(
            stage,
            report,
            activity,
            "No verified planted failure was caught",
            "FORGE_CHALLENGE_REQUIRED",
        )
        report["next_command"] = (
            f"forge verify-tests {feature} {_ssat_contract(root, feature).relative_to(root)}"
        )
        return True
    return _prestige_ship_blocked(root, feature, stage, report, activity)


def _assembly_release_evidence_blocked(
    root: Path,
    feature: str,
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
) -> bool:
    """Revalidate the release contract before reviewing other ship inputs."""
    if stage.release_policy_path is None:
        from .release_contract import _missing_mobile_stage_issue

        issue = _missing_mobile_stage_issue(root, set())
        if issue is None:
            return False
        _assembly_stage_failure(
            stage, report, activity, issue["reason"], issue["marker"]
        )
        report["next_command"] = "factory appforge next --root ."
        return True
    reason = "release_contract_changed_or_invalid"
    marker = "RELEASE_CONTRACT_EVIDENCE_BLOCKED"
    complete = None
    try:
        policy, _ = _read_release_contract(root, feature, stage.release_policy_path)
        if policy["policy_digest"] == stage.release_policy_digest:
            return False
    except _ReleaseEvidenceError as exc:
        reason, marker = exc.reason, exc.marker
        complete = exc.evidence_complete
    except ValueError:
        pass
    _assembly_stage_failure(stage, report, activity, reason, marker)
    if complete is not None:
        report["stages"][-1]["evidence_complete"] = complete
    report["next"] = (
        f"Resolve the release evidence issue and rerun factory assemble {feature}."
    )
    return True


def _assembly_availability_action(
    root: Path,
    feature: str,
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
) -> str | None:
    """Distinguish unavailable required gates from explicit optional skips."""
    if stage.stage_id == "prestige:states" and not stage.required:
        return _skip_stage(stage, report, activity, "interaction_states_not_declared")
    if not stage.present:
        if stage.required:
            _assembly_stage_failure(
                stage,
                report,
                activity,
                f"{stage.cli} not installed",
                "REQUIRED_GATE_UNAVAILABLE",
            )
            return "halt"
        report["stages"].append(
            {
                "module": stage.module,
                "stage": stage.name,
                "status": "skipped",
                "reason": f"{stage.cli} not installed",
            }
        )
        activity.stage_finished(stage.module, stage.name, "skipped")
        return "skip"
    if stage.module == "prestige" and not (root / "smoke" / f"{feature}.ui").is_file():
        report["stages"].append(
            {
                "module": stage.module,
                "stage": stage.name,
                "status": "skipped",
                "reason": "ui_scope_not_declared",
                "marker": "UI_PRESTIGE_GATE_NOT_APPLICABLE",
            }
        )
        activity.stage_finished(stage.module, stage.name, "skipped")
        return "skip"
    return None


def _forge_architect_state(root: Path, feature: str) -> str | None:
    """Read a prior Forge state for the architect pause without trusting malformed bytes."""
    state_path = root / ".forge" / feature / "state.json"
    if not state_path.exists():
        return None
    try:
        state = json.loads(state_path.read_text(encoding="utf-8")).get("state")
        return state if isinstance(state, str) and state else "invalid"
    except (OSError, ValueError, AttributeError):
        return "invalid"


def _assembly_forge_satisfied(
    root: Path,
    feature: str,
    dry_run: bool,
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
) -> bool:
    """Skip a ForgeLine stage the Forge run is already past instead of re-issuing an illegal transition."""
    skip, state, prior = forge_stage_skippable(root, feature, stage)
    if dry_run or not skip:
        return False
    report["stages"].append(
        {
            "module": stage.module,
            "stage": stage.name,
            "status": "skipped",
            "reason": "forge_state_satisfied",
            "marker": "FORGE_STAGE_ALREADY_SATISFIED",
            "forge_state": state,
            "prior_receipt": prior,
        }
    )
    activity.stage_finished(stage.module, stage.name, "skipped")
    return True


def _expand_for_approval(root, feature, stage, release_binding, report, activity):
    """Record the exit and require Forge to persist its actual human gate."""
    activity.stage_started(stage.module, "expand")
    ok, out = _run_cli(
        stage.cli, ["expand", feature], root, heartbeat=activity.heartbeat
    )
    ok = ok is True and _forge_architect_state(root, feature) == "expanded"
    receipt_path = Receipt(
        module=stage.module,
        stage="expand",
        feature=feature,
        ok=ok,
        inputs=dict(release_binding),
        outputs={"log_tail": out[-2000:], "assembly_run_id": report["run_id"]},
    ).write(root)
    status = "ok" if ok else "failed"
    report["stages"].append(
        {
            "module": stage.module,
            "stage": "expand",
            "status": status,
            "receipt": receipt_path.relative_to(root).as_posix(),
        }
    )
    activity.stage_finished(stage.module, "expand", status)
    return ok


def _assembly_forge_architect(
    root: Path,
    feature: str,
    dry_run: bool,
    stage: _AssemblyStage,
    release_binding: dict[str, str],
    report: dict,
    activity: LiveActivity,
) -> bool:
    """Pause for a missing SSAT or architecture approval after expansion."""
    if dry_run or stage.module != "forgeline" or stage.name != "architect":
        return False
    ssat = _ssat_contract(root, feature)
    ssat_arg = ssat.relative_to(root).as_posix()
    state = _forge_architect_state(root, feature)
    if state == "invalid":
        _assembly_stage_failure(
            stage, report, activity, "forge state is malformed", "FORGE_STATE_INVALID"
        )
        return True
    if not ssat.exists():
        report["paused_at"] = "architecture_contract"
        report["next_command"] = (
            f"write {ssat_arg}, then run forge expand {feature} --root ."
        )
        activity.stage_finished(stage.module, stage.name, "skipped")
        return True
    if state in {None, "intent"}:
        if not _expand_for_approval(
            root, feature, stage, release_binding, report, activity
        ):
            report["halted_at"] = "forgeline:expand"
            return True
    elif state == "expanded":
        activity.stage_finished(stage.module, stage.name, "skipped")
    else:
        return False
    report["paused_at"] = "architecture_approval"
    report["next_command"] = f"forge gate architected {feature} {ssat_arg} --root ."
    report["next_argv"] = [
        "forge",
        "gate",
        "architected",
        feature,
        ssat_arg,
        "--root",
        str(root),
    ]
    return True


def _assembly_forge_review(
    root: Path,
    feature: str,
    dry_run: bool,
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
) -> bool:
    """Pause for implementation fill or halt on malformed Forge state."""
    if dry_run or stage.module != "forgeline" or stage.name != "review":
        return False
    state_path = root / ".forge" / feature / "state.json"
    if not state_path.exists():
        return False
    try:
        state = json.loads(state_path.read_text(encoding="utf-8")).get("state")
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        AttributeError,
        TypeError,
    ):
        _assembly_stage_failure(
            stage, report, activity, "forge state is malformed", "FORGE_STATE_INVALID"
        )
        return True
    if state == "scaffolded":
        report["paused_at"] = "implementation_fill"
        ssat_arg = _ssat_contract(root, feature).relative_to(root).as_posix()
        report["next_command"] = (
            f"implement the scaffold, then run forge fill {feature} {ssat_arg} --root ."
        )
        report["next_argv"] = ["forge", "fill", feature, ssat_arg, "--root", str(root)]
        activity.stage_finished(stage.module, stage.name, "skipped")
        return True
    return False


def _skip_stage(
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
    reason: str,
    marker: str | None = None,
) -> str:
    row = {
        "module": stage.module,
        "stage": stage.name,
        "status": "skipped",
        "reason": reason,
    }
    if marker:
        row["marker"] = marker
    report["stages"].append(row)
    activity.stage_finished(stage.module, stage.name, "skipped")
    return "skip"


def _handoff_probe(root: Path, feature: str, activity: LiveActivity) -> dict:
    """Export (without compiling) to learn whether goldens exist; ForgeLine pins the bytes either way."""
    ok, out = _run_cli(
        MODULES["forgeline"]["cli"],
        ["handoff", feature, f"specs/{feature}.md", "--root", "."],
        root,
        heartbeat=activity.heartbeat,
    )
    payload = next(
        (item for item in _output_objects(out) if "state" in item), None
    )  # outermost object first
    return payload or {"state": "blocked", "error": {"message": out[-500:]}}


def _decision_handoff_action(
    root: Path,
    feature: str,
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
) -> str | None:
    """Skip a table-less handoff, pause for goldens, fail a blocked export, or let compile run."""
    probe = _handoff_probe(root, feature, activity)
    state = probe.get("state")
    if state == "ready_to_compile":
        if probe.get("hsf_spec") and probe.get("goldens"):
            report["decision_source_paths"] = {
                "decision": probe["hsf_spec"],
                "goldens": probe["goldens"],
            }
        return None
    if state == "no_decisions" and not stage.required:
        return _skip_stage(
            stage, report, activity, "no_decision_table", "HSF_DECISIONS_NOT_DECLARED"
        )
    if state == "needs_goldens":
        goldens = os.path.relpath(
            str(probe.get("goldens") or f"goldens/{feature}_decisions/cases.jsonl"),
            root.resolve(),
        )
        report["paused_at"] = "decision_goldens"
        report["next_command"] = (
            f"review golden cases into {Path(goldens).as_posix()} (one JSON object per line), "
            f"then rerun factory assemble {feature}"
        )
        if probe.get("hsf_spec"):
            spec = _source_binding(root, probe["hsf_spec"])["path"]
            report["next_argv"] = [
                "hsf",
                "goldens-draft",
                str(root / spec),
                "--root",
                str(root),
            ]
        activity.stage_finished(stage.module, stage.name, "skipped")
        return "halt"
    error = probe.get("error") or {}
    _assembly_stage_failure(
        stage,
        report,
        activity,
        str(error.get("message") or state),
        str(error.get("code") or "DECISION_HANDOFF_BLOCKED"),
    )
    return "halt"


def _assembly_hsf_action(
    root: Path,
    feature: str,
    dry_run: bool,
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
) -> str | None:
    """Route the decision stage: legacy HSF spec as before, SpecLine table through forge handoff, else skip."""
    if dry_run or stage.module != "hsf" or stage.name != "compile":
        return None
    source = decision_source(root, feature)
    if source == "hsf_spec":
        return None
    if source == "decision_table":
        return _decision_handoff_action(root, feature, stage, report, activity)
    if stage.required:
        _assembly_stage_failure(
            stage,
            report,
            activity,
            "declared_decision_spec_missing",
            "DECISION_SPEC_REQUIRED_EVIDENCE_MISSING",
        )
        return "halt"
    return _skip_stage(stage, report, activity, "no deterministic decision spec")


def _ingest_heal_receipts(root: Path, feature: str) -> list[str]:
    """Bring HSF heal receipts into FactoryLine receipts before the harness check runs (idempotent, best effort)."""
    from .proof_reuse import ProofReuseError, ingest_harness_heal

    ingested = []
    for path in sorted((root / "harness" / "receipts").glob("heal-*.json"))[-20:]:
        try:
            result = ingest_harness_heal(root, path.relative_to(root), feature=feature)
        except ProofReuseError:
            continue
        if not result["already_ingested"]:
            ingested.append(result["receipt"])
    return ingested


def _assembly_harness_action(
    root: Path,
    feature: str,
    dry_run: bool,
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
) -> str | None:
    """Run `hsf harness check` only when the project declares a harness (or a release contract requires it)."""
    if dry_run or stage.stage_id != "hsf:harness-check":
        return None
    if (root / "harness" / "harness.yaml").is_file():
        report["harness_heals_ingested"] = _ingest_heal_receipts(root, feature)
        return None
    if stage.required:
        _assembly_stage_failure(
            stage,
            report,
            activity,
            "harness_not_declared",
            "HARNESS_REQUIRED_EVIDENCE_MISSING",
        )
        return "halt"
    return _skip_stage(
        stage, report, activity, "harness_not_declared", "HSF_HARNESS_NOT_APPLICABLE"
    )


def _assembly_evidence_action(
    root: Path,
    dry_run: bool,
    stage: _AssemblyStage,
    report: dict,
    activity: LiveActivity,
) -> str | None:
    """Run SpecLine evidence only when the acceptance contract is declared (or a release contract needs it)."""
    if dry_run or (stage.module, stage.name) != ("specline", "evidence"):
        return None
    if (root / ".factory" / "workflow-audit-contract.json").is_file():
        return None
    if stage.required:
        _assembly_stage_failure(
            stage,
            report,
            activity,
            "acceptance_contract_missing",
            "ACCEPTANCE_EVIDENCE_REQUIRED_MISSING",
        )
        return "halt"
    return _skip_stage(
        stage,
        report,
        activity,
        "acceptance_evidence_not_declared",
        "SPECLINE_EVIDENCE_NOT_APPLICABLE",
    )


def _assembly_dry_run(
    stage: _AssemblyStage, report: dict, activity: LiveActivity
) -> None:
    """Show an unexecuted command without creating a success receipt."""
    report["stages"].append(
        {
            "module": stage.module,
            "stage": stage.name,
            "status": "would-run",
            "cmd": f"{stage.cli} {' '.join(stage.args)}",
            "argv": [stage.cli, *stage.args],
        }
    )
    activity.stage_finished(stage.module, stage.name, "would-run")


def _assembly_stage_outputs(
    root: Path, feature: str, output: str, ship_result: dict | None
) -> dict[str, Any]:
    """Attach an intent trace only when Forge ship supplied explicit proof."""
    outputs: dict[str, Any] = {"log_tail": output[-2000:]}
    if ship_result is not None:
        intent_trace = _forge_intent_trace(root, feature, ship_result)
        if intent_trace is not None:
            outputs["intent_trace"] = intent_trace
            if intent_trace["intent_traceable"]:
                outputs["intent_evidence"] = ship_result.get("intent_evidence")
    return outputs


def _stage_sources_current(root, sources):
    return isinstance(sources, dict) and all(
        _source_binding(root, binding["path"]) == binding
        for binding in sources.values()
    )


def _bind_stage_source_inputs(root, feature, stage, report, receipt):
    try:
        inputs = _stage_source_inputs(
            root, feature, stage.stage_id, report.get("decision_source_paths")
        )
    except (OSError, ValueError, TypeError) as error:
        receipt.inputs["source_inputs_error"] = str(error)[:240]
        return
    if inputs:
        if "intake" in inputs and inputs["intake"]["sha256"] != receipt.inputs.get(
            "prestige_intake_sha256"
        ):
            receipt.inputs["source_inputs_error"] = (
                "Prestige intake changed before dispatch"
            )
        receipt.inputs["source_inputs"] = inputs


def _prestige_states_evidence(stdout: object, source: str) -> dict[str, Any] | None:
    if not isinstance(stdout, bytes) or len(stdout) > MAX_RECEIPT_BYTES:
        return None
    try:
        result = json.loads(stdout)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(result, dict) or result.get("filename") != Path(source).name:
        return None
    score, findings = result.get("score"), result.get("findings")
    if (
        type(score) is not int
        or not 0 <= score <= 100
        or result.get("threshold") != 90
        or result.get("passed") is not (score >= 90)
        or not isinstance(findings, list)
        or result.get("findings_count") != len(findings)
    ):
        return None
    return {
        "path": source,
        "score": score,
        "threshold": 90,
        "passed": result["passed"],
        "findings_count": len(findings),
        "findings": [
            {key: finding[key][:500] for key in ("rule", "message", "evidence")}
            for finding in findings[:8]
            if isinstance(finding, dict)
            and all(
                isinstance(finding.get(key), str)
                for key in ("rule", "message", "evidence")
            )
        ],
    }


def _record_prestige_states(result, stage, ok, action, report):
    evidence = _prestige_states_evidence(result.get("stdout"), stage.args[1])
    if evidence is None or evidence["passed"] != ok:
        action.update(
            state="INCOMPLETE",
            reason="Prestige states verdict is unavailable or inconsistent",
        )
        report["next_command"] = "prestige states --help"
        return False, {
            "design_states": {"path": stage.args[1], "status": "unavailable"}
        }
    if not ok:
        report["next_command"] = f"{stage.cli} {' '.join(stage.args)}"
    evidence["summary"] = (
        f"Prestige states {evidence['score']}/100 ({'PASS' if ok else 'BLOCKED'}), "
        f"{evidence['findings_count']} finding(s)"
    )
    if not ok:
        evidence["remediation"] = (
            f"Run `prestige fix {stage.args[1]}` and rerun states check."
        )
    return ok, {"design_states": evidence}


def _prestige_source_challenge(root, receipt):
    """Verify at least one design mutant against the same bounded markup input."""
    try:
        from prestige_design.challenge import challenge_html

        ui = receipt.inputs["source_inputs"]["ui"]
        path = root / ui["path"]
        with path.open("rb") as stream:
            source = stream.read(MAX_RECEIPT_BYTES + 1)
        if len(source) > MAX_RECEIPT_BYTES:
            return None
        if hashlib.sha256(source).hexdigest() != ui["sha256"]:
            return None
        return challenge_html(source.decode("utf-8"))
    except (ImportError, OSError, ValueError, KeyError):
        return None


def _record_prestige_challenge(root, receipt, action):
    challenge = _prestige_source_challenge(root, receipt)
    killed = challenge.get("mutants_killed") if challenge else None
    summary = (
        f"Prestige source challenge: {killed or 0}/{challenge.get('mutants_total', 0)} mutants killed"
        if challenge
        else "Prestige source challenge unavailable"
    )
    challenge = {**challenge, "summary": summary} if challenge else None
    if (
        not challenge
        or challenge.get("passed") is not True
        or type(killed) is not int
        or killed < 1
        or type(challenge.get("mutants_total")) is not int
        or challenge.get("mutants_total") != killed
    ):
        action.update(
            state="INCOMPLETE", reason="Prestige did not catch a planted design failure"
        )
        challenge_out = {
            **(challenge or {"summary": summary}),
            "remediation": "Run `prestige review --strict <html-file>` to inspect surviving mutants.",
        }
        return False, {"design_challenge": challenge_out}
    return _record_prestige_tokens(
        root, receipt, action, {"design_challenge": challenge}
    )


def _record_prestige_tokens(root, receipt, action, evidence):
    sources = receipt.inputs.get("source_inputs", {})
    if "tokens" not in sources:
        return True, evidence
    from .full_stack_ux_harness import _visual_prestige, _visual_prestige_findings

    design = {"html": sources["ui"], "contract": sources["tokens"], "css": []}
    try:
        observed = _visual_prestige(root, design)
        passed = not _visual_prestige_findings(observed, design)
    except (ImportError, OSError, ValueError, KeyError):
        observed = None
        passed = False
    if not passed:
        action.update(
            state="INCOMPLETE",
            reason="Prestige tokens or token deletion mutations failed",
        )
    tokens_out = (
        {
            **observed,
            "summary": "Prestige token contract passed"
            if passed
            else "Prestige token contract failed; run `prestige tokens lint --design DESIGN.md <file>`",
        }
        if isinstance(observed, dict)
        else {
            "status": "unavailable",
            "remediation": "Run `prestige tokens lint --design DESIGN.md <file>`",
        }
    )
    return passed, {**evidence, "design_tokens": tokens_out}


def _native_stage_evidence(
    root, feature, stage, receipt, result, ok, action, report, output
):
    """Require stage-specific evidence in addition to the subprocess exit."""
    if stage.stage_id == "prestige:states":
        return _record_prestige_states(
            result if isinstance(result, dict) else {}, stage, ok, action, report
        )
    if ok and stage.stage_id == "prestige:score":
        return _record_prestige_challenge(root, receipt, action)
    if ok and stage.stage_id == "forgeline:verify-tests":
        challenge = _forge_mutation_evidence(root, feature, output)
        if challenge is None:
            action.update(
                state="INCOMPLETE", reason="No verified planted failure was caught"
            )
            return False, {}
        return True, {"forge_challenge": challenge}
    return ok, {}


def _cli_action_id(
    run_id: str, stage: _AssemblyStage, attempt: int, release_binding: dict[str, str]
) -> str:
    command = json.dumps(
        {"cli": stage.cli, "args": stage.args}, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    identity = {
        "assembly_run_id": run_id,
        "stage_id": stage.stage_id,
        "attempt": attempt,
        "command_sha256": hashlib.sha256(command).hexdigest(),
        "release_binding_sha256": hashlib.sha256(
            json.dumps(release_binding, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
        ).hexdigest(),
    }
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _cli_action_result(result: object) -> tuple[bool, dict]:
    malformed = not isinstance(result, dict)
    if not isinstance(result, dict):
        result = {}
    stdout, stderr = result.get("stdout"), result.get("stderr")
    streams_valid = isinstance(stdout, bytes) and isinstance(stderr, bytes)
    exit_code, reason = result.get("exit_code"), result.get("reason")
    ok = (
        streams_valid
        and result.get("ok") is True
        and type(exit_code) is int
        and exit_code == 0
        and reason in (None, "")
        and result.get("cleanup_confirmed") is True
        and result.get("streams_closed") is True
    )
    return ok, {
        "state": "COMPLETED" if ok else "INCOMPLETE",
        "exit_code": exit_code if type(exit_code) is int else None,
        "reason": reason[:200]
        if isinstance(reason, str)
        else "malformed runner result"
        if malformed or reason is not None
        else None,
        "cleanup_confirmed": result.get("cleanup_confirmed") is True,
        "streams_closed": result.get("streams_closed") is True,
        "stdout_bytes": len(stdout) if streams_valid else None,
        "stdout_sha256": hashlib.sha256(stdout).hexdigest() if streams_valid else None,
        "stderr_bytes": len(stderr) if streams_valid else None,
        "stderr_sha256": hashlib.sha256(stderr).hexdigest() if streams_valid else None,
    }


def _record_stage_evidence(
    root, feature, stage, receipt, result, report, meterlog, run_id, wall_ms
):
    """Bind the same CLI evidence to the stage receipt and its separate usage observation."""
    if manual_gate_phase(stage.module, stage.args) is not None:
        evidence = result.get("approval_verification")
        ok = evidence is not None
        action_result = {
            "state": "COMPLETED" if ok else "INCOMPLETE",
            "execution_kind": "read_only_approval_verification",
            "command_dispatched": False,
            "reason": None if ok else "Current approval unavailable",
        }
        stage_evidence = {"approval_verification": evidence} if ok else {}
        out = ""
    else:
        ok, action_result = _cli_action_result(result)
        out = result.get("output", "") if isinstance(result, dict) else ""
        if not isinstance(out, str):
            out = ""
        ok, stage_evidence = _native_stage_evidence(
            root, feature, stage, receipt, result, ok, action_result, report, out
        )
    ok = _verify_stage_source_binding(root, receipt, out, action_result, ok=ok)
    receipt.ok = ok
    attribution_block, reported_meter, ship_result = _stage_output_evidence(
        out, ship=stage.module == "forgeline" and stage.name == "ship"
    )
    receipt.outputs.update(_assembly_stage_outputs(root, feature, out, ship_result))
    receipt.outputs.update(stage_evidence)
    receipt.outputs["cli_action"].update(action_result)
    receipt.attribution = attribution_block
    module_meter = reported_meter if reported_meter is not None else Meter()
    usage_reported = reported_meter is not None
    stage_meter = Meter(
        wall_ms=wall_ms,
        model_calls=module_meter.model_calls,
        tokens_in=module_meter.tokens_in,
        tokens_out=module_meter.tokens_out,
    )
    meterlog.record(
        StageTiming(
            stage.module,
            stage.name,
            wall_ms,
            module_meter.model_calls,
            module_meter.tokens_in,
            module_meter.tokens_out,
            ok,
            usage_reported=usage_reported,
            token_quality="exact" if usage_reported else "unknown",
            feature=feature,
            run_id=run_id,
        )
    )
    receipt.meter = stage_meter
    return ok, attribution_block, stage_evidence, reported_meter


def _execute_assembly_stage(
    root: Path,
    feature: str,
    stage: _AssemblyStage,
    meterlog: MeterLog,
    run_id: str,
    release_binding: dict[str, str],
    report: dict,
    activity: LiveActivity,
) -> bool:
    """Execute one present stage and record its timing, meter, and receipt."""
    attempt = 1 + sum(
        row.get("module") == stage.module and row.get("stage") == stage.name
        for row in report["stages"]
    )
    action_id = _cli_action_id(run_id, stage, attempt, release_binding)
    from .verification import _assembly_intent, _assembly_outcome, _sequence_error

    sequence = _assembly_intent(root, feature, run_id, stage.stage_id, report)
    if sequence is None:
        return False
    receipt = Receipt(
        module=stage.module,
        stage=stage.name,
        feature=feature,
        ok=False,
        run_id=action_id,
        inputs={**release_binding, **sequence},
        outputs={
            "assembly_run_id": run_id,
            "cli_action": {
                "schema": "factory.assembly-cli-action.v1",
                "state": "ENROLLED",
                "action_id": action_id,
                "assembly_run_id": run_id,
                "stage_id": stage.stage_id,
                "attempt": attempt,
                "command_sha256": hashlib.sha256(
                    json.dumps(
                        {"cli": stage.cli, "args": stage.args},
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest(),
            },
        },
    )
    _bind_stage_source_inputs(root, feature, stage, report, receipt)
    try:
        receipt.write(root)
    except (OSError, ValueError) as error:
        _sequence_error(report, stage.stage_id, error)
        return False
    activity.stage_started(stage.module, stage.name)
    with stopwatch() as sw:
        try:
            phase = manual_gate_phase(stage.module, stage.args)
            if phase is not None:
                result = {
                    "approval_verification": verify_manual_gate(root, feature, phase)
                }
            else:
                result = run_cli_detailed(
                    cli_command(stage.cli),
                    stage.args,
                    root,
                    heartbeat=activity.heartbeat,
                )
        except Exception as exc:
            result = {
                "ok": False,
                "output": "",
                "stdout": b"",
                "stderr": b"",
                "exit_code": None,
                "cleanup_confirmed": False,
                "streams_closed": False,
                "reason": f"runner exception: {type(exc).__name__}",
            }
    ok, attribution_block, stage_evidence, reported_meter = _record_stage_evidence(
        root, feature, stage, receipt, result, report, meterlog, run_id, sw.wall_ms
    )
    try:
        receipt_path = receipt.write(root)
    except (OSError, ValueError) as error:
        _sequence_error(report, stage.stage_id, error)
        return False
    outcome = _assembly_outcome(root, feature, run_id, sequence, receipt_path, report)
    ok = outcome is not None and ok
    status = "ok" if ok else "failed"
    receipt_fields = _assembly_receipt_fields(root, receipt, receipt_path)
    report["stages"].append(
        {
            "module": stage.module,
            "stage": stage.name,
            "status": status,
            "wall_ms": sw.wall_ms,
            "attribution": attribution_block,
            **stage_evidence,
            **receipt_fields,
        }
    )
    activity.stage_finished(
        stage.module,
        stage.name,
        status,
        wall_ms=sw.wall_ms,
        outcome=outcome,
        meter=reported_meter,
    )
    if not ok:
        report["halted_at"] = stage.stage_id
    return ok


def _assembly_receipt_fields(root, receipt, path):
    fields = {"receipt": path.relative_to(root).as_posix()}
    if "intent_trace" in receipt.outputs:
        fields["intent_receipt"] = path.relative_to(root).as_posix()
    return fields


def _verify_stage_source_binding(root, receipt, output, action, *, ok):
    if not ok:
        return False
    if not _assembly_sources_unchanged(root, receipt):
        reason = "Stage source inputs changed during execution"
    elif not _hsf_compile_matches(root, receipt, output):
        reason = "HSF compiled a different decision export or golden set"
    else:
        return True
    action.update(state="INCOMPLETE", reason=reason)
    return False


def _assembly_sources_unchanged(root, receipt):
    try:
        return "source_inputs_error" not in receipt.inputs and _stage_sources_current(
            root, receipt.inputs.get("source_inputs", {})
        )
    except (OSError, ValueError, TypeError, KeyError):
        return False


def _hsf_compile_matches(root, receipt, output):
    """Check the compile's actual handoff against the pre-dispatch export."""
    sources = receipt.inputs.get("source_inputs", {})
    if receipt.module != "hsf" or receipt.stage != "compile" or "spec" not in sources:
        return True
    result = next(
        (item for item in _output_objects(output) if item.get("state") == "compiled"),
        {},
    )
    try:
        return (
            (result.get("compile") or {}).get("shipped") is True
            and result["hsf_spec_sha256"] == sources["decision"]["sha256"]
            and _source_binding(root, result["hsf_spec"]) == sources["decision"]
            and _source_binding(root, result["goldens"]) == sources["goldens"]
        )
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return False


def _intake_halts(root, feature, dry_run, stage, report, release_binding, activity):
    if (
        not dry_run
        and stage.module == "prestige"
        and _assembly_prestige_intake_blocked(root, feature, report, release_binding)
    ):
        activity.stage_finished("prestige", "intake", "failed")
        return True
    return False


def _assembly_stage_halts(
    root: Path,
    feature: str,
    dry_run: bool,
    stage: _AssemblyStage,
    release_binding: dict[str, str],
    meterlog: MeterLog,
    run_id: str,
    report: dict,
    activity: LiveActivity,
) -> bool:
    """Apply stage gates in order; return whether the chain must stop."""
    if _assembly_scope_blocked(root, feature, stage, report, activity):
        return True
    availability = _assembly_availability_action(root, feature, stage, report, activity)
    if availability is not None:
        return availability == "halt"
    if _intake_halts(root, feature, dry_run, stage, report, release_binding, activity):
        return True
    if _assembly_forge_satisfied(root, feature, dry_run, stage, report, activity):
        return False
    if _assembly_forge_architect(
        root, feature, dry_run, stage, release_binding, report, activity
    ):
        return True
    if _assembly_forge_review(root, feature, dry_run, stage, report, activity):
        return True
    for action in (
        _assembly_hsf_action(root, feature, dry_run, stage, report, activity),
        _assembly_harness_action(root, feature, dry_run, stage, report, activity),
        _assembly_evidence_action(root, dry_run, stage, report, activity),
    ):
        if action is not None:
            return action == "halt"
    if dry_run:
        _assembly_dry_run(stage, report, activity)
        return False
    return (
        _manual_gate_pause(root, feature, stage, report, activity)
        or _assembly_ship_policy_blocked(root, feature, stage, report, activity)
        or not _execute_assembly_stage(
            root, feature, stage, meterlog, run_id, release_binding, report, activity
        )
    )


def _assembly_release_policy(
    root: Path,
    feature: str,
    release_contract_path: Path | None,
    release_contract_snapshot: dict[str, Any] | None,
    release_contract_sha256: str | None,
) -> tuple[Path | None, dict[str, Any] | None, str | None]:
    selected = release_contract_path
    if selected is None:
        default = root / ".factory" / "release-contracts" / f"{feature}.json"
        selected = default if default.exists() else None
    elif not selected.is_absolute():
        selected = root / selected
    if selected is not None:
        selected = Path(os.path.abspath(selected))
    if release_contract_snapshot is not None:
        snapshot = _validate_release_contract_value(
            root, feature, release_contract_snapshot
        )
        if not isinstance(release_contract_sha256, str) or not re.fullmatch(
            r"[0-9a-f]{64}", release_contract_sha256
        ):
            raise ValueError("continuation release contract binding is invalid")
        return selected, snapshot, release_contract_sha256
    if selected is None:
        return None, None, None
    try:
        snapshot, digest = _read_release_contract(root, feature, selected)
    except ValueError:
        if release_contract_path is not None:
            raise
        return selected, None, None
    return selected, snapshot, digest


def _persist_assembly_checkpoint(
    root: Path,
    feature: str,
    run_id: str,
    contract_path: Path | None,
    contract_snapshot: dict[str, Any] | None,
    contract_sha256: str | None,
    report: dict,
    dry_run: bool,
) -> None:
    if contract_path is not None and contract_snapshot is not None:
        _write_release_checkpoint(
            root,
            feature,
            run_id,
            contract_path,
            contract_snapshot,
            contract_sha256,
            report,
            dry_run=dry_run,
        )


def _prepare_assembly_sequence(root, feature, run_id, stages, report, *, default_chain):
    from .verification import (
        _assembly_scope_requirements,
        _begin_assembly_sequence,
        _save_assembly_pause,
    )

    scoped = _assembly_scope_requirements(root, feature)
    stages = [
        replace(stage, required=True) if stage.stage_id in scoped else stage
        for stage in stages
    ]
    if not _begin_assembly_sequence(root, feature, run_id, stages, report):
        return None
    if default_chain:
        _save_assembly_pause(root, feature, report, active=True)
    return stages


def _assembly_preflight_halts(
    root, feature, dry_run, installed, binding, report, activity
):
    return (
        not _assembly_agent_contract(root, report, activity)
        or _assembly_spec_bootstrap(
            root, feature, dry_run, installed, binding, report, activity
        )
        or _assembly_cdte_gate(root, feature, dry_run, report, activity)
    )


def _run_stages(
    root,
    feature,
    stages,
    installed,
    dry_run,
    release_binding,
    meterlog,
    run_id,
    report,
    activity,
):
    """Revalidate approvals on resume before allowing dependent work."""
    completed = set((report.get("resumed_sequence") or {}).get("completed", ()))
    for stage in stages:
        if stage.stage_id in completed:
            if _manual_gate_pause(root, feature, stage, report, activity):
                break
            continue
        if (
            not dry_run
            and stage.module == "forgeline"
            and _generation_blocked(
                root, feature, stage, installed, report, release_binding
            )
        ):
            break
        if _assembly_stage_halts(
            root,
            feature,
            dry_run,
            stage,
            release_binding,
            meterlog,
            run_id,
            report,
            activity,
        ):
            break


def _run_assembly_pipeline(
    root: Path,
    feature: str,
    chain: list,
    dry_run: bool,
    installed: dict[str, ModuleStatus],
    selected_contract_path: Path | None,
    policy_snapshot: dict[str, Any] | None,
    release_binding: dict,
    meterlog: MeterLog | None,
    run_id: str,
    report: dict,
    activity: LiveActivity,
    policy_sha256: str | None,
) -> dict:
    def persist() -> None:
        _persist_assembly_checkpoint(
            root,
            feature,
            run_id,
            selected_contract_path,
            policy_snapshot,
            policy_sha256,
            report,
            dry_run,
        )
        if not dry_run and chain == DEFAULT_CHAIN:
            from .verification import _save_assembly_pause

            _save_assembly_pause(root, feature, report)

    stages = [
        _plan_assembly_stage(
            root,
            feature,
            module,
            args,
            installed,
            selected_contract_path,
            policy_snapshot,
        )
        for module, args in chain
    ]
    if not dry_run:
        stages = _prepare_assembly_sequence(
            root, feature, run_id, stages, report, default_chain=chain == DEFAULT_CHAIN
        )
        if stages is None:
            _finish_activity(report, activity)
            persist()
            return report

    if _assembly_preflight_halts(
        root, feature, dry_run, installed, release_binding, report, activity
    ):
        persist()
        return report
    _run_stages(
        root,
        feature,
        stages,
        installed,
        dry_run,
        release_binding,
        meterlog,
        run_id,
        report,
        activity,
    )
    report["rollup"] = rollup_attributions(report["stages"])
    _finish_activity(report, activity)
    persist()
    return report


def _assemble_unlocked(
    root: Path,
    feature: str,
    chain=None,
    dry_run: bool = False,
    release_contract_path: Path | None = None,
    release_contract_snapshot: dict[str, Any] | None = None,
    release_contract_sha256: str | None = None,
    _checkpoint_parent_revision: int | None = None,
    _resumed_sequence: dict | None = None,
    _replaces_failed_run: str | None = None,
) -> dict:
    """Run the assembly line for a feature. Returns a per-stage report.
    Missing modules are skipped with a clear note (Lego stud left open)."""
    root = Path(root).resolve()
    selected_contract_path, policy_snapshot, policy_sha256 = _assembly_release_policy(
        root,
        feature,
        release_contract_path,
        release_contract_snapshot,
        release_contract_sha256,
    )
    if not dry_run:
        ensure_layout(root)
    chain = chain or DEFAULT_CHAIN
    installed = {m.name: m for m in detect()}
    meterlog = None if dry_run else MeterLog(root)
    run_id = _resumed_sequence["run_id"] if _resumed_sequence else uuid.uuid4().hex
    report = {
        "feature": feature,
        "root": str(root),
        "run_id": run_id,
        "stages": [],
        "dry_run": dry_run,
    }
    if _checkpoint_parent_revision is not None:
        report["checkpoint_parent_revision"] = _checkpoint_parent_revision
    if _replaces_failed_run:
        report["replaces_failed_run"] = _replaces_failed_run
    if _resumed_sequence:
        report["resumed_sequence"] = _resumed_sequence
    release_binding = _release_contract_binding(
        root, feature, selected_contract_path, policy_snapshot
    )
    activity = LiveActivity(root, run_id, feature, len(chain))
    if not dry_run:
        activity.start()

    return _run_assembly_pipeline(
        root,
        feature,
        chain,
        dry_run,
        installed,
        selected_contract_path,
        policy_snapshot,
        release_binding,
        meterlog,
        run_id,
        report,
        activity,
        policy_sha256,
    )


def _assemble_dry_run(
    workspace: Path,
    feature: str,
    chain,
    release_contract_path: Path | None,
) -> dict:
    _release_checkpoint_records(workspace, feature)
    resolved_path, snapshot, digest = resolve_continuation_release_contract(
        workspace, feature, release_contract_path
    )
    report = _assemble_unlocked(
        workspace,
        feature,
        chain=chain,
        dry_run=True,
        release_contract_path=resolved_path,
        release_contract_snapshot=snapshot,
        release_contract_sha256=digest,
    )
    if release_contract_path is not None:
        report["release_contract_path"] = str(Path(release_contract_path))
    report["first_run"] = dry_run_first_run(workspace, feature, report["stages"])
    return report


_FIRST_RUN_INPUT_SUFFIXES = (".md", ".yaml", ".yml", ".ui", ".json")


def _first_run_input_paths(row: dict[str, Any]):
    argv = row.get("argv")
    if argv is None:
        # Older dry-run reports carried only the display command.
        argv = str(row.get("cmd", "")).split()
    return (path for path in argv[1:] if path.endswith(_FIRST_RUN_INPUT_SUFFIXES))


def dry_run_first_run(workspace: Path, feature: str, stages: list) -> dict[str, Any]:
    """Summarise a dry run for a first-time user: missing bricks, missing inputs, one next step."""
    missing_bricks = sorted(
        {
            row["module"]
            for row in stages
            if row.get("status") == "skipped"
            and str(row.get("reason", "")).endswith("not installed")
        }
    )
    workspace = Path(workspace)
    inputs = dict.fromkeys(
        (row["module"], path) for row in stages for path in _first_run_input_paths(row)
    )
    missing_inputs = [
        {"brick": brick, "path": path}
        for brick, path in inputs
        if not (workspace / path).exists()
    ]
    if missing_bricks:
        from . import __version__
        from .protocol import package_version

        pin = package_version("factoryline-code-factory") or __version__
        extra = f"factoryline-code-factory[factory]=={pin}"  # same pin as doctor
        step = f'python -m pip install "{extra}" && factory doctor'
    elif missing_inputs:
        step = f"create {missing_inputs[0]['path']} for {missing_inputs[0]['brick']}"
    else:
        step = f"factory assemble {feature}"
    return {
        "bricks_missing": missing_bricks,
        "inputs_missing": missing_inputs,
        "next": step,
        **_mobile_ship_hint(workspace),
        "authority": "dry run only; nothing was executed",
    }


def _mobile_ship_hint(workspace: Path) -> dict[str, str]:
    """Show the AppForge prerequisite from the first Assembly plan."""
    from .release_contract import _missing_mobile_stage_issue

    if _missing_mobile_stage_issue(workspace, set()) is None:
        return {}
    return {"before_ship": "factory appforge next --root ."}


def _mission_guidance(name, build):
    """Use fixed local labels. Never relay executable instructions from a stage."""
    if build.get("reason") == "feature":
        return f"Choose a checkpoint-compatible name for {name} using up to 80 letters, digits, hyphens or underscores."
    if build.get("reason") == "spec":
        return f"Review and validate the current SpecLine intent for {name} before retrying."
    if build["status"] == "halted":
        return f"Assembly halted for {name}. Inspect the failed gate and sequence receipts before retrying."
    from .continuation import _next_action

    label = (
        "Ask the architecture owner to review and decide whether to approve"
        if build["paused_at"] == "architecture_approval"
        else _next_action(build["paused_at"], name)["label"]
    )
    return (
        f"Human review required for {name}. {label}. "
        "After the checkpoint is resolved, rerun the same reviewed factory check "
        "on a clean revision to recheck all gates."
    )


def _save_failed_policy(root, feature, path, digest):
    """Preserve only the failed local policy. Never copy external policy files."""
    local = root.resolve() / ".factory" / "release-contracts" / f"{feature}.json"
    if (
        path != local
        or path.resolve() != local
        or not re.fullmatch("[a-f0-9]{64}", digest)
    ):
        return
    _, raw = _bounded_json(path)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("release contract changed during checkpoint")
    target = local.with_name(f"failed-{digest}.json")
    try:
        fd = os.open(
            target,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
            0o600,
        )
    except FileExistsError:
        if target.resolve() != target or _bounded_json(target)[1] != raw:
            raise ValueError("failed policy archive changed") from None
    else:
        with os.fdopen(fd, "wb") as archive:
            archive.write(raw)


def _automatic_restart(root, feature):
    """Only an authorized mission with a changed local contract may restart."""
    from .runtime_audit_policy import recovery_enabled

    old = _load_release_checkpoint(root, feature)
    if not old or not old.get("_failed_stage") or not recovery_enabled(root):
        return None
    if old["_failed_stage"] not in old["required_stages"]:
        return None
    digest = old["policy_sha256"]
    directory = Path(".factory/release-contracts")
    path = root / directory / f"{feature}.json"
    if not re.fullmatch("[a-f0-9]{64}", digest) or path.resolve() != path:
        return None
    archive = directory / f"failed-{digest}.json"
    if not (root / archive).is_file() or not path.is_file():
        return None
    if hashlib.sha256(_bounded_json(path)[1]).hexdigest() == digest:
        return None
    return archive


def _mission_restart(root, feature, archive):
    """Automatic and explicit retries share the same strict restart verifier."""
    if archive is None:
        archive = _automatic_restart(root, feature)
    if archive is None:
        return {}
    path = Path(archive)
    if path.parts[:1] != (".factory",) or ".." in path.parts or path.suffix != ".json":
        raise ValueError("Use a local archived release contract in .factory.")
    resolved = (root / path).resolve(strict=True)
    if resolved != root.resolve() / path or not resolved.is_file():
        raise ValueError("Archive must be a regular file without linked components.")
    return dict(
        restart_failed=resolved,
        release_contract_path=root
        / ".factory"
        / "release-contracts"
        / f"{feature}.json",
    )


def _restart_policy(workspace, feature, requested, archive, records):
    from .release_candidate import source_snapshot

    old = max(records, key=lambda row: row["revision"], default={})
    if old.get("state") != "waiting_for_human" or not requested:
        raise ValueError(
            "restart requires a halted checkpoint and explicit replacement"
        )
    try:
        prior, raw = _bounded_json(workspace / archive)
    except (OSError, ValueError) as exc:
        raise ValueError("archived policy unavailable") from exc
    if hashlib.sha256(raw).hexdigest() != old["policy_sha256"]:
        raise ValueError("archived policy does not match the failed run")
    path, policy, digest = _resolve_requested_release_contract(
        workspace, feature, requested
    )
    source = source_snapshot(workspace)
    if (
        not source.get("ok")
        or (policy.get("candidate") or {}).get("source_commit") != source["commit"]
    ):
        raise ValueError("restart requires the current source commit")
    mutable = {"candidate", "oracle_contract_sha256", "policy_digest"}
    if prior.keys() - mutable != policy.keys() - mutable or any(
        policy.get(k) != v for k, v in prior.items() if k not in mutable
    ):
        raise ValueError("restart cannot change release requirements")
    replacement = {
        **policy,
        "policy_path": _release_contract_path_ref(workspace, path),
        "replaces_failed_run": old["run_id"],
    }
    if not _fresh_sequence(old, replacement):
        raise ValueError(
            "restart requires a failed required stage, never a human pause"
        )
    return path, policy, digest, old["run_id"]


def _assemble_locked_state(
    workspace: Path,
    feature: str,
    chain,
    release_contract_path: Path | None,
    release_contract_snapshot: dict[str, Any] | None,
    release_contract_sha256: str | None,
    restart_failed: Path | None = None,
) -> dict:
    records = _release_checkpoint_records(workspace, feature)
    replaced = None
    if restart_failed is not None:
        resolved_path, snapshot, digest, replaced = _restart_policy(
            workspace, feature, release_contract_path, restart_failed, records
        )
    else:
        resolved_path, snapshot, digest = resolve_continuation_release_contract(
            workspace, feature, release_contract_path
        )
    if release_contract_snapshot is not None and (
        snapshot != release_contract_snapshot or digest != release_contract_sha256
    ):
        raise ValueError("continuation release contract binding changed")
    if records != _release_checkpoint_records(workspace, feature):
        raise ValueError("continuation release checkpoint changed during resolution")
    from .verification import AssemblyResumeBlocked, _resume_assembly_sequence

    try:
        resume = (
            _resume_assembly_sequence(workspace, feature)
            if chain is None or chain == DEFAULT_CHAIN
            else None
        )
    except AssemblyResumeBlocked as blocked:
        return _assembly_resume_blocked(workspace, feature, blocked)
    if replaced and resume:
        raise ValueError("cannot restart over a paused sequence")
    report = _assemble_unlocked(
        workspace,
        feature,
        chain=chain,
        release_contract_path=resolved_path,
        release_contract_snapshot=snapshot,
        release_contract_sha256=digest,
        _checkpoint_parent_revision=len(records),
        _resumed_sequence=resume,
        _replaces_failed_run=replaced,
    )
    if release_contract_path is not None:
        report["release_contract_path"] = str(Path(release_contract_path))
    return report


def _assembly_resume_blocked(root: Path, feature: str, blocked) -> dict:
    return {
        "feature": feature,
        "root": str(root),
        "run_id": uuid.uuid4().hex,
        "sequence_run_id": blocked.run_id,
        "stages": [],
        "halted_at": "sequence:resume",
        "next_command": str(blocked),
        "next_argv": [
            "factory",
            "sequence",
            "quarantine",
            feature,
            blocked.run_id,
            "--root",
            str(root),
            "--reason",
            "Replace the paused run after inspecting its receipts",
        ],
    }


def _remove_assembly_lock(lock_path: Path, descriptor: int | None) -> None:
    if descriptor is not None:
        try:
            os.close(descriptor)
        except OSError:
            pass
    try:
        lock_path.unlink(missing_ok=True)
    except OSError:
        pass


def _assemble_with_lock(
    workspace: Path,
    feature: str,
    chain,
    release_contract_path: Path | None,
    release_contract_snapshot: dict[str, Any] | None,
    release_contract_sha256: str | None,
    restart_failed: Path | None = None,
) -> dict:
    lock_directory = workspace / ".factory"
    lock_directory.mkdir(parents=True, exist_ok=True)
    feature_digest = hashlib.sha256(feature.encode("utf-8")).hexdigest()
    lock_path = lock_directory / f"assembly-{feature_digest}.lock"
    try:
        descriptor: int | None = os.open(
            lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
    except FileExistsError as exc:
        raise ValueError(
            "release-contract assembly is already active for this feature"
        ) from exc
    try:
        os.write(descriptor, str(os.getpid()).encode("ascii"))
        os.close(descriptor)
        descriptor = None
        return _assemble_locked_state(
            workspace,
            feature,
            chain,
            release_contract_path,
            release_contract_snapshot,
            release_contract_sha256,
            restart_failed,
        )
    finally:
        _remove_assembly_lock(lock_path, descriptor)


def assemble(
    root: Path,
    feature: str,
    chain=None,
    dry_run: bool = False,
    release_contract_path: Path | None = None,
    release_contract_snapshot: dict[str, Any] | None = None,
    release_contract_sha256: str | None = None,
    restart_failed: Path | None = None,
) -> dict:
    """Serialize runs and resolve release policy state under the feature lock."""
    if restart_failed is not None and (
        dry_run or chain is not None or not release_contract_path
    ):
        raise ValueError(
            "restart requires an explicit release contract and full live chain"
        )
    workspace = Path(root).resolve()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", feature):
        if release_contract_path is not None or release_contract_snapshot is not None:
            raise ValueError("feature is invalid for a release-contract checkpoint")
        return _assemble_unlocked(workspace, feature, chain=chain, dry_run=dry_run)
    if dry_run:
        return _assemble_dry_run(workspace, feature, chain, release_contract_path)
    return _assemble_with_lock(
        workspace,
        feature,
        chain,
        release_contract_path,
        release_contract_snapshot,
        release_contract_sha256,
        restart_failed,
    )


def assemble_cli(
    root: Path | str,
    feature: str,
    dry_run: bool = False,
    release_contract_path: Path | str | None = None,
    restart_failed: Path | None = None,
) -> dict:
    """Convert CLI arguments into a structured, path-free assembly error."""
    from .continuation import assembly_outcome

    try:
        report = assemble(
            Path(root),
            feature,
            dry_run=dry_run,
            restart_failed=restart_failed,
            release_contract_path=Path(release_contract_path)
            if release_contract_path
            else None,
        )
        return {**report, **assembly_outcome(report, feature)}
    except ValueError as exc:
        return {
            "schema": "factory.release-contract.error.v1",
            "code": "RELEASE_CONTRACT_INPUT_INVALID",
            "message": str(exc),
        }


def _cdte_gate(root: Path, feature: str) -> dict[str, Any] | None:
    """Run the contradiction gate for a feature, if constraints were extracted.

    Returns None when no constraint file exists, so the gate is additive: an
    existing repository keeps working untouched until someone runs
    `factory cdte scan`.
    """
    constraints_path = root / "specs" / f"{feature}.nfr.json"
    if not constraints_path.is_file():
        return None

    from .cdte import CDTEError, record_scan

    try:
        payload = json.loads(constraints_path.read_text(encoding="utf-8"))
        constraints = payload["constraints"] if isinstance(payload, dict) else payload
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        return {
            "blocking": True,
            "summary": {"error": f"unreadable constraints: {exc}"},
            "stage": {
                "module": "factoryline",
                "stage": "cdte",
                "status": "blocked",
                "marker": "CDTE_INPUT_INVALID",
                "reason": f"unreadable constraints file: {exc}",
            },
        }

    run_id = re.sub(r"[^a-z0-9._-]", "-", feature.lower()) or "run"
    try:
        scan = record_scan(root, run_id, constraints, replace=True)
    except CDTEError as exc:
        return {
            "blocking": True,
            "summary": {"error": exc.code},
            "stage": {
                "module": "factoryline",
                "stage": "cdte",
                "status": "blocked",
                "marker": "CDTE_INPUT_INVALID",
                "reason": f"{exc.code}: {exc}",
            },
        }

    blocking = bool(scan["fail_closed"])
    summary = {
        "run_id": scan["run_id"],
        "conflicts": [
            {
                "conflict_id": c["conflict_id"],
                "pair_id": c["pair_id"],
                "severity": c["severity"],
            }
            for c in scan["conflicts"]
        ],
        "requires_hitl_escalation": scan["requires_hitl_escalation"],
        "receipt": scan["receipt"],
    }
    return {
        "blocking": blocking,
        "summary": summary,
        "stage": {
            "module": "factoryline",
            "stage": "cdte",
            "status": "blocked" if blocking else "ok",
            "marker": "FAIL_CLOSED_ENGAGED" if blocking else "NO_LETHAL_PAIR_MATCHED",
            "receipt": Path(scan["receipt"]).relative_to(root).as_posix(),
        },
    }


# Consolidated from factoryline/candidate_lineage.py
SCHEMA = "factory.candidate-lineage-input.v1"
RESULT_SCHEMA = "factory.candidate-lineage-verification.v1"
MAX_BYTES = 2 * 1024 * 1024
MAX_EVIDENCE = 8
_SHA = re.compile(r"^[0-9a-f]{64}$")
_KINDS = {"deep_audit", "graph_lineage"}
_AUTHORITY = {
    "execution": False,
    "checkpoint_mutation": False,
    "approval": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class CandidateLineageError(CodedError):
    """Stable, fail-closed continuity error."""


def _sha(value: object, field: str) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_SCHEMA", f"{field} must be a lowercase SHA-256 digest"
        )
    return value


def _text(value: object, field: str, maximum: int = 160) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_SCHEMA",
            f"{field} must be non-empty and at most {maximum} characters",
        )
    return value.strip()


def _path_from_path_value(root: Path, value: Path, field: str) -> Path:
    raw = value if value.is_absolute() else root / value
    if raw.is_symlink():
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_PATH", f"{field}.path must be a regular file"
        )
    resolved = raw.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_PATH", f"{field}.path escapes the workspace"
        ) from exc
    return resolved


def _path_from_text_value(root: Path, value: object, field: str) -> Path:
    relative = _text(value, f"{field}.path", 512).replace("\\", "/")
    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_PATH",
            f"{field}.path must stay inside the workspace",
        )
    raw = root / candidate
    if raw.is_symlink():
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_PATH", f"{field}.path must be a regular file"
        )
    return raw.resolve()


def _validate_resolved_path(root: Path, resolved: Path, field: str) -> tuple[Path, str]:
    try:
        normalized = resolved.relative_to(root).as_posix()
    except ValueError as exc:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_PATH", f"{field}.path escapes the workspace"
        ) from exc
    if not resolved.is_file() or resolved.is_symlink():
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_PATH", f"{field}.path must be a regular file"
        )
    try:
        if resolved.stat().st_size > MAX_BYTES:
            raise CandidateLineageError(
                "E_CANDIDATE_LINEAGE_BOUNDS", f"{field}.path exceeds the 2 MiB bound"
            )
    except OSError as exc:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_PATH", f"{field}.path is unreadable"
        ) from exc
    return resolved, normalized


def _path(root: Path, value: object, field: str) -> tuple[Path, str]:
    resolved = (
        _path_from_path_value(root, value, field)
        if isinstance(value, Path)
        else _path_from_text_value(root, value, field)
    )
    return _validate_resolved_path(root, resolved, field)


def _load_manifest(root: Path, source: Path) -> tuple[dict[str, Any], str]:
    path, relative = _path(root, source, "manifest")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_SCHEMA", "manifest must be UTF-8 JSON"
        ) from exc
    if not isinstance(value, dict):
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_SCHEMA", "manifest must be one JSON object"
        )
    return value, relative


def _oracle(root: Path, value: object) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"path", "contract_sha256"}:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_ORACLE",
            "oracle_contract must contain path and contract_sha256",
        )
    _, relative = _path(root, value["path"], "oracle_contract")
    expected = _sha(value["contract_sha256"], "oracle_contract.contract_sha256")
    checked = verify_oracle_contract(root, Path(relative))
    if (
        not checked.get("ok")
        or checked.get("contract", {}).get("contract_sha256") != expected
    ):
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_ORACLE",
            "oracle contract is invalid, stale, or not the declared digest",
        )
    return {"path": checked["path"], "contract_sha256": expected}


def _json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_EVIDENCE", "evidence must be readable UTF-8 JSON"
        ) from exc
    if not isinstance(value, dict):
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_EVIDENCE", "evidence must be a JSON object"
        )
    return value


def _evidence_identity(raw: object, index: int) -> tuple[str, str, dict[str, Any]]:
    if not isinstance(raw, dict) or set(raw) != {"id", "kind", "path", "sha256"}:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_SCHEMA",
            f"evidence[{index}] has unsupported or missing fields",
        )
    identifier = _text(raw["id"], f"evidence[{index}].id")
    kind = _text(raw["kind"], f"evidence[{index}].kind", 40)
    if kind not in _KINDS:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_SCHEMA", f"evidence[{index}].kind is unsupported"
        )
    return identifier, kind, raw


def _verified_evidence_file(
    root: Path, raw: dict[str, Any], index: int
) -> tuple[Path, str, str, dict[str, Any]]:
    path, relative = _path(root, raw["path"], f"evidence[{index}]")
    expected_file_sha = _sha(raw["sha256"], f"evidence[{index}].sha256")
    if _sha_file(path) != expected_file_sha:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_EVIDENCE",
            f"evidence[{index}] file digest is stale",
        )
    value = _json(path)
    return path, relative, expected_file_sha, value


def _verify_evidence_kind(
    root: Path,
    path: Path,
    kind: str,
    candidate: str,
    value: dict[str, Any],
    index: int,
) -> dict[str, Any]:
    if kind == "deep_audit":
        try:
            receipt, receipt_sha, _ = _read_receipt(root, path)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise CandidateLineageError(
                "E_CANDIDATE_LINEAGE_EVIDENCE",
                "deep-audit evidence is not self-hash valid",
            ) from exc
        if receipt.get(
            "schema"
        ) != "factory.deep-audit-receipt.v1" or receipt_sha != value.get(
            "receipt_sha256"
        ):
            raise CandidateLineageError(
                "E_CANDIDATE_LINEAGE_EVIDENCE",
                "deep-audit evidence has an invalid receipt seal",
            )
        return receipt
    if kind == "graph_lineage":
        checked = verify_graph_lineage(path, expected_candidate_sha256=candidate)
        if not checked["valid"]:
            raise CandidateLineageError(
                "E_CANDIDATE_LINEAGE_GRAPH", "; ".join(checked["errors"][:2])
            )
    return value


def _candidate_binding(value: dict[str, Any], candidate: str, index: int) -> str:
    declared = value.get("candidate_sha256")
    if not isinstance(declared, str) or not _SHA.fullmatch(declared):
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_UNBOUND",
            f"evidence[{index}] does not declare candidate_sha256",
        )
    if declared != candidate:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_MISMATCH",
            f"evidence[{index}] targets a different candidate",
        )
    return declared


def _evidence_row(
    root: Path, raw: object, candidate: str, index: int
) -> dict[str, str]:
    identifier, kind, evidence = _evidence_identity(raw, index)
    path, relative, expected_file_sha, value = _verified_evidence_file(
        root, evidence, index
    )
    value = _verify_evidence_kind(root, path, kind, candidate, value, index)
    declared = _candidate_binding(value, candidate, index)
    return {
        "id": identifier,
        "kind": kind,
        "path": relative,
        "sha256": expected_file_sha,
        "candidate_sha256": declared,
    }


def _evidence(root: Path, rows: object, candidate: str) -> list[dict[str, str]]:
    if not isinstance(rows, list) or not 2 <= len(rows) <= MAX_EVIDENCE:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_EVIDENCE", "evidence must contain 2 through 8 rows"
        )
    normalized: list[dict[str, str]] = []
    ids: set[str] = set()
    paths: set[str] = set()
    kinds: set[str] = set()
    for index, raw in enumerate(rows):
        item = _evidence_row(root, raw, candidate, index)
        if item["id"] in ids or item["path"] in paths:
            raise CandidateLineageError(
                "E_CANDIDATE_LINEAGE_SCHEMA",
                "evidence identifiers and paths must be unique",
            )
        ids.add(item["id"])
        paths.add(item["path"])
        kinds.add(item["kind"])
        normalized.append(item)
    if kinds != _KINDS:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_INCOMPLETE",
            "both deep_audit and graph_lineage evidence are required",
        )
    return sorted(normalized, key=lambda item: item["id"])


def verify_candidate_lineage(
    root: Path,
    manifest_path: Path,
    required_kinds: tuple[str, ...] = ("deep_audit", "graph_lineage"),
) -> dict[str, Any]:
    """Verify Oracle, deep-audit, and graph evidence share one candidate digest."""
    workspace = Path(root).resolve()
    try:
        manifest, manifest_relative = _load_manifest(workspace, manifest_path)
        if (
            set(manifest)
            != {
                "schema",
                "id",
                "candidate_sha256",
                "oracle_contract",
                "evidence",
                "authority",
            }
            or manifest.get("schema") != SCHEMA
        ):
            raise CandidateLineageError(
                "E_CANDIDATE_LINEAGE_SCHEMA", f"manifest must use exact {SCHEMA} fields"
            )
        identifier = _text(manifest["id"], "id")
        candidate = _sha(manifest["candidate_sha256"], "candidate_sha256")
        if tuple(required_kinds) != ("deep_audit", "graph_lineage"):
            raise CandidateLineageError(
                "E_CANDIDATE_LINEAGE_SCHEMA",
                "required_kinds is fixed to deep_audit and graph_lineage",
            )
        oracle = _oracle(workspace, manifest["oracle_contract"])
        evidence = _evidence(workspace, manifest["evidence"], candidate)
        if manifest["authority"] != "none":
            raise CandidateLineageError(
                "E_CANDIDATE_LINEAGE_AUTHORITY", "authority must remain none"
            )
        return {
            "schema": RESULT_SCHEMA,
            "marker": "CANDIDATE_LINEAGE_VERIFIED",
            "state": "VERIFIED",
            "id": identifier,
            "candidate_sha256": candidate,
            "oracle_contract": oracle,
            "evidence": evidence,
            "evidence_kinds": sorted({item["kind"] for item in evidence}),
            "manifest_path": manifest_relative,
            "authority": dict(_AUTHORITY),
            "release_approval": False,
            "claim_boundary": "Local candidate continuity only; it does not execute, authenticate external producers, repair, approve, publish, deploy, sign, or prove semantic correctness.",
        }
    except CandidateLineageError:
        raise
    except (OSError, TypeError, ValueError, KeyError) as exc:
        raise CandidateLineageError(
            "E_CANDIDATE_LINEAGE_EVIDENCE", "candidate lineage could not be verified"
        ) from exc
