"""A small, fail-closed first-lap control plane for Code Factory.

The first lap is intentionally boring and human-readable.  It turns the
existing Oracle, candidate-lineage, Gauntlet, and session-recorder primitives
into one activation boundary without executing an agent or granting release
authority.  The module records only bounded hashes and declared facts.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import ctypes
import io
import sys
import copy
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import tempfile
import tokenize
from typing import Any, Iterable
from . import canonical_json_bytes as _canonical
from . import canonical_or_bytes_sha as _sha
from . import compat_sha as _finding_sha
from . import file_sha256 as _file_sha
from . import CodedMessageError
from datetime import date
from datetime import timedelta
from itertools import islice
from urllib.parse import quote

try:
    import resource
except ImportError:  # Windows has no resource module.
    resource = None


SCHEMA = "factory.first-lap.v1"
RECEIPT_SCHEMA = "factory.first-lap.receipt.v1"
INCIDENT_SCHEMA = "factory.incident.v1"
PROMOTED_SCHEMA = "factory.incident-promotion.v1"
CALIBRATION_SCHEMA = "factory.verifier-calibration.v1"
HOLDOUT_SCHEMA = "factory.holdout-boundary.v1"
OBSERVED_SCHEMA = "factory.observed-first-lap.v1"
FAILURE_SCHEMA = "factory.failure-classification.v1"
ACTIVATION_SCHEMA = "factory.first-lap.activation.v1"

PHASES = (
    "intake",
    "candidate_binding",
    "validation",
    "failure_handling",
    "cleanup",
    "handoff",
)
FAILURE_CLASSES = (
    "definitive_product_failure",
    "transient_provider_failure",
    "unverifiable_candidate_identity",
    "stale_evidence",
    "environment_setup_failure",
)
RETRYABLE = frozenset({"transient_provider_failure"})
_MAX_TEXT = 2048
_MAX_ITEMS = 64


def _is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdefABCDEF" for char in value)
    )


def _is_iso8601(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


class FirstLapError(CodedMessageError):
    """Stable, machine-readable fail-closed first-lap error."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _text(value: object, field: str, maximum: int = _MAX_TEXT) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum:
        raise FirstLapError(
            "E_FIRST_LAP_FIELD", f"{field} must be non-empty and bounded"
        )
    return value.strip()


def _relative(root: Path, value: object, field: str) -> str:
    raw = _text(value, field, 512).replace("\\", "/")
    candidate = Path(raw)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise FirstLapError(
            "E_FIRST_LAP_PATH", f"{field} must stay inside the workspace"
        )
    resolved = (root / candidate).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise FirstLapError(
            "E_FIRST_LAP_PATH", f"{field} escapes the workspace"
        ) from exc
    return candidate.as_posix()


def _atomic_text(path: Path, content: str, *, overwrite: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        return
    fd, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            if not content.endswith("\n"):
                handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _atomic_json(
    path: Path, payload: dict[str, Any], *, overwrite: bool = False
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        raise FirstLapError("E_FIRST_LAP_IMMUTABLE", f"receipt already exists: {path}")
    data = _canonical(payload) + b"\n"
    fd, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise FirstLapError(
            "E_FIRST_LAP_INPUT", f"cannot read JSON input: {path}"
        ) from exc
    if not isinstance(value, dict):
        raise FirstLapError("E_FIRST_LAP_INPUT", "JSON input must be one object")
    return value


def _hash_paths(root: Path, paths: Iterable[Path]) -> list[dict[str, Any]]:
    result = []
    for path in paths:
        if not path.is_file():
            raise FirstLapError(
                "E_FIRST_LAP_ARTIFACT", f"missing generated artifact: {path}"
            )
        result.append(
            {
                "path": path.relative_to(root).as_posix(),
                "sha256": _file_sha(path),
                "bytes": path.stat().st_size,
            }
        )
    return result


def initialize_first_lap(
    root: Path,
    *,
    mission: str = "Deliver the requested outcome without violating the forbidden outcomes.",
    journeys: Iterable[str] | None = None,
    holdouts: Iterable[str] | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Create the three plain-language first-lap files and a local receipt."""
    workspace = Path(root).resolve()
    if not workspace.is_dir():
        raise FirstLapError("E_FIRST_LAP_ROOT", "root must be an existing directory")
    journey_values = [
        _text(item, "journey", 512)
        for item in (
            journeys
            or (
                "The declared happy path completes with the expected result.",
                "A forbidden authorization or tenant access attempt is rejected without data leakage.",
                "A transient failure retries within policy and resumes from the last durable checkpoint.",
                "A migration or compatibility change preserves data and supported consumers.",
            )
        )
    ]
    holdout_values = [
        _text(item, "holdout", 512)
        for item in (
            holdouts
            or (
                "A declared negative case must fail closed and leave no partial state.",
            )
        )
    ]
    if not 1 <= len(journey_values) <= 5 or not 1 <= len(holdout_values) <= _MAX_ITEMS:
        raise FirstLapError(
            "E_FIRST_LAP_BOUNDS", "first lap requires 1-5 journeys and 1-64 holdouts"
        )
    mission_text = (
        "# Mission\n\n## Intended outcomes\n\n"
        + mission.strip()
        + "\n\n## Forbidden outcomes\n\n- Scope expands beyond the approved intent.\n- A failed or stale proof is presented as a release approval.\n- An agent changes gates, exceptions, or the intent contract.\n\n## Human release authority\n\nThe first lap prepares evidence only; a human retains merge, publication, deployment, and signing authority.\n"
    )
    e2e_text = (
        "# End-to-End Journeys\n\nObservable journeys used to calibrate and review the factory:\n\n"
        + "\n".join(f"- [ ] {item}" for item in journey_values)
        + "\n\nEach journey must name its expected result, forbidden result, and evidence producer before activation.\n"
    )
    # Keep the builder-facing manifest intentionally free of scenario content.
    # The real negative cases live in a sibling verifier store outside the
    # workspace; reading them from the builder root is therefore contamination.
    external_store = workspace.parent / f".{workspace.name}.factory-holdouts"
    external_store.mkdir(parents=True, exist_ok=True)
    external_scenarios = (
        "# Verifier holdout scenarios\n\n"
        + "\n".join(f"- {item}" for item in holdout_values)
        + "\n"
    )
    external_scenario_path = external_store / "scenarios.md"
    _atomic_text(external_scenario_path, external_scenarios, overwrite=overwrite)
    external_scenario_sha = _file_sha(external_scenario_path)
    holdout_text = (
        "# Holdout Scenarios (verifier-only)\n\n"
        "This is a builder-safe manifest. The independent negative scenarios are stored outside the workspace and are never exposed to the implementing agent.\n\n"
        f"- scenario_count: {len(holdout_values)}\n"
        f"- external_store_sha256: `{external_scenario_sha}`\n"
        "- isolation: external\n\n"
        "The verifier records access attempts; any builder access contaminates the run and blocks activation.\n"
    )
    mission_path = workspace / "MISSION.md"
    e2e_path = workspace / "END-TO-END.md"
    holdout_path = workspace / ".factory" / "holdouts" / "HOLDOUT.md"
    _atomic_text(mission_path, mission_text, overwrite=overwrite)
    _atomic_text(e2e_path, e2e_text, overwrite=overwrite)
    _atomic_text(holdout_path, holdout_text, overwrite=overwrite)
    root_holdout_path = workspace / "HOLDOUT.md"
    _atomic_text(root_holdout_path, holdout_text, overwrite=overwrite)
    ledger = workspace / ".factory" / "incidents" / "ledger.jsonl"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.touch(exist_ok=True)
    artifacts = _hash_paths(
        workspace, (mission_path, e2e_path, root_holdout_path, holdout_path)
    )
    core = {
        "schema": SCHEMA,
        "marker": "FIRST_LAP_FILES_READY",
        "mission": mission.strip(),
        "journey_count": len(journey_values),
        "holdout_count": len(holdout_values),
        "holdout_isolation": {
            "mode": "external",
            "store": str(external_scenario_path),
            "sha256": external_scenario_sha,
        },
        "artifacts": artifacts,
        "incident_ledger": {
            "path": ledger.relative_to(workspace).as_posix(),
            "sha256": _file_sha(ledger),
        },
        "authority": {
            "agent_execution": False,
            "release": False,
            "merge": False,
            "publication": False,
            "deployment": False,
            "signing": False,
        },
        "claim_boundary": "Onboarding files and verifier boundary metadata only; no code correctness, store approval, or production-readiness claim.",
    }
    receipt = {**core, "receipt_sha256": _sha(core), "generated_at": _now()}
    receipt_path = workspace / ".factory" / "first-lap" / "init.json"
    _atomic_json(receipt_path, receipt, overwrite=overwrite)
    return {
        **receipt,
        "paths": {
            "mission": "MISSION.md",
            "journeys": "END-TO-END.md",
            "holdout_manifest": "HOLDOUT.md",
            "holdouts": ".factory/holdouts/HOLDOUT.md",
            "receipt": receipt_path.relative_to(workspace).as_posix(),
        },
    }


def _uninitialized_status(required: tuple[str, ...]) -> dict[str, Any]:
    return {
        "schema": RECEIPT_SCHEMA,
        "marker": "FIRST_LAP_NOT_INITIALIZED",
        "state": "NOT_INITIALIZED",
        "required_paths": list(required),
        "next_actions": [
            "factory first-lap init --root .",
            "factory first-lap calibrate <cases.json> --root .",
        ],
        "authority": {
            "execution": False,
            "release": False,
            "merge": False,
            "publication": False,
            "deployment": False,
            "signing": False,
        },
        "claim_boundary": "No First Lap contract was found; no code, test, holdout, provider, or release claim is made.",
    }


def _blocked_status(exc: FirstLapError) -> dict[str, Any]:
    return {
        "schema": RECEIPT_SCHEMA,
        "marker": "FIRST_LAP_STATUS_BLOCKED",
        "state": "BLOCKED",
        "code": exc.code,
        "message": str(exc),
        "authority": "none",
    }


def _status_artifacts(
    workspace: Path, receipt: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[str]]:
    artifact_status: list[dict[str, Any]] = []
    stale: list[str] = []
    for item in receipt.get("artifacts", []):
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            stale.append("<malformed-artifact>")
            continue
        relative = item["path"]
        path = workspace / relative
        if not path.is_file():
            artifact_status.append({"path": relative, "state": "MISSING"})
            stale.append(relative)
            continue
        actual = _file_sha(path)
        expected = item.get("sha256")
        state = (
            "VERIFIED" if isinstance(expected, str) and actual == expected else "STALE"
        )
        artifact_status.append({"path": relative, "state": state, "sha256": actual})
        if state != "VERIFIED":
            stale.append(relative)
    return artifact_status, stale


def _status_next_actions(state: str) -> list[str]:
    if state == "INITIALIZED":
        return [
            "factory first-lap calibrate <cases.json> --root .",
            "factory first-lap holdout <boundary.json> --root .",
            "factory first-lap observe <events.json>",
            "factory first-lap verify --calibration <calibration.json> --holdout <holdout.json> --observed <observed.json> --root .",
        ]
    return [
        "Restore or re-initialize only the generated First Lap files, then re-check this status."
    ]


def _initialized_status(
    workspace: Path,
    receipt_path: Path,
    receipt: dict[str, Any],
    artifact_status: list[dict[str, Any]],
    stale: list[str],
) -> dict[str, Any]:
    state = "INITIALIZED" if not stale else "BLOCKED"
    return {
        "schema": RECEIPT_SCHEMA,
        "marker": "FIRST_LAP_INITIALIZED"
        if state == "INITIALIZED"
        else "FIRST_LAP_STATUS_BLOCKED",
        "state": state,
        "receipt_path": ".factory/first-lap/init.json",
        "receipt_sha256": _file_sha(receipt_path),
        "mission": receipt.get("mission"),
        "journey_count": receipt.get("journey_count"),
        "holdout_count": receipt.get("holdout_count"),
        "artifacts": artifact_status,
        "stale_paths": stale,
        "next_actions": _status_next_actions(state),
        "authority": {
            "execution": False,
            "release": False,
            "merge": False,
            "publication": False,
            "deployment": False,
            "signing": False,
        },
        "claim_boundary": "Initialization and file-integrity metadata only; calibration, holdout isolation, observed execution, code correctness, store approval, and production readiness remain unproven.",
    }


def first_lap_status(root: Path) -> dict[str, Any]:
    """Read First Lap initialization metadata without running verifiers."""
    workspace = Path(root).resolve()
    if not workspace.is_dir():
        raise FirstLapError("E_FIRST_LAP_ROOT", "root must be an existing directory")
    receipt_path = workspace / ".factory" / "first-lap" / "init.json"
    required = (
        "MISSION.md",
        "END-TO-END.md",
        "HOLDOUT.md",
        ".factory/holdouts/HOLDOUT.md",
    )
    if not receipt_path.is_file():
        return _uninitialized_status(required)
    try:
        receipt = _json(receipt_path)
    except FirstLapError as exc:
        return _blocked_status(exc)
    artifact_status, stale = _status_artifacts(workspace, receipt)
    return _initialized_status(workspace, receipt_path, receipt, artifact_status, stale)


def _calibration_required(expected: dict[str, Any]) -> dict[str, list[str]]:
    return {
        key: sorted(value) if isinstance(value, set) else [value]
        for key, value in expected.items()
    }


def _calibration_blocked(
    code: str,
    *,
    failed_case: str | None = None,
    observed: dict[str, str] | None = None,
    required: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema": CALIBRATION_SCHEMA,
        "marker": "VERIFIER_ACTIVATION_BLOCKED",
        "state": "BLOCKED",
        "code": code,
    }
    if failed_case is not None:
        result["failed_case"] = failed_case
    if observed is not None:
        result["observed"] = observed
    if required is not None:
        result["required"] = required
    result["authority"] = "none"
    return result


def _calibration_status(value: object, name: str) -> str:
    status = value.get("status") if isinstance(value, dict) else value
    if not isinstance(status, str):
        raise FirstLapError(
            "E_CALIBRATION_INCOMPLETE", f"missing calibration status: {name}"
        )
    return status.strip().lower()


def _strict_calibration_metadata(
    name: str,
    value: object,
    candidate_hashes: set[str],
    contract_hashes: set[str],
) -> tuple[dict[str, str] | None, str | None]:
    if (
        not isinstance(value, dict)
        or not _is_sha256(value.get("candidate_hash"))
        or not _is_sha256(value.get("contract_sha256"))
        or not _is_sha256(value.get("evidence_sha256"))
    ):
        return None, name
    candidate_hash = value["candidate_hash"].lower()
    contract_hash = value["contract_sha256"].lower()
    if candidate_hash in candidate_hashes:
        return None, name
    candidate_hashes.add(candidate_hash)
    contract_hashes.add(contract_hash)
    return {
        "candidate_hash": candidate_hash,
        "contract_sha256": contract_hash,
        "evidence_sha256": value["evidence_sha256"].lower(),
        "validator_id": _text(
            value.get("validator_id", "unknown"), "validator_id", 128
        ),
    }, None


def _calibration_core(
    observed: dict[str, str],
    required: dict[str, list[str]],
    metadata: dict[str, dict[str, str]],
    contract_hashes: set[str],
    strict: bool,
) -> dict[str, Any]:
    core: dict[str, Any] = {
        "schema": CALIBRATION_SCHEMA,
        "marker": "VERIFIER_CALIBRATED",
        "state": "CALIBRATED",
        "observed": observed,
        "required": required,
        "authority": "none",
    }
    if strict:
        core.update(
            {
                "identity_bound": True,
                "contract_sha256": next(iter(contract_hashes)),
                "cases": metadata,
            }
        )
    return core


def verify_verifier_calibration(
    root: Path, cases: dict[str, Any], *, strict: bool = False
) -> dict[str, Any]:
    """Require pass/fail/inconclusive calibration before a verifier activates.

    Strict calibration additionally binds each case to a distinct candidate
    fingerprint, one sealed contract digest, and independently produced
    evidence.  The legacy status-only form remains available for old receipts,
    but cannot be used for autonomous activation.
    """
    if not isinstance(cases, dict):
        raise FirstLapError(
            "E_CALIBRATION_SCHEMA", "calibration cases must be an object"
        )
    expected = {
        "approved_candidate": "pass",
        "defective_candidate": "fail",
        "wrong_candidate": {"inconclusive", "blocked"},
    }
    observed: dict[str, str] = {}
    metadata: dict[str, dict[str, str]] = {}
    candidate_hashes: set[str] = set()
    contract_hashes: set[str] = set()
    for name, acceptable in expected.items():
        value = cases.get(name)
        normalized = _calibration_status(value, name)
        observed[name] = normalized
        if normalized not in (
            acceptable if isinstance(acceptable, set) else {acceptable}
        ):
            return _calibration_blocked(
                "E_CALIBRATION_FAILED",
                failed_case=name,
                observed=observed,
                required=_calibration_required(expected),
            )
        if strict:
            case_metadata, failure = _strict_calibration_metadata(
                name, value, candidate_hashes, contract_hashes
            )
            if failure:
                return _calibration_blocked(
                    "E_CALIBRATION_IDENTITY", failed_case=failure
                )
            metadata[name] = case_metadata or {}
    if strict and len(contract_hashes) != 1:
        return _calibration_blocked("E_CALIBRATION_CONTRACT")
    core = _calibration_core(
        observed,
        _calibration_required(expected),
        metadata,
        contract_hashes,
        strict,
    )
    return {**core, "calibration_sha256": _sha(core)}


def record_incident(root: Path, incident: dict[str, Any]) -> dict[str, Any]:
    """Append an incident and its complete promotion chain to the scar ledger."""
    required = (
        "incident_id",
        "failure_code",
        "invariant",
        "reproducer",
        "mutation",
        "owner",
    )
    if not isinstance(incident, dict) or any(
        not isinstance(incident.get(key), str) or not incident[key].strip()
        for key in required
    ):
        raise FirstLapError(
            "E_INCIDENT_INCOMPLETE",
            "incident requires failure code, invariant, reproducer, mutation, and owner",
        )
    incident_id = _text(incident["incident_id"], "incident_id", 128)
    ledger = workspace = (
        Path(root).resolve() / ".factory" / "incidents" / "ledger.jsonl"
    )
    ledger.parent.mkdir(parents=True, exist_ok=True)
    existing = ledger.read_text(encoding="utf-8") if ledger.exists() else ""
    if any(f'"incident_id":"{incident_id}"' in line for line in existing.splitlines()):
        raise FirstLapError(
            "E_INCIDENT_DUPLICATE", f"incident already recorded: {incident_id}"
        )
    core = {
        "schema": INCIDENT_SCHEMA,
        "incident_id": incident_id,
        "failure_code": _text(incident["failure_code"], "failure_code", 128),
        "invariant": _text(incident["invariant"], "invariant"),
        "reproducer": _text(incident["reproducer"], "reproducer"),
        "mutation": _text(incident["mutation"], "mutation"),
        "owner": _text(incident["owner"], "owner", 256),
        "recorded_at": _now(),
        "status": "PROMOTION_READY",
    }
    row = {**core, "incident_sha256": _sha(core)}
    with ledger.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    return {**row, "path": ledger.relative_to(workspace).as_posix()}


def promote_incident(root: Path, incident: dict[str, Any]) -> dict[str, Any]:
    """Compile an incident into an executable regression-gate requirement."""
    required = (
        "incident_id",
        "failure_code",
        "invariant",
        "reproducer",
        "mutation",
        "owner",
    )
    if not isinstance(incident, dict) or any(
        not isinstance(incident.get(key), str) or not incident[key].strip()
        for key in required
    ):
        raise FirstLapError(
            "E_INCIDENT_INCOMPLETE",
            "incident cannot be promoted without the full chain",
        )
    core = {
        "schema": PROMOTED_SCHEMA,
        "marker": "INCIDENT_PROMOTED_TO_GATE",
        "incident_id": _text(incident["incident_id"], "incident_id", 128),
        "failure_code": _text(incident["failure_code"], "failure_code", 128),
        "invariant": _text(incident["invariant"], "invariant"),
        "reproducer": _text(incident["reproducer"], "reproducer"),
        "mutation": _text(incident["mutation"], "mutation"),
        "owner": _text(incident["owner"], "owner", 256),
        "gate": {
            "type": "permanent_regression",
            "required": True,
            "human_approval": True,
        },
        "authority": "none",
    }
    result = {**core, "promotion_sha256": _sha(core)}
    path = (
        Path(root).resolve()
        / ".factory"
        / "incidents"
        / "promoted"
        / f"{core['incident_id']}.json"
    )
    _atomic_json(path, result)
    return {**result, "path": path.relative_to(Path(root).resolve()).as_posix()}


def _promoted_receipt_valid(receipt: dict[str, Any]) -> bool:
    body = {key: value for key, value in receipt.items() if key != "promotion_sha256"}
    gate = receipt.get("gate")
    return (
        receipt.get("schema") == PROMOTED_SCHEMA
        and _is_sha256(receipt.get("promotion_sha256"))
        and _sha(body) == receipt.get("promotion_sha256")
        and isinstance(gate, dict)
        and gate.get("required") is True
        and gate.get("human_approval") is True
    )


def _promoted_receipt_names(directory: Path) -> tuple[list[str], list[str]]:
    invalid: list[str] = []
    verified: list[str] = []
    if directory.is_dir():
        for path in sorted(directory.glob("*.json")):
            try:
                receipt = _json(path)
            except FirstLapError:
                invalid.append(path.name)
                continue
            destination = verified if _promoted_receipt_valid(receipt) else invalid
            destination.append(path.name)
    return verified, invalid


def verify_promoted_incident_gates(root: Path) -> dict[str, Any]:
    """Verify every promoted incident receipt before activation."""
    directory = Path(root).resolve() / ".factory" / "incidents" / "promoted"
    verified, invalid = _promoted_receipt_names(directory)
    result = {
        "schema": "factory.incident-gates.v1",
        "state": "VERIFIED" if not invalid else "BLOCKED",
        "verified": verified,
        "invalid": invalid,
        "authority": "none",
    }
    if invalid:
        result["code"] = "E_INCIDENT_GATE_INVALID"
    return {**result, "digest": _sha(result)}


def _holdout_target(workspace: Path, path_value: object) -> tuple[Path, str, bool]:
    if not isinstance(path_value, str) or not path_value.strip():
        raise FirstLapError("E_HOLDOUT_SCHEMA", "holdout path is required")
    resolved = Path(path_value)
    if not resolved.is_absolute():
        resolved = workspace / resolved
    resolved = resolved.resolve()
    try:
        relative = resolved.relative_to(workspace).as_posix()
        return resolved, relative, True
    except ValueError:
        return resolved, str(resolved), False


def _holdout_accessed(holdout: dict[str, Any]) -> list[str]:
    accessed = holdout.get("builder_accessed_paths", [])
    if not isinstance(accessed, list) or any(
        not isinstance(item, str) for item in accessed
    ):
        raise FirstLapError(
            "E_HOLDOUT_SCHEMA", "builder_accessed_paths must be a string list"
        )
    return accessed


def _holdout_blocked(code: str, relative: str, **details: Any) -> dict[str, Any]:
    marker = (
        "HOLDOUT_CONTAMINATED"
        if code == "E_HOLDOUT_BUILDER_ACCESS"
        else "HOLDOUT_BOUNDARY_BLOCKED"
    )
    return {
        "schema": HOLDOUT_SCHEMA,
        "marker": marker,
        "state": "BLOCKED",
        "code": code,
        "path": relative,
        **details,
        "authority": "none",
    }


def _holdout_availability(resolved: Path, relative: str) -> dict[str, Any] | None:
    if resolved.is_file():
        return None
    return _holdout_blocked("E_HOLDOUT_UNAVAILABLE", relative)


def _holdout_digest(
    resolved: Path, holdout: dict[str, Any], relative: str
) -> tuple[str | None, dict[str, Any] | None]:
    expected = holdout.get("sha256")
    actual = _file_sha(resolved)
    if not isinstance(expected, str) or expected.lower() != actual:
        return None, _holdout_blocked(
            "E_HOLDOUT_STALE",
            relative,
            expected_sha256=expected,
            actual_sha256=actual,
        )
    return actual, None


def _holdout_contamination(accessed: list[str], relative: str) -> dict[str, Any] | None:
    if not accessed:
        return None
    return _holdout_blocked(
        "E_HOLDOUT_BUILDER_ACCESS", relative, builder_accessed_paths=accessed
    )


def _holdout_isolation(
    holdout: dict[str, Any], relative: str, in_workspace: bool, strict: bool
) -> dict[str, Any] | None:
    if strict and (holdout.get("isolation") != "external" or in_workspace):
        return _holdout_blocked("E_HOLDOUT_ISOLATION", relative)
    return None


def _holdout_identity(
    holdout: dict[str, Any], relative: str, strict: bool
) -> dict[str, Any] | None:
    if strict and not _is_sha256(holdout.get("sha256")):
        return _holdout_blocked("E_HOLDOUT_IDENTITY", relative)
    return None


def _holdout_scope(relative: str, in_workspace: bool) -> dict[str, Any] | None:
    if in_workspace and not relative.startswith(".factory/holdouts/"):
        return _holdout_blocked("E_HOLDOUT_SCOPE", relative)
    return None


def _holdout_verified(relative: str, actual: str, in_workspace: bool) -> dict[str, Any]:
    core = {
        "schema": HOLDOUT_SCHEMA,
        "marker": "HOLDOUT_BOUNDARY_VERIFIED",
        "state": "VERIFIED",
        "path": relative,
        "sha256": actual,
        "builder_accessed_paths": [],
        "isolation": "external" if not in_workspace else "workspace_verifier_only",
        "authority": "none",
        "claim_boundary": "Metadata verifies a verifier-only reference; host/filesystem isolation remains the harness responsibility.",
    }
    return {**core, "boundary_sha256": _sha(core)}


def _verify_holdout_target(
    holdout: dict[str, Any],
    resolved: Path,
    relative: str,
    in_workspace: bool,
    strict: bool,
) -> dict[str, Any]:
    unavailable = _holdout_availability(resolved, relative)
    if unavailable:
        return unavailable
    actual, stale = _holdout_digest(resolved, holdout, relative)
    if stale:
        return stale
    accessed = holdout.get("builder_accessed_paths", [])
    contaminated = _holdout_contamination(accessed, relative)
    if contaminated:
        return contaminated
    for failure in (
        _holdout_isolation(holdout, relative, in_workspace, strict),
        _holdout_identity(holdout, relative, strict),
        _holdout_scope(relative, in_workspace),
    ):
        if failure:
            return failure
    return _holdout_verified(relative, actual or "", in_workspace)


def verify_holdout_boundary(
    root: Path, holdout: dict[str, Any], *, strict: bool = False
) -> dict[str, Any]:
    """Verify verifier-only holdout metadata and fail closed on builder access."""
    workspace = Path(root).resolve()
    if not isinstance(holdout, dict):
        raise FirstLapError("E_HOLDOUT_SCHEMA", "holdout boundary must be an object")
    resolved, relative, in_workspace = _holdout_target(workspace, holdout.get("path"))
    _holdout_accessed(holdout)
    return _verify_holdout_target(holdout, resolved, relative, in_workspace, strict)


def _observation_blocked(
    code: str,
    *,
    observed_phases: list[Any] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema": OBSERVED_SCHEMA,
        "marker": "FIRST_LAP_OBSERVATION_BLOCKED",
        "state": "BLOCKED",
        "code": code,
    }
    if observed_phases is not None:
        result["observed_phases"] = observed_phases
        result["required_phases"] = list(PHASES)
    result["authority"] = "none"
    return result


def _observation_phases(rows: list[Any]) -> list[Any] | None:
    names = [row.get("phase") if isinstance(row, dict) else None for row in rows]
    if names != list(PHASES):
        return names
    return None


def _observation_evidence_missing(rows: list[dict[str, Any]]) -> bool:
    return any(not _is_sha256(row.get("evidence_sha256")) for row in rows)


def _strict_observation_run_invalid(rows: list[dict[str, Any]]) -> bool:
    run_ids = {row.get("run_id") for row in rows}
    run_id = next(iter(run_ids)) if len(run_ids) == 1 else None
    return len(run_ids) != 1 or not isinstance(run_id, str) or not run_id.strip()


def _strict_observer_invalid(rows: list[dict[str, Any]]) -> bool:
    for row in rows:
        observer = row.get("observer_id")
        if (
            not isinstance(observer, str)
            or not observer.strip()
            or observer.strip().lower() in {"agent", "automation", "unknown"}
            or not _is_iso8601(row.get("observed_at"))
            or not isinstance(row.get("action"), str)
            or not row["action"].strip()
        ):
            return True
    return False


def _observation_core(rows: list[dict[str, Any]], strict: bool) -> dict[str, Any]:
    phases = []
    for row in rows:
        phase = {
            "phase": row["phase"],
            "evidence_sha256": row["evidence_sha256"],
        }
        if strict:
            phase.update(
                {
                    "run_id": row["run_id"],
                    "observer_id": row["observer_id"],
                    "observed_at": row["observed_at"],
                    "action": row["action"],
                }
            )
        phases.append(phase)
    core = {
        "schema": OBSERVED_SCHEMA,
        "marker": "FIRST_LAP_OBSERVED",
        "state": "OBSERVED",
        "phases": phases,
        "human_observer": True,
        "authority": {"approval": False, "release": False, "autonomy_grant": False},
    }
    if strict:
        core["strict_observation"] = True
    return core


def verify_observed_first_lap(
    events: Iterable[dict[str, Any]], *, strict: bool = False
) -> dict[str, Any]:
    """Require exactly one ordered, human-observed lifecycle."""
    rows = list(events)
    names = _observation_phases(rows)
    if names is not None:
        return _observation_blocked("E_FIRST_LAP_SEQUENCE", observed_phases=names)
    if _observation_evidence_missing(rows):
        return _observation_blocked("E_FIRST_LAP_EVIDENCE")
    if strict:
        if _strict_observation_run_invalid(rows):
            return _observation_blocked("E_FIRST_LAP_RUN_ID")
        if _strict_observer_invalid(rows):
            return _observation_blocked("E_FIRST_LAP_OBSERVER")
    core = _observation_core(rows, strict)
    return {**core, "observation_sha256": _sha(core)}


def _validate_failure_kind(kind: str) -> str:
    normalized = _text(kind, "failure_kind", 64).lower()
    if normalized not in FAILURE_CLASSES:
        raise FirstLapError(
            "E_FAILURE_CLASS", f"unsupported failure class: {normalized}"
        )
    return normalized


def _validate_retry_after(retry_after_seconds: int | None) -> None:
    if retry_after_seconds is not None and (
        isinstance(retry_after_seconds, bool)
        or not isinstance(retry_after_seconds, int)
        or not 1 <= retry_after_seconds <= 3600
    ):
        raise FirstLapError("E_FAILURE_RETRY", "retry_after_seconds must be 1-3600")


def _validate_provider_retry(
    normalized: str,
    provider: str | None,
    retry_after_seconds: int | None,
    strict: bool,
) -> None:
    if (
        strict
        and normalized == "transient_provider_failure"
        and (
            not isinstance(provider, str)
            or not provider.strip()
            or retry_after_seconds is None
        )
    ):
        raise FirstLapError(
            "E_FAILURE_PROVIDER",
            "transient provider failures require provider and bounded retry_after_seconds",
        )


def _failure_core(
    normalized: str, provider: str | None, retry_after_seconds: int | None
) -> dict[str, Any]:
    provider_name = (
        provider.strip() if isinstance(provider, str) and provider.strip() else None
    )
    retry_allowed = normalized in RETRYABLE
    return {
        "schema": FAILURE_SCHEMA,
        "failure_class": normalized,
        "provider": provider_name,
        "retry_allowed": retry_allowed,
        "retry_after_seconds": retry_after_seconds if retry_allowed else None,
        "authority": "none",
        "claim_boundary": "Classification is a retry policy hint; it does not prove provider health or product correctness.",
    }


def classify_failure(
    kind: str,
    *,
    provider: str | None = None,
    retry_after_seconds: int | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Normalize failure taxonomy; only transient provider failures retry."""
    normalized = _validate_failure_kind(kind)
    _validate_retry_after(retry_after_seconds)
    _validate_provider_retry(normalized, provider, retry_after_seconds, strict)
    core = _failure_core(normalized, provider, retry_after_seconds)
    return {**core, "classification_sha256": _sha(core)}


def _activation_reasons(
    root: Path,
    calibration: dict[str, Any],
    holdout: dict[str, Any],
    observed: dict[str, Any],
    strict: bool,
) -> list[str]:
    reasons = []
    if calibration.get("state") != "CALIBRATED":
        reasons.append("verifier calibration is not complete")
    if holdout.get("state") != "VERIFIED":
        reasons.append("holdout boundary is not verified")
    if observed.get("state") != "OBSERVED":
        reasons.append("human-observed first lap is not complete")
    if strict:
        reasons.extend(_strict_activation_reasons(root, calibration, holdout, observed))
    return reasons


def _strict_activation_reasons(
    root: Path,
    calibration: dict[str, Any],
    holdout: dict[str, Any],
    observed: dict[str, Any],
) -> list[str]:
    reasons = []
    if not calibration.get("identity_bound"):
        reasons.append("calibration is not identity-bound")
    if holdout.get("isolation") != "external":
        reasons.append("holdout is not externally isolated")
    if not observed.get("strict_observation"):
        reasons.append("observation lacks a named human run record")
    if verify_promoted_incident_gates(root).get("state") != "VERIFIED":
        reasons.append("promoted incident regression gate is invalid")
    return reasons


def _activation_blocked(reasons: list[str]) -> dict[str, Any]:
    return {
        "schema": RECEIPT_SCHEMA,
        "marker": "FIRST_LAP_ACTIVATION_BLOCKED",
        "state": "BLOCKED",
        "code": "E_FIRST_LAP_ACTIVATION",
        "reasons": reasons,
        "authority": "none",
    }


def _activation_core(
    calibration: dict[str, Any],
    holdout: dict[str, Any],
    observed: dict[str, Any],
    strict: bool,
) -> dict[str, Any]:
    return {
        "schema": ACTIVATION_SCHEMA,
        "marker": "FIRST_LAP_ACTIVATION_READY",
        "state": "READY",
        "calibration_sha256": calibration.get("calibration_sha256"),
        "holdout_boundary_sha256": holdout.get("boundary_sha256"),
        "observation_sha256": observed.get("observation_sha256"),
        "strict": strict,
        "authority": {
            "autonomy": "supervised",
            "release": False,
            "merge": False,
            "publication": False,
            "deployment": False,
        },
    }


def verify_activation(
    root: Path,
    *,
    calibration: dict[str, Any],
    holdout: dict[str, Any],
    observed: dict[str, Any],
    strict: bool = False,
    persist: bool = False,
) -> dict[str, Any]:
    """Compose the mandatory activation gate from all first-lap controls.

    Strict activation is the only form accepted by autonomous admission.  It
    requires identity-bound calibration, an externally isolated holdout, and a
    run-specific human observation.  When ``persist`` is requested the signed
    projection is written immutably so later admission checks can re-verify it.
    """
    reasons = _activation_reasons(root, calibration, holdout, observed, strict)
    if reasons:
        return _activation_blocked(reasons)
    core = _activation_core(calibration, holdout, observed, strict)
    result = {**core, "receipt_sha256": _sha(core), "generated_at": _now()}
    if persist:
        path = Path(root).resolve() / ".factory" / "first-lap" / "activation.json"
        _atomic_json(path, result)
        result["path"] = path.relative_to(Path(root).resolve()).as_posix()
    return result


def verify_activation_receipt(
    root: Path, *, require_strict: bool = True
) -> dict[str, Any]:
    """Verify the immutable activation receipt used by autonomous admission."""
    workspace = Path(root).resolve()
    path = workspace / ".factory" / "first-lap" / "activation.json"
    if not path.is_file():
        return {
            "schema": ACTIVATION_SCHEMA,
            "marker": "FIRST_LAP_ACTIVATION_BLOCKED",
            "state": "BLOCKED",
            "code": "E_FIRST_LAP_ACTIVATION_MISSING",
            "authority": "none",
        }
    try:
        receipt = _json(path)
    except FirstLapError as exc:
        return {
            "schema": ACTIVATION_SCHEMA,
            "marker": "FIRST_LAP_ACTIVATION_BLOCKED",
            "state": "BLOCKED",
            "code": exc.code,
            "authority": "none",
        }
    expected = receipt.get("receipt_sha256")
    body = {
        key: value
        for key, value in receipt.items()
        if key not in {"receipt_sha256", "generated_at", "path"}
    }
    if not _is_sha256(expected) or _sha(body) != expected:
        return {
            "schema": ACTIVATION_SCHEMA,
            "marker": "FIRST_LAP_ACTIVATION_BLOCKED",
            "state": "BLOCKED",
            "code": "E_FIRST_LAP_ACTIVATION_TAMPERED",
            "authority": "none",
        }
    if receipt.get("state") != "READY" or (
        require_strict and receipt.get("strict") is not True
    ):
        return {
            "schema": ACTIVATION_SCHEMA,
            "marker": "FIRST_LAP_ACTIVATION_BLOCKED",
            "state": "BLOCKED",
            "code": "E_FIRST_LAP_ACTIVATION_NOT_STRICT",
            "authority": "none",
        }
    return {**receipt, "path": path.relative_to(workspace).as_posix(), "verified": True}


SCAN_BASELINE_PATH = ".factory/scan-baseline.json"
SCAN_BASELINE_SCHEMA = "factory.scan-baseline.v1"
_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_BASELINE_DEFAULT_DAYS = 90
_BASELINE_MAX_DAYS = 366
_BASELINE_MAX_BYTES = 2 * 1024 * 1024
_BASELINE_MAX_ENTRIES = 5000
_BASELINE_ENTRY_KEYS = frozenset(
    {"finding_id", "rule", "path", "severity", "owner", "reason", "expires"}
)
# Waiver accountability a factory.policy.toml [waivers] table may require.
_BASELINE_WAIVER_KEYS = ("ticket", "approver")
# CRITICAL and actual credential findings are never accepted as risk. A reviewed false
# positive may be disputed for at most 30 days; acceptances recorded before
# disputes existed keep counting until the sunset, then lapse.
_DISPUTE = "false_positive"
_DISPUTE_MAX_DAYS = 30
_LEGACY_UNWAIVABLE_SUNSET = "2027-01-20"
# These findings say the audit itself could not run. They are never a risk to accept.
_UNACCEPTABLE_FINDINGS = frozenset({"SECURITY_AUDIT_INCOMPLETE"})


def _utc_today():
    return datetime.now(timezone.utc).date()


def _severity_rank(severity: object) -> int:
    # Unknown labels count as MEDIUM: visible to stricter gates, never blocking by default.
    return _SEVERITY_RANK.get(str(severity or "").upper(), 2)


def _finding_rule(row: dict[str, Any]) -> str:
    return str(row.get("code") or row.get("rule_id") or "FINDING")


def _static_findings(result: dict[str, Any]) -> list[dict[str, Any]]:
    findings = (result.get("static_security") or {}).get("findings")
    if not isinstance(findings, list):
        return []
    return [row for row in findings if isinstance(row, dict)]


def _iso_day(value: object):
    # Only calendar dates: week dates such as 2026-W01-1 would sort as strings
    # after any YYYY-MM-DD and never expire.
    try:
        if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return date.fromisoformat(value)
    except ValueError:
        pass
    raise ValueError("expiry dates must be YYYY-MM-DD")


def scan_baseline_expiry(
    value: str | None, today=None, max_days: int = _BASELINE_MAX_DAYS
) -> str:
    """Return the acceptance expiry: 90 days by default, never more than 366.

    A waiver policy may lower the ceiling (and so the default) further.
    """

    day = today or _utc_today()
    if value is None:
        days = min(_BASELINE_DEFAULT_DAYS, max_days)
        return (day + timedelta(days=days)).isoformat()
    expires = _iso_day(value)
    if not 0 < (expires - day).days <= max_days:
        raise ValueError(
            f"--expires must be after today and at most {max_days} days ahead"
        )
    return expires.isoformat()


def _scan_baseline_file(root: Path, relative: str, label: str = "scan baseline"):
    name = Path(relative)
    if not relative or name.is_absolute() or name.anchor or ".." in name.parts:
        raise ValueError(f"{label} {relative!r} must be a path inside the workspace")
    workspace = Path(root).resolve()
    path = workspace / name
    if path.is_symlink() or not path.resolve().is_relative_to(workspace):
        raise ValueError(f"{label} {relative} must be a regular workspace file")
    return path


_WAIVABLE_SIGNING_ROLES = frozenset({"test_signing_value", "example_signing_default"})


def _unwaivable(rule: str, severity: str, source_role: str | None = None) -> bool:
    """Only reviewed MEDIUM signing defaults may be accepted as credential risk."""
    if (
        rule == "SECURITY_HARDCODED_SECRET"
        and severity == "MEDIUM"
        and isinstance(source_role, str)
        and source_role in _WAIVABLE_SIGNING_ROLES
    ):
        return False
    return severity == "CRITICAL" or any(
        word in rule.upper() for word in ("SECRET", "CREDENTIAL")
    )


def _waiver_fields(entry: dict, today, policy: dict | None) -> None:
    for key in _BASELINE_WAIVER_KEYS:
        value = entry.get(key)
        if key in entry and (
            not isinstance(value, str) or not value.strip() or len(value) > 200
        ):
            raise ValueError(f"{key} must be 1-200 characters")
        if policy and policy.get(f"require_{key}") and key not in entry:
            raise ValueError(f"waiver policy {policy['path']} needs a {key} per entry")
    limit = policy["max_days"] if policy else _BASELINE_MAX_DAYS
    if (_iso_day(entry["expires"]) - today).days > limit:
        raise ValueError(
            f"expires {entry['expires']} is more than {limit} days "
            "ahead; renew acceptances instead of extending them"
        )


def _check_disposition(entry: dict, today, policy: dict | None) -> None:
    """Disputes need a distinct approver and lapse within 30 days."""
    if "disposition" not in entry:
        if policy and _unwaivable(
            entry["rule"], entry["severity"], entry.get("source_role")
        ):
            raise ValueError(
                f"{entry['rule']} {entry['severity']} findings cannot be waived; "
                "fix or dispute them"
            )
        return
    if entry["disposition"] != _DISPUTE:
        raise ValueError(f"disposition must be {_DISPUTE}")
    if policy and not policy.get("allow_disputes", True):
        raise ValueError(f"waiver policy {policy['path']} forbids disputes")
    approver = entry.get("approver")
    if not isinstance(approver, str) or not approver.strip():
        raise ValueError("a dispute needs an approver")
    if approver.strip().casefold() == str(entry["owner"]).strip().casefold():
        raise ValueError("a dispute needs an approver who is a different person")
    if (_iso_day(entry["expires"]) - today).days > _DISPUTE_MAX_DAYS:
        raise ValueError(f"disputes lapse within {_DISPUTE_MAX_DAYS} days; renew them")


def _dispute_limit(owner, approver, policy: dict | None, limit: int) -> int:
    """A `scan --dispute` needs a second person and lapses within 30 days."""
    if policy and not policy.get("allow_disputes", True):
        raise ValueError(f"waiver policy {policy['path']} forbids --dispute")
    if not approver or approver.casefold() == str(owner).casefold():
        raise ValueError(
            "--dispute needs an --approver who is a different person from --owner"
        )
    return min(limit, _DISPUTE_MAX_DAYS)


def _honoured(entry: dict, day: str) -> bool:
    """A pre-dispute acceptance of a CRITICAL or secret finding lapses at the sunset."""
    return (
        "disposition" in entry
        or not _unwaivable(entry["rule"], entry["severity"], entry.get("source_role"))
        or day <= _LEGACY_UNWAIVABLE_SUNSET
    )


def _baseline_entry(entry: object, today, policy: dict | None = None) -> dict:
    keys = set(entry) if isinstance(entry, dict) else set()
    if (
        not _BASELINE_ENTRY_KEYS
        <= keys
        <= _BASELINE_ENTRY_KEYS.union(
            _BASELINE_WAIVER_KEYS, {"disposition", "source_role"}
        )
    ):
        raise ValueError(
            "each entry needs exactly " + ", ".join(sorted(_BASELINE_ENTRY_KEYS))
        )
    if not re.fullmatch(r"[0-9a-f]{64}", str(entry["finding_id"])):
        raise ValueError("finding_id must be a 64-character lowercase hex digest")
    for key, limit in (("rule", 200), ("path", 1000), ("owner", 200), ("reason", 500)):
        value = entry[key]
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise ValueError(f"{key} must be 1-{limit} characters")
    if entry["rule"] in _UNACCEPTABLE_FINDINGS:
        raise ValueError(
            f"{entry['rule']} means the scan could not judge; it cannot be accepted"
        )
    if (
        not isinstance(entry["severity"], str)
        or entry["severity"] not in _SEVERITY_RANK
    ):
        raise ValueError("severity must be one of " + ", ".join(_SEVERITY_RANK))
    if "source_role" in entry and (
        not isinstance(entry["source_role"], str)
        or entry["source_role"] not in _WAIVABLE_SIGNING_ROLES
        or _unwaivable(entry["rule"], entry["severity"], entry["source_role"])
        or entry["rule"] != "SECURITY_HARDCODED_SECRET"
    ):
        raise ValueError("source_role requires a MEDIUM test/example signing finding")
    _check_disposition(entry, today, policy)
    _waiver_fields(entry, today, policy)
    return dict(entry)


def _baseline_entries(raw: bytes, today, policy: dict | None = None) -> dict:
    if len(raw) > _BASELINE_MAX_BYTES:
        raise ValueError("file is larger than 2 MiB")
    document = json.loads(raw.decode("utf-8"))
    if (
        not isinstance(document, dict)
        or document.get("schema") != SCAN_BASELINE_SCHEMA
        or not isinstance(document.get("entries"), list)
        or len(document["entries"]) > _BASELINE_MAX_ENTRIES
    ):
        raise ValueError(
            f"needs schema {SCAN_BASELINE_SCHEMA} and at most "
            f"{_BASELINE_MAX_ENTRIES} entries"
        )
    entries = [_baseline_entry(entry, today, policy) for entry in document["entries"]]
    ids = {entry["finding_id"] for entry in entries}
    if len(ids) != len(entries):
        raise ValueError("finding_id values must be unique")
    renames = document.get("rename_sha256", {})
    if (
        not isinstance(renames, dict)
        or not renames.keys() <= ids
        or any(
            not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value)
            for value in renames.values()
        )
    ):
        raise ValueError("rename_sha256 must map known finding IDs to SHA-256 digests")
    return {"entries": entries, "rename_sha256": renames}


def reviewed_scan_inputs(args, policy):
    """Never renew a waiver or apply baseline suppression on a repair recheck."""
    if getattr(args, "no_baseline", False):
        if getattr(args, "recheck_review", False):
            raise ValueError("Review rechecks require a baseline.")
        return None
    baseline = load_scan_baseline(
        Path(args.root), getattr(args, "baseline", None), policy=policy
    )
    if not getattr(args, "recheck_review", False):
        return baseline
    if not args.update_baseline or args.deep or not args.json or args.sarif_out:
        raise ValueError(
            "--recheck-review needs the original review flags, --static-only and --json"
        )
    if not baseline or not _matches_prior_review(args, baseline["entries"]):
        raise ValueError(
            "No matching baseline review. Check owner, reason, ticket and disputed IDs."
        )
    args.update_baseline = False
    args.fail_on = "low"
    return None


def _matches_prior_review(args, entries):
    disputed = set(args.dispute or ())
    bound = {
        row["finding_id"]
        for row in entries
        if all(
            row.get(k) == getattr(args, k)
            for k in ("owner", "reason", "ticket", "approver")
        )
        and (row.get("disposition") == "false_positive") == bool(disputed)
    }
    return disputed <= bound if disputed else bool(bound)


def load_scan_baseline(
    root: Path, relative: str | None = None, *, today=None, policy=None
):
    """Read a committed scan baseline, or None when the default file is absent.

    Every entry names an owner, a reason and an expiry at most a year ahead.
    A malformed or unsafe file raises instead of silently accepting nothing.
    """
    name = relative or SCAN_BASELINE_PATH
    path = _scan_baseline_file(root, name)
    if relative is None and not path.exists():
        return None
    try:
        if not path.is_file():
            raise ValueError("file not found")
        raw = path.read_bytes()
        validated = _baseline_entries(raw, today or _utc_today(), policy)
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        # Any unreadable baseline refuses the scan; it never crashes into exit 1.
        raise ValueError(f"scan baseline {name}: {exc}") from exc
    digest = sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
    waiver = {"waiver_policy": policy} if policy else {}
    return {"path": name, "sha256": digest, **validated, **waiver}


def _baseline_candidates(rows, entries, renames):
    """An exact ID reserves its entry. Neither side of a rename may be ambiguous."""
    ids = Counter(row.get("finding_id") for row in rows)
    previous = Counter(renames.values())
    current = Counter(row.get("rename_sha256") for row in rows)
    aliases = {
        digest: fid
        for fid, digest in renames.items()
        if previous[digest] == current[digest] == 1 and fid not in ids
    }
    for row in rows:
        fid = row.get("finding_id")
        digest = row.get("rename_sha256")
        candidate = fid if fid in entries else aliases.get(digest)
        if candidate in renames and renames[candidate] != digest:
            candidate = None
        yield row, entries.get(candidate) if fid and ids[fid] == 1 else None


def _match_baseline(result: dict[str, Any], entries: dict, day: str, renames: dict):
    """Split findings into accepted entries and new counts by severity."""
    accepted, matched, expired, fresh = [], set(), 0, Counter()
    for row, entry in _baseline_candidates(_static_findings(result), entries, renames):
        severity = str(row.get("severity") or "UNKNOWN").upper()
        if (
            entry
            and entry.get("source_role") == _waivable_signing_role(row)
            and (entry["rule"], entry["path"], entry["severity"])
            == (
                _finding_rule(row),
                row.get("path"),
                severity,
            )
        ):
            matched.add(entry["finding_id"])
            if entry["expires"] >= day and _honoured(entry, day):
                accepted.append({**entry, "finding_id": row["finding_id"]})
                continue
            expired += 1
        fresh[severity] += 1
    return accepted, matched, expired, fresh


def _scan_judged_everything(result: dict[str, Any], rows: list[dict]) -> bool:
    """A serious finding outranks these two gaps in the audit state.

    Accepting it must not hide that part of the code could not be judged.
    """
    database = (result.get("static_security") or {}).get("database_context") or {}
    return database.get("status", "COMPLETE") in {"COMPLETE", "NOT_APPLICABLE"} and all(
        row.get("code") != "QUALITY_UNKNOWN_TEST_ORACLE" for row in rows
    )


def reviewed_finding_count(result: dict[str, Any], today=None) -> int:
    """Count the findings, or 0 unless a current review accepts every one of them."""
    gate, day = result.get("gate") or {}, (today or _utc_today()).isoformat()
    expected = {"decision": "PASS", "reasons": [], "new_counts": {}, "expired": 0}
    if not gate.get("baseline") or {k: gate.get(k) for k in expected} != expected:
        return 0
    rows = _static_findings(result)
    if not _scan_judged_everything(result, rows):
        return 0
    found = sorted(str(row.get("finding_id")) for row in rows)
    accepted = sorted(
        str(row.get("finding_id"))
        for row in gate.get("accepted_findings", [])
        if str(row.get("expires", "")) >= day
    )
    return len(found) if found == accepted and "None" not in found else 0


def _baseline_summary(baseline: dict[str, Any] | None, entries: int):
    if baseline is None:
        return None
    summary = {"path": baseline["path"], "sha256": baseline["sha256"]}
    if policy := baseline.get("waiver_policy"):
        summary["waiver_policy"] = policy
    return {**summary, "entries": entries}


def _require_judged_scan(result: dict[str, Any], reasons: list[str]) -> None:
    """Refuse to accept anything from a scan that could not judge every finding."""
    static = result.get("static_security") or {}
    python = static.get("python_ast_security", static)
    if (
        reasons
        or result.get("source_partition")
        or python.get("marker") != "SECURITY_AUDIT_COMPLETE"
    ):
        raise ValueError(
            "this scan could not judge every finding; resolve "
            f"{', '.join(reasons) or 'the incomplete audit'} and rerun"
        )


def _accepted_entry(row: dict[str, Any], **acceptance: str) -> dict[str, str]:
    finding_id = row.get("finding_id")
    if not isinstance(finding_id, str):
        raise ValueError(
            f"{_finding_rule(row)} at {row.get('path')} has no stable finding id "
            "and cannot be accepted"
        )
    severity = str(row.get("severity") or "").upper()
    role = _waivable_signing_role(row)
    return {
        "finding_id": finding_id,
        "rule": _finding_rule(row),
        "path": str(row.get("path") or ""),
        "severity": severity if severity in _SEVERITY_RANK else "MEDIUM",
        **({"source_role": role} if role else {}),
        **acceptance,
    }


def _find_enclosing_symbol(
    node: ast.AST, line: int, prefix: str
) -> tuple[int, int, str] | None:
    best: tuple[int, int, str] | None = None
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = getattr(child, "lineno", 0)
        end = getattr(child, "end_lineno", None) or start
        if not (start <= line <= end):
            continue
        full = f"{prefix}.{child.name}" if prefix else child.name
        candidate = (end - start, start, full)
        nested = _find_enclosing_symbol(child, line, full)
        winner = (
            nested if nested is not None and nested[0] <= candidate[0] else candidate
        )
        if best is None or winner[0] <= best[0]:
            best = winner
    return best


def _enclosing_python_symbol(
    source: str,
    line: int,
    tree_cache: dict[str, ast.AST | None] | None = None,
    path: str = "",
) -> str:
    """Return dotted enclosing class/function name covering 1-indexed ``line``."""
    if not source or line <= 0:
        return "<module>"
    tree: ast.AST | None
    if tree_cache is not None and path in tree_cache:
        tree = tree_cache[path]
    else:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            tree = None
        if tree_cache is not None:
            tree_cache[path] = tree
    if tree is None:
        return "<module>"
    best = _find_enclosing_symbol(tree, line, "")
    return best[2] if best is not None else "<module>"


def _normalized_code_span(
    source: str, line: int, end_line: int, *, is_python: bool
) -> str:
    """Extract lines ``line..end_line`` with comments and layout whitespace removed."""
    lines = source.splitlines()
    if not lines or line <= 0:
        return ""
    start_idx = max(0, min(line - 1, len(lines) - 1))
    end_idx = max(start_idx, min(max(end_line, line) - 1, len(lines) - 1))
    snippet = "\n".join(lines[start_idx : end_idx + 1])
    if is_python:
        ignored = {
            tokenize.COMMENT,
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENCODING,
            tokenize.ENDMARKER,
        }
        try:
            tokens = [
                tok.string
                for tok in tokenize.generate_tokens(io.StringIO(snippet).readline)
                if tok.type not in ignored and tok.string
            ]
            if tokens:
                return " ".join(tokens)
        except (tokenize.TokenError, IndentationError):
            pass
    cleaned = re.sub(r"(?:#|//).*$", "", snippet, flags=re.M)
    return " ".join(cleaned.split())


def _waivable_signing_role(row):
    """Return the scanner-bound role eligible for normal risk acceptance."""
    facts = row.get("facts") or {}
    if not isinstance(facts, dict):
        return None
    role = facts.get("source_role")
    if (
        _finding_rule(row) == "SECURITY_HARDCODED_SECRET"
        and row.get("severity") == "MEDIUM"
        and isinstance(role, str)
        and role in _WAIVABLE_SIGNING_ROLES
        and facts.get("severity_downgrade_from") == "CRITICAL"
        and facts.get("value_evidence") == "configuration_slot"
    ):
        return role
    return None


def write_scan_baseline(
    root: Path, relative: str | None, document: dict[str, Any]
) -> Path:
    """Replace the baseline atomically so a reviewer sees one complete diff."""
    path = _scan_baseline_file(root, relative or SCAN_BASELINE_PATH)
    raw = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(raw) > _BASELINE_MAX_BYTES:
        raise ValueError("scan baseline would exceed 2 MiB; existing file unchanged")
    _atomic_text(path, raw.decode("utf-8"), overwrite=True)
    return path


def write_scan_sarif(root: Path, relative: str, document: dict[str, Any]) -> Path:
    """Write the scan's SARIF document through a unique, fsynced temporary."""
    path = _scan_baseline_file(root, relative, "SARIF output")
    _atomic_text(path, json.dumps(document, indent=2, sort_keys=True), overwrite=True)
    return path


def _legacy_static_finding_id(row: dict[str, Any]) -> str:
    """Compute legacy line-dependent SHA-256 matching prior ``_sarif_result`` hash."""

    severity = row.get("severity", "INFO")
    severity = severity if isinstance(severity, str) and len(severity) <= 32 else "INFO"
    rule = row.get("code") or row.get("rule_id") or "FINDING"
    rule = (
        rule
        if isinstance(rule, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", rule)
        else "FINDING"
    )
    msg = row.get("message") or row.get("summary") or row.get("remediation")
    msg_text = msg if isinstance(msg, str) and msg else "Review finding evidence."
    result: dict[str, Any] = {
        "ruleId": rule,
        "level": {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}.get(
            severity.upper(), "note"
        ),
        "message": {
            "text": "".join(c if c.isprintable() else " " for c in msg_text)[:2048]
            or "Review finding evidence."
        },
        "properties": {"originalSeverity": severity},
    }
    path, line = row.get("path"), row.get("line")
    if isinstance(path, str) and path and type(line) is int and line > 0:
        result["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(path, safe="/")},
                    "region": {"startLine": line},
                }
            }
        ]
    return sha256(
        json.dumps(result, sort_keys=True, ensure_ascii=True).encode()
    ).hexdigest()


def _finding_coordinate(row: dict[str, Any], name: str, default: int = 0) -> int:
    value = row.get(name)
    return int(value or default) if isinstance(value, int) else default


def _finding_scan_order(row: dict[str, Any]) -> tuple[str, int, int, str]:
    return (
        str(row.get("path") or ""),
        _finding_coordinate(row, "line"),
        _finding_coordinate(row, "column"),
        str(row.get("code") or row.get("rule_id") or ""),
    )


def _declaration_rename(row, tree, role_pattern):
    """Bind only a standalone literal declaration, optionally returned directly."""
    line = _finding_coordinate(row, "line")
    scope = next(
        (
            node
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.lineno <= line <= node.end_lineno
        ),
        tree,
    )
    if len(scope.body) > 2:
        return None
    match scope.body:
        case [
            ast.Assign(
                targets=[ast.Name(id=name)], value=ast.Constant() as value
            ) as assignment,
            *rest,
        ]:
            pass
        case _:
            return None
    roles = role_pattern.findall(name.lower())
    if (
        assignment.lineno != line
        or assignment.end_lineno != line
        or row.get("facts") != {"name": name}
        or len(roles) != 1
        or not _simple_declaration_use(scope, name, rest)
    ):
        return None
    header = copy.copy(scope)
    header.body = []
    return _finding_sha(
        [
            "factory.declaration-rename.v1",
            row["path"],
            row["code"],
            row.get("message"),
            roles,
            ast.dump(header),
            ast.dump(value),
            bool(rest),
        ]
    )


def _simple_declaration_use(scope, name, rest):
    if any(isinstance(node, ast.arg) and node.arg == name for node in ast.walk(scope)):
        return False
    match rest:
        case []:
            return True
        case [ast.Return(value=ast.Name(id=returned))]:
            return returned == name
    return False


# TypeScript 5.9.3. SHA-256 over sorted filename:sha256 lines (LF), pinned from
# the npm artifact in editors/vscode/package-lock.json. Never load project plugins.
_TS_LIB_DIGEST = "d4243a638a7c78fc4639b3e137d8188614ac86bff506fe3981fece31e70890c7"
_TS_PROGRAM = """
const ts=require('./typescript.js'), fs=require('node:fs');
const names=JSON.parse(fs.readFileSync('inputs.json','utf8'));
const opts={strict:true, noEmit:true, noResolve:true, types:[], skipLibCheck:true,
    target:ts.ScriptTarget.ES2022, lib:['lib.es2022.d.ts'], module:ts.ModuleKind.ESNext};
const program=ts.createProgram(names,opts);
let checked=0;
for(const name of names){
    const source=program.getSourceFile(name);
    if(!source || !ts.isExternalModule(source)) process.exit(2);
    const refs=ts.preProcessFile(source.text);
    if(refs.importedFiles.length || refs.referencedFiles.length ||
       refs.libReferenceDirectives.length || refs.typeReferenceDirectives.length) process.exit(2);
    checked++;
}
const errors=ts.getPreEmitDiagnostics(program);
if(errors.length) process.exit(1);
process.stdout.write('CHECKED:'+checked);
"""


def _isolated_ts_source(name, data):
    return (
        name.endswith(".ts")
        and not name.endswith(".d.ts")
        and 0 < len(data) <= 262144
        and b"\0" not in data
        and b"@ts-" not in data.lower()
    )


def _copy_ts_lib(lib, target):
    """Execute only an authenticated copy in the private session directory."""

    sources = [lib / "typescript.js", *islice(lib.glob("lib*.d.ts"), 101)]
    if len(sources) != 101:
        raise ValueError("Expected the complete TypeScript 5.9.3 library.")
    manifest = []
    for path in sorted(sources, key=lambda p: p.name):
        if (
            not re.fullmatch(r"typescript\.js|lib[a-z0-9.]*\.d\.ts", path.name)
            or not path.is_file()
        ):
            raise ValueError("Invalid TypeScript library member.")
        with path.open("rb") as stream:
            data = stream.read(10000000 if path.name == "typescript.js" else 2500000)
            if stream.read(1):
                raise ValueError("TypeScript library file exceeds bounds.")
        manifest.append(f"{path.name}:{sha256(data).hexdigest()}\n")
        (target / path.name).write_bytes(data)
    if sha256("".join(manifest).encode()).hexdigest() != _TS_LIB_DIGEST:
        raise ValueError("TypeScript library digest mismatch. Restore 5.9.3.")


def _compile_staged_typescript(blobs, root, deadline):
    """Run the operator's pinned Node binary, never source or workspace configuration."""
    from .assembly_process import run_cli_detailed
    from .repo_coordination import _remaining

    lib = Path(os.environ["FACTORY_STAGED_TS_LIB"])
    node = Path(os.environ.get("FACTORY_STAGED_NODE", ""))
    if any(
        not p.is_absolute() or p.resolve().is_relative_to(root.resolve())
        for p in (lib, node)
    ):
        raise ValueError(
            "Set trusted absolute compiler and Node paths outside the project."
        )
    node = node.resolve(strict=True)
    pin = os.environ.get("FACTORY_STAGED_NODE_SHA256")
    if not node.is_file() or not pin or _file_sha(node) != pin:
        raise ValueError("Check the trusted FACTORY_STAGED_NODE_SHA256 pin.")
    with tempfile.TemporaryDirectory(prefix="cf-ts-") as folder:
        target = Path(folder).resolve()
        _copy_ts_lib(lib, target)
        names = []
        for i, raw in enumerate(blobs.values()):
            names.append(f"unit{i}.ts")
            (target / names[-1]).write_bytes(raw)
        (target / "inputs.json").write_text(json.dumps(names), encoding="utf8")
        child = run_cli_detailed(
            str(node),
            [
                "--permission",
                f"--allow-fs-read={target}",
                "--no-global-search-paths",
                "--no-addons",
                "--max-old-space-size=256",
                "-e",
                _TS_PROGRAM,
            ],
            target,
            env={k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ},
            timeout=min(10, _remaining(deadline)),
            max_stream_bytes=4096,
        )
    if (
        not child["ok"]
        or not child["cleanup_confirmed"]
        or child["stdout"] != f"CHECKED:{len(blobs)}".encode()
        or _file_sha(node) != pin
    ):
        raise ValueError(
            "Staged TypeScript verification failed. Check Node permissions, imports and strict type diagnostics."
        )
    return dict(
        state="PASS",
        checked=len(blobs),
        compiler_sha256=_TS_LIB_DIGEST,
        node_sha256=pin,
        profile="isolated-strict-es2022",
        worker_credit=False,
        inputs={p: sha256(data).hexdigest() for p, data in blobs.items()},
    )


def _staged_ts_blobs(root, deadline, paths, scope):
    from .repo_coordination import _check_git, _index_changes, _INDEX_DIFF

    raw = _check_git(root, deadline, *_INDEX_DIFF)
    if sha256(raw).hexdigest() != scope.get("change_sha256"):
        raise ValueError("Staged TypeScript snapshot changed.")
    _, entries = _index_changes(raw)
    objects = dict(entries)
    expected = {p["path"]: p["sha256"] for p in scope["captured"]}
    blobs = {}
    for name in paths:
        if name not in objects or name not in expected:
            raise ValueError("Staged TypeScript capture changed.")
        data = _check_git(root, deadline, "cat-file", "blob", objects[name])
        if sha256(data).hexdigest() != expected[name]:
            raise ValueError("Staged TypeScript content changed.")
        if not _isolated_ts_source(name, data):
            raise ValueError(
                "Review declaration files, suppressed diagnostics and oversized TypeScript inputs separately."
            )
        data.decode("utf8")
        blobs[name] = data
    return blobs


_MARKDOWN_SUFFIXES = frozenset({".md", ".markdown"})
_DOCUMENT_FOLDERS = frozenset({"doc", "docs"})
_DOCUMENT_FILES = frozenset(
    "authors changelog code_of_conduct contributing history license notice readme "
    "roadmap security support".split()
)
_AGENT_WORDS = frozenset(
    """
    agent agents ai chatmode chatmodes claude codex command commands copilot cursor
    gemini hook hooks instruction instructions llm memory mode modes prompt prompts
    qwen rule rules skill skills steering style styles workflow workflows
    """.split()
)


def _is_plain_document(path):
    """Recognize documentation. Any other Markdown may be directing an agent."""
    item = Path(path.lower())
    folders = item.parts[:-1]
    if "." in item.stem or any(part.startswith(".") for part in folders):
        return False
    if _AGENT_WORDS.intersection(re.split(r"[^a-z]+", "/".join([*folders, item.stem]))):
        return False
    return item.stem in _DOCUMENT_FILES or not _DOCUMENT_FOLDERS.isdisjoint(folders)


def _markdown_fully_checked(row, total):
    """Both text checks must have read every document and reported nothing."""
    integrity = row.get("text_integrity") or {}
    structure = row.get("file_policy") or {}
    text = integrity.get("coverage", {}).get("markdown", {})
    counted = {text.get("checked"), structure.get("counts", {}).get("markdown")}
    problems = (
        text.get("failed"),
        integrity.get("omitted_count"),
        structure.get("gaps"),
        structure.get("leads"),
        row["omitted"],
    )
    return counted == {total} and not any(problems)


def discharge_checked_markdown(other, paths, row, policy):
    """Stop asking for a language check on documentation that was fully checked."""
    names = [p for p in paths if Path(p).suffix.lower() in _MARKDOWN_SUFFIXES]
    if policy == "block" or not _markdown_fully_checked(row, len(names)):
        return other
    if not all(map(_is_plain_document, names)):
        return other
    return [suffix for suffix in other if suffix not in _MARKDOWN_SUFFIXES]


def staged_language_gaps(other, paths, row, scan, compiler):
    """Discharge only the matching language check. All other gates remain independent."""
    if compiler and ".ts" in other and os.getenv("FACTORY_STAGED_TS_LIB"):
        root, deadline = compiler
        names = [p for p in paths if Path(p).suffix.lower() == ".ts"]
        if (
            0 < len(names) <= 32
            and not row["omitted"]
            and row["pattern_state"] == "OK"
            and row["pattern_files"] >= len(names)
        ):
            blobs = _staged_ts_blobs(root, deadline, names, scan["staged_scope"])
            row["typescript"] = _compile_staged_typescript(blobs, root, deadline)
            other = [ext for ext in other if ext != ".ts"]
    if other:
        return [
            "Python static coverage excludes "
            + ", ".join(other)
            + ". Run the matching language checks."
        ]
    return []


# The daily worker runs in an isolated interpreter. The parent supplies only the
# pinned package path. Per-request state must never spill into the next reply.
def _worker_peak_bytes() -> int | None:
    try:
        if sys.platform == "win32":
            counters = (ctypes.c_uint32 * 20)()
            if ctypes.windll.psapi.GetProcessMemoryInfo(
                ctypes.c_void_p(-1), ctypes.byref(counters), ctypes.sizeof(counters)
            ):
                return ctypes.c_size_t.from_buffer(counters, 8).value
        elif resource is not None:
            size = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            return size if sys.platform == "darwin" else size * 1024
    except (OSError, AttributeError):
        pass
    return None


def _staged_reply(parser, run_scan, root: str) -> dict:
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            args = parser.parse_args(["scan", "--root", root, "--json", "--staged"])
            rc = int(run_scan(args) or 0)
    except SystemExit as exc:
        rc = exc.code if isinstance(exc.code, int) else 1
    except Exception as exc:
        rc = 1
        err.write(f"{type(exc).__name__}: {exc}\n")
    return {
        "exit_code": rc,
        "stdout": out.getvalue(),
        "stderr": err.getvalue(),
        "peak": _worker_peak_bytes(),
    }


def _serve_staged_scan(add_scan_parser, run_scan) -> None:
    parser = argparse.ArgumentParser()
    add_scan_parser(parser.add_subparsers(dest="cmd"))
    output = sys.stdout
    for line in sys.stdin:
        reply = _staged_reply(parser, run_scan, json.loads(line)["root"])
        print(json.dumps(reply), file=output, flush=True)
