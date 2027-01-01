"""Sealed-intent, supervised device evidence gate for AppForge.

The gate deliberately separates *capture transport* from *release authority*.
It can validate evidence collected with a real device, manually or through a
declared Phone Harness adapter, but it never starts a device session, uses
credentials, invokes a harness, uploads to Apple, or interprets a screenshot
with an LLM.  A device observation only counts when it is bound to a sealed
Oracle intent contract and named human supervision.
"""

from __future__ import annotations

from .contract import bounded_text, require_candidate_identity
from .revenue_evidence import read_receipt, receipt_paths, receipts_by_age

from .contract import write_atomic_json as _atomic_json

import json
import re
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .appforge_oracle import AUTHORITY_SCHEMA as ORACLE_AUTHORITY_SCHEMA
from .appforge_oracle import verify_appforge_oracle_authority
from .appforge_store_media import StoreMediaError, _image_info
from .oracle_firewall import AUTHORITY_ORIGINS, verify_oracle_contract
from .revenueforge import _artifact_local, _artifact_json
from .revenueforge import AUTHORITY, RevenueForgeError
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha
from . import file_sha256 as _file_sha


ENVELOPE_SCHEMA = "factory.appforge.device-reality-intent-envelope.v1"
EVIDENCE_SCHEMA = "factory.appforge.device-reality-evidence.v1"
RECEIPT_SCHEMA = "factory.appforge.device-reality-receipt.v1"
MAX_BYTES = 1_048_576
MAX_CAPTURE_BYTES = 25 * 1_048_576
CANDIDATE_KEYS = ("bundle_identifier", "version", "build_number", "source_commit")
ALLOWED_TRANSPORTS = frozenset({"manual_physical_device", "phone_harness"})


def _text(value: object, field: str, *, limit: int = 500) -> str:
    return bounded_text(
        value,
        field,
        limit=limit,
        error_type=RevenueForgeError,
        code="APPFORGE_DEVICE_REALITY_INVALID",
    )


def _digest(value: object, field: str) -> str:
    result = _text(value, field, limit=64).lower()
    if len(result) != 64 or any(char not in "0123456789abcdef" for char in result):
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_INVALID", f"{field} must be a SHA-256 hex digest"
        )
    return result


def _candidate(value: object, field: str) -> dict[str, str]:
    return require_candidate_identity(
        value,
        field,
        CANDIDATE_KEYS,
        text_fn=_text,
        error_type=RevenueForgeError,
        code="APPFORGE_DEVICE_REALITY_CANDIDATE_INVALID",
        limit=200,
    )


def _local(root: Path, path: Path, *, exists: bool = True) -> Path:
    return _artifact_local(Path(root), path, "APPFORGE_DEVICE_REALITY", exists)


def _read(root: Path, path: Path, schema: str) -> tuple[dict[str, Any], Path]:
    source = _local(root, path)
    value = _artifact_json(source, "APPFORGE_DEVICE_REALITY", MAX_BYTES, schema=schema)
    return value, source


def _write_new(root: Path, path: Path, payload: dict[str, Any]) -> Path:
    target = _local(root, path, exists=False)
    if target.exists():
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_OUTPUT_EXISTS",
            "destination already exists; sealed artifacts are immutable",
        )
    _atomic_json(target, payload)
    return target


def _valid_hash_seal(value: object, schema: str, field: str) -> bool:
    if not isinstance(value, dict) or value.get("schema") != schema:
        return False
    supplied = value.get(field)
    return (
        isinstance(supplied, str)
        and len(supplied) == 64
        and _sha({key: item for key, item in value.items() if key != field}) == supplied
    )


def _rules(contract: dict[str, Any]) -> list[dict[str, str]]:
    selected: list[dict[str, str]] = []
    for group in (
        "requirements",
        "forbidden_behaviors",
        "gates",
        "negative_cases",
        "invariants",
        "tests",
    ):
        for item in contract.get("rules", {}).get(group, []):
            if (
                item.get("effect") in {"blocking", "release"}
                and item.get("origin") in AUTHORITY_ORIGINS
            ):
                selected.append(
                    {
                        "group": group,
                        "id": str(item["id"]),
                        "statement": str(item["statement"]),
                        "source_id": str(item["source_id"]),
                        "origin": str(item["origin"]),
                    }
                )
    if not selected:
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_ORACLE_UNAUTHORIZED",
            "sealed Oracle contract has no human-confirmed or trusted blocking obligations",
        )
    return selected


_VALUE_STEPS = (
    "install",
    "OB1_hook_viewed",
    "OB2_problem_selected",
    "OB3_solution_experienced",
    "first_true_action",
)
_OFFER_STEPS = ("OB5_paywall_presented", "free_trial_start", "purchase")
_JOURNEY_STEPS = (
    *_VALUE_STEPS,
    "signup_completed",
    "OB4_socialproof_viewed",
    *_OFFER_STEPS,
    "OB6_referral_prompted",
)


def _journey_require(valid: bool, reason: str) -> None:
    if not valid:
        raise RevenueForgeError("APPFORGE_ONBOARDING_INVALID", reason)


def _journey_number(value: object, lower: int, upper: int) -> bool:
    return type(value) is int and lower <= value <= upper


def _journey_offer(offer: object) -> None:
    _journey_require(
        isinstance(offer, dict)
        and set(offer) == {"sku", "currency", "price_minor", "trial_days", "period"},
        "Supply the reviewed offer terms only.",
    )
    _journey_require(
        isinstance(offer["sku"], str)
        and bool(re.fullmatch(r"[A-Za-z0-9._-]{1,128}", offer["sku"]))
        and isinstance(offer["currency"], str)
        and bool(re.fullmatch(r"[A-Z]{3}", offer["currency"]))
        and offer["period"] in ("week", "month", "quarter", "year", "lifetime")
        and _journey_number(offer["price_minor"], 1, 10**12)
        and _journey_number(offer["trial_days"], 0, 366),
        "Review the plan, currency, price in minor units, billing period and trial length.",
    )


def _journey_policy(policy, required):
    _journey_require(
        isinstance(policy, dict)
        and set(policy)
        in ({"steps", "max_interactions"}, {"steps", "max_interactions", "offer"}),
        "Declare a reviewed onboarding sequence and interaction limit.",
    )
    steps = policy["steps"]
    _journey_require(
        isinstance(steps, list)
        and len(steps) <= len(_JOURNEY_STEPS)
        and steps[: len(_VALUE_STEPS)] == list(_VALUE_STEPS)
        and steps == [s for s in _JOURNEY_STEPS if s in steps],
        "Start with install, hook, problem, successful solution and first value. Check milestone order.",
    )
    _journey_require(
        _journey_number(policy["max_interactions"], 1, 3),
        "First value must be reachable in one to three interactions.",
    )
    paid = _OFFER_STEPS[0] in steps
    _journey_require(
        paid == ("offer" in policy)
        and (paid or not set(steps).intersection(_OFFER_STEPS)),
        "An offer and its paywall must be reviewed together before trial or purchase.",
    )
    if paid:
        _journey_offer(policy["offer"])
        _journey_require(
            "purchase_and_restore" in required
            and (("free_trial_start" in steps) == (policy["offer"]["trial_days"] > 0))
            and ("free_trial_start" in steps or "purchase" in steps),
            "Require purchase and restore proof and check trial eligibility.",
        )
    return steps


def _journey_step(row, step, policy, previous):
    extra = {
        "OB3_solution_experienced": "completed_success",
        "first_true_action": "interaction_count",
    }
    field = "offer" if step in _OFFER_STEPS else extra.get(step)
    fields = {"event", "at_ms"}
    if field:
        fields.add(field)
    _journey_require(
        isinstance(row, dict) and set(row) == fields and row["event"] == step,
        f"Check the order and allowed fields for {step}. Omit personal and transaction identifiers.",
    )
    _journey_require(
        _journey_number(row["at_ms"], previous + 1, 2**53 - 1),
        f"Use increasing, nonnegative elapsed milliseconds for {step}.",
    )
    if field == "offer":
        _journey_offer(row[field])
        _journey_require(
            row[field] == policy["offer"],
            f"Offer differs from reviewed terms at {step}.",
        )
    elif field == "completed_success":
        _journey_require(
            row[field] is True,
            "Demonstrate a successful solution before counting value.",
        )
    elif field == "interaction_count":
        _journey_require(
            _journey_number(row[field], 1, policy["max_interactions"]),
            "Check the number of interactions before first value.",
        )
    return row["at_ms"]


def onboarding_evidence(contract, evidence, required, findings):
    """Validate one local test journey, never collect or infer production conversions."""
    try:
        policy = contract.get("onboarding")
        steps = _journey_policy(policy, required)
        rows = evidence.get("onboarding")
        _journey_require(
            isinstance(rows, list) and len(rows) == len(steps),
            "Supply exactly one observation per reviewed onboarding milestone.",
        )
        previous = -1
        for row, step in zip(rows, steps, strict=True):
            previous = _journey_step(row, step, policy, previous)
        if "free_trial_start" in steps and "purchase" in steps:
            elapsed = (
                rows[steps.index("purchase")]["at_ms"]
                - rows[steps.index("free_trial_start")]["at_ms"]
            )
            _journey_require(
                elapsed >= policy["offer"]["trial_days"] * 86_400_000,
                "Paid conversion precedes the end of the recorded trial.",
            )
        value = rows[len(_VALUE_STEPS) - 1]
        return {
            "onboarding": {
                "milestones": len(rows),
                "observed_steps": steps,
                "interactions": value["interaction_count"],
                "time_to_value_ms": value["at_ms"] - rows[0]["at_ms"],
                "trace_sha256": _sha(rows),
            }
        }
    except RevenueForgeError as error:
        findings.append({"code": error.code, "detail": str(error)})
        return {}


def _journeys(value: object) -> list[dict[str, str]]:
    if not isinstance(value, list) or not 1 <= len(value) <= 30:
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_JOURNEYS_INVALID",
            "required_journeys must contain 1 through 30 approved journeys",
        )
    result: list[dict[str, str]] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise RevenueForgeError(
                "APPFORGE_DEVICE_REALITY_JOURNEYS_INVALID",
                f"required_journeys[{index}] must be an object",
            )
        result.append(
            {
                "id": _text(item.get("id"), f"required_journeys[{index}].id", limit=96),
                "expected_outcome": _text(
                    item.get("expected_outcome"),
                    f"required_journeys[{index}].expected_outcome",
                ),
                "forbidden_outcome": _text(
                    item.get("forbidden_outcome"),
                    f"required_journeys[{index}].forbidden_outcome",
                ),
            }
        )
    if len({item["id"] for item in result}) != len(result):
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_JOURNEYS_INVALID",
            "required journey ids must be unique",
        )
    return result


def create_device_reality_intent_envelope(
    root: Path,
    oracle_authority_path: Path,
    design_input_path: Path,
    required_journeys: object,
    allowed_transports: object,
    out_path: Path,
) -> dict[str, Any]:
    """Create an immutable AppForge Device Reality envelope from sealed intent authority."""
    workspace = Path(root).resolve()
    authority_raw, authority_source = _read(
        workspace, oracle_authority_path, ORACLE_AUTHORITY_SCHEMA
    )
    candidate = _candidate(authority_raw.get("candidate"), "authority.candidate")
    derived = verify_appforge_oracle_authority(
        workspace, oracle_authority_path, candidate=candidate
    )
    if not derived.get("ok"):
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_ORACLE_BLOCKED",
            "Oracle authority must be current before sealing device intent",
        )
    contract_path = authority_raw.get("contract_path")
    if not isinstance(contract_path, str) or not contract_path.strip():
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_ORACLE_INVALID",
            "authority.contract_path is required",
        )
    contract_result = verify_oracle_contract(workspace, Path(contract_path))
    if not contract_result.get("ok"):
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_ORACLE_BLOCKED",
            "sealed Oracle contract is not current",
        )
    design_source = _local(workspace, design_input_path)
    if design_source.stat().st_size > MAX_BYTES:
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_INPUT_TOO_LARGE", "design input exceeds 1 MiB"
        )
    journeys = _journeys(required_journeys)
    if not isinstance(allowed_transports, list) or not allowed_transports:
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_TRANSPORT_INVALID",
            "allowed_transports must contain an approved capture transport",
        )
    transports = sorted(
        {_text(item, "allowed_transports", limit=64) for item in allowed_transports}
    )
    if any(item not in ALLOWED_TRANSPORTS for item in transports):
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_TRANSPORT_INVALID",
            "allowed_transports contains an unsupported capture transport",
        )
    core: dict[str, Any] = {
        "schema": ENVELOPE_SCHEMA,
        "marker": "APPFORGE_DEVICE_REALITY_INTENT_SEALED",
        "candidate": candidate,
        "user_design_input": {
            "path": design_source.relative_to(workspace).as_posix(),
            "sha256": _file_sha(design_source),
        },
        "oracle_authority": {
            "path": authority_source.relative_to(workspace).as_posix(),
            "sha256": _file_sha(authority_source),
            "receipt_sha256": derived["receipt_sha256"],
        },
        "oracle_contract": {
            "path": contract_result["path"],
            "contract_sha256": contract_result["contract"]["contract_sha256"],
        },
        "approved_by": _text(
            authority_raw.get("human_reviewer"), "authority.human_reviewer", limit=160
        ),
        "required_journeys": journeys,
        "allowed_transports": transports,
        "obligations": _rules(contract_result["contract"]),
        "authority": {
            **AUTHORITY,
            "device_control": False,
            "capture_execution": False,
            "app_store_connect_write": False,
            "testflight_upload": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "Hash-sealed local intent envelope only. It does not operate a device, prove screenshot semantics, access credentials, contact Apple, submit a build, or guarantee approval.",
    }
    envelope = {**core, "envelope_sha256": _sha(core)}
    destination = _write_new(workspace, out_path, envelope)
    return {**envelope, "path": destination.relative_to(workspace).as_posix()}


def _evidence_capture(
    root: Path,
    item: object,
    index: int,
    allowed: dict[str, dict[str, str]],
    transport: str,
) -> tuple[dict[str, str] | None, dict[str, str] | None]:
    error = _capture_binding_error(item, index, transport, allowed)
    if error:
        return None, error
    assert isinstance(item, dict)
    journey = str(item.get("journey") or "").strip()
    expected = allowed[journey]
    path, supplied, error = _capture_file(root, item, index)
    if error:
        return None, error
    assert path is not None and supplied is not None
    error = _capture_observation_error(item, index, expected)
    if error:
        return None, error
    return _capture_record(root, path, supplied, journey, expected, index)


def _capture_binding_error(
    item: object,
    index: int,
    transport: str,
    allowed: dict[str, dict[str, str]],
) -> dict[str, str] | None:
    if not isinstance(item, dict):
        return {
            "code": "APPFORGE_DEVICE_REALITY_CAPTURE_INVALID",
            "detail": f"captures[{index}] must be an object",
        }
    journey = str(item.get("journey") or "").strip()
    if journey not in allowed:
        return {
            "code": "APPFORGE_DEVICE_REALITY_JOURNEY_UNAUTHORIZED",
            "detail": f"captures[{index}] is not a sealed required journey",
        }
    if item.get("transport") != transport:
        return {
            "code": "APPFORGE_DEVICE_REALITY_TRANSPORT_MISMATCH",
            "detail": f"captures[{index}] transport does not match supervised evidence transport",
        }
    return None


def _capture_file(
    root: Path, item: dict[str, Any], index: int
) -> tuple[Path | None, str | None, dict[str, str] | None]:
    try:
        path = _local(
            root, Path(_text(item.get("path"), f"captures[{index}].path", limit=512))
        )
        if path.stat().st_size > MAX_CAPTURE_BYTES:
            raise RevenueForgeError(
                "APPFORGE_DEVICE_REALITY_CAPTURE_TOO_LARGE", "capture exceeds 25 MiB"
            )
        supplied = _digest(item.get("sha256"), f"captures[{index}].sha256")
    except RevenueForgeError as error:
        return None, None, {"code": error.code, "detail": str(error)}
    if _file_sha(path) != supplied:
        return (
            None,
            None,
            {
                "code": "APPFORGE_DEVICE_REALITY_CAPTURE_HASH_MISMATCH",
                "detail": f"captures[{index}] does not match its supplied digest",
            },
        )
    return path, supplied, None


def _capture_observation_error(
    item: dict[str, Any], index: int, expected: dict[str, str]
) -> dict[str, str] | None:
    if (
        item.get("expected_outcome") != expected["expected_outcome"]
        or item.get("forbidden_outcome") != expected["forbidden_outcome"]
    ):
        return {
            "code": "APPFORGE_DEVICE_REALITY_OBSERVATION_UNBOUND",
            "detail": f"captures[{index}] does not preserve the sealed expected and forbidden outcomes",
        }
    if item.get("outcome") != "passed":
        return {
            "code": "APPFORGE_DEVICE_REALITY_OBSERVATION_FAILED",
            "detail": f"captures[{index}] is not a human-confirmed passing observation",
        }
    return None


def _capture_record(
    root: Path,
    path: Path,
    supplied: str,
    journey: str,
    expected: dict[str, str],
    index: int,
) -> tuple[dict[str, str] | None, dict[str, str] | None]:
    try:
        return {
            "journey": journey,
            "path": path.relative_to(root).as_posix(),
            "sha256": supplied,
            "expected_outcome": expected["expected_outcome"],
            "forbidden_outcome": expected["forbidden_outcome"],
        }, None
    except ValueError:
        return None, {
            "code": "APPFORGE_DEVICE_REALITY_PATH_REJECTED",
            "detail": f"captures[{index}] escapes workspace",
        }


def _binding_findings(
    envelope: dict[str, Any], evidence: dict[str, Any], candidate: dict[str, str]
) -> list[dict[str, str]]:
    checks = (
        (
            _candidate(evidence.get("candidate"), "evidence.candidate") == candidate,
            "APPFORGE_DEVICE_REALITY_CANDIDATE_MISMATCH",
            "device evidence is not bound to the sealed candidate",
        ),
        (
            evidence.get("intent_envelope_sha256") == envelope["envelope_sha256"],
            "APPFORGE_DEVICE_REALITY_INTENT_MISMATCH",
            "device evidence does not name the sealed intent envelope",
        ),
        (
            evidence.get("user_design_input_sha256")
            == envelope["user_design_input"]["sha256"],
            "APPFORGE_DEVICE_REALITY_DESIGN_MISMATCH",
            "device evidence is not bound to the reviewed user design input",
        ),
    )
    return [
        {"code": code, "detail": detail}
        for passed, code, detail in checks
        if not passed
    ]


def _current_intent_binding_findings(
    workspace: Path, envelope: dict[str, Any], candidate: dict[str, str]
) -> list[dict[str, str]]:
    """Make an old envelope unusable after any source-of-authority changes."""
    findings: list[dict[str, str]] = []
    try:
        design = _local(
            workspace,
            Path(
                _text(
                    envelope["user_design_input"].get("path"),
                    "envelope.user_design_input.path",
                    limit=512,
                )
            ),
        )
        if _file_sha(design) != _digest(
            envelope["user_design_input"].get("sha256"),
            "envelope.user_design_input.sha256",
        ):
            findings.append(
                {
                    "code": "APPFORGE_DEVICE_REALITY_DESIGN_SOURCE_STALE",
                    "detail": "reviewed user design input changed after the intent envelope was sealed",
                }
            )
    except (KeyError, TypeError, RevenueForgeError, OSError):
        findings.append(
            {
                "code": "APPFORGE_DEVICE_REALITY_DESIGN_SOURCE_INVALID",
                "detail": "reviewed user design input cannot be revalidated",
            }
        )
    try:
        authority = envelope["oracle_authority"]
        authority_path = _local(
            workspace,
            Path(
                _text(
                    authority.get("path"), "envelope.oracle_authority.path", limit=512
                )
            ),
        )
        if _file_sha(authority_path) != _digest(
            authority.get("sha256"), "envelope.oracle_authority.sha256"
        ):
            findings.append(
                {
                    "code": "APPFORGE_DEVICE_REALITY_ORACLE_AUTHORITY_STALE",
                    "detail": "Oracle authority changed after the intent envelope was sealed",
                }
            )
        derived = verify_appforge_oracle_authority(
            workspace, authority_path, candidate=candidate
        )
        if not derived.get("ok") or derived.get("receipt_sha256") != authority.get(
            "receipt_sha256"
        ):
            findings.append(
                {
                    "code": "APPFORGE_DEVICE_REALITY_ORACLE_AUTHORITY_STALE",
                    "detail": "current Oracle authority no longer matches the sealed authority receipt",
                }
            )
    except (KeyError, TypeError, RevenueForgeError, OSError, ValueError):
        findings.append(
            {
                "code": "APPFORGE_DEVICE_REALITY_ORACLE_AUTHORITY_INVALID",
                "detail": "Oracle authority cannot be revalidated",
            }
        )
    try:
        contract = envelope["oracle_contract"]
        result = verify_oracle_contract(
            workspace,
            Path(
                _text(contract.get("path"), "envelope.oracle_contract.path", limit=512)
            ),
        )
        if not result.get("ok") or result.get("contract", {}).get(
            "contract_sha256"
        ) != contract.get("contract_sha256"):
            findings.append(
                {
                    "code": "APPFORGE_DEVICE_REALITY_ORACLE_CONTRACT_STALE",
                    "detail": "Oracle contract no longer matches the sealed intent envelope",
                }
            )
    except (KeyError, TypeError, RevenueForgeError, OSError, ValueError):
        findings.append(
            {
                "code": "APPFORGE_DEVICE_REALITY_ORACLE_CONTRACT_INVALID",
                "detail": "Oracle contract cannot be revalidated",
            }
        )
    return findings


def _supervision_findings(
    envelope: dict[str, Any], supervision: object
) -> list[dict[str, str]]:
    approved = (
        isinstance(supervision, dict)
        and supervision.get("approved_by") == envelope["approved_by"]
        and supervision.get("human_present") is True
        and bool(str(supervision.get("approved_at") or "").strip())
    )
    if approved:
        return []
    return [
        {
            "code": "APPFORGE_DEVICE_REALITY_SUPERVISION_REQUIRED",
            "detail": "a named envelope approver must confirm supervised device observation",
        }
    ]


def _transport_findings(
    envelope: dict[str, Any], transport: object
) -> tuple[str, list[dict[str, str]]]:
    kind = (
        str(transport.get("kind") or "").strip() if isinstance(transport, dict) else ""
    )
    authorized = (
        isinstance(transport, dict)
        and kind in envelope["allowed_transports"]
        and transport.get("user_authorized") is True
    )
    if not isinstance(transport, dict):
        finding = {
            "code": "APPFORGE_DEVICE_REALITY_TRANSPORT_INVALID",
            "detail": "evidence.transport must declare an approved capture transport",
        }
    elif not authorized:
        finding = {
            "code": "APPFORGE_DEVICE_REALITY_TRANSPORT_UNAUTHORIZED",
            "detail": "capture transport is not sealed and explicitly user-authorized",
        }
    else:
        return kind, []
    return kind, [finding]


def _supervision_and_transport(
    envelope: dict[str, Any], evidence: dict[str, Any]
) -> tuple[dict[str, Any] | None, str, list[dict[str, str]]]:
    supervision = evidence.get("supervision")
    kind, transport_findings = _transport_findings(envelope, evidence.get("transport"))
    findings = _supervision_findings(envelope, supervision) + transport_findings
    return supervision if isinstance(supervision, dict) else None, kind, findings


def _capture_evidence(
    workspace: Path, envelope: dict[str, Any], evidence: dict[str, Any], transport: str
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    allowed = {item["id"]: item for item in envelope["required_journeys"]}
    raw_captures = evidence.get("captures")
    if not isinstance(raw_captures, list):
        return [], [
            {
                "code": "APPFORGE_DEVICE_REALITY_CAPTURE_INVALID",
                "detail": "captures must be an array",
            }
        ]
    captures: list[dict[str, str]] = []
    findings: list[dict[str, str]] = []
    for index, item in enumerate(raw_captures):
        capture, finding = _evidence_capture(workspace, item, index, allowed, transport)
        if finding:
            findings.append(finding)
        elif capture:
            captures.append(capture)
    ids = [item["journey"] for item in captures]
    if set(ids) != set(allowed) or len(ids) != len(set(ids)):
        findings.append(
            {
                "code": "APPFORGE_DEVICE_REALITY_JOURNEYS_INCOMPLETE",
                "detail": "every sealed journey must have exactly one passing, hash-valid capture",
            }
        )
    return captures, findings


def verify_device_reality(
    root: Path, envelope_path: Path, evidence_path: Path, out_path: Path
) -> dict[str, Any]:
    """Fail closed unless supervised captures preserve a sealed AppForge intent envelope."""
    workspace = Path(root).resolve()
    envelope, envelope_source = _read(workspace, envelope_path, ENVELOPE_SCHEMA)
    if not _valid_hash_seal(envelope, ENVELOPE_SCHEMA, "envelope_sha256"):
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_ENVELOPE_TAMPERED",
            "intent envelope hash is invalid",
        )
    evidence, evidence_source = _read(workspace, evidence_path, EVIDENCE_SCHEMA)
    candidate = _candidate(envelope.get("candidate"), "envelope.candidate")
    findings = _binding_findings(envelope, evidence, candidate)
    findings.extend(_current_intent_binding_findings(workspace, envelope, candidate))
    supervision, transport_kind, authority_findings = _supervision_and_transport(
        envelope, evidence
    )
    captures, capture_findings = _capture_evidence(
        workspace, envelope, evidence, transport_kind
    )
    findings.extend(authority_findings)
    findings.extend(capture_findings)
    ready = not findings
    core: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "marker": "APPFORGE_DEVICE_REALITY_READY"
        if ready
        else "APPFORGE_DEVICE_REALITY_BLOCKED",
        "ok": ready,
        "action_summary": "Verify user-supervised, hash-valid device captures against one sealed intent envelope, exact candidate, approved journeys, forbidden outcomes, user-design digest, and capture transport without operating a device or contacting Apple.",
        "candidate": candidate,
        "intent_envelope": {
            "path": envelope_source.relative_to(workspace).as_posix(),
            "envelope_sha256": envelope["envelope_sha256"],
        },
        "evidence_source": {
            "path": evidence_source.relative_to(workspace).as_posix(),
            "sha256": _file_sha(evidence_source),
        },
        "transport": {
            "kind": transport_kind,
            "observed_by_human": bool(
                isinstance(supervision, dict)
                and supervision.get("human_present") is True
            ),
        },
        "captures": captures,
        "findings": findings,
        "authority": {
            **AUTHORITY,
            "device_control": False,
            "capture_execution": False,
            "app_store_connect_write": False,
            "testflight_upload": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "Local hash-and-metadata validation only. It does not run Phone Harness or another device tool, authenticate a real device, inspect screenshot semantics, prove all device behavior, submit to Apple, or guarantee App Review approval.",
    }
    receipt = {**core, "receipt_sha256": _sha(core)}
    destination = _write_new(workspace, out_path, receipt)
    return {**receipt, "path": destination.relative_to(workspace).as_posix()}


def device_reality_projection(
    root: Path, *, inventory: tuple[Path, ...] | None = None
) -> dict[str, Any]:
    """Read hash-valid Device Reality receipts without touching a device or candidate."""
    workspace = Path(root).resolve()
    current: list[dict[str, Any]] = []
    invalid: list[str] = []
    base = workspace / ".factory" / "appforge"
    if base.exists():
        for path in receipts_by_age(
            receipt_paths(workspace, "*device-reality*.json", inventory)
        )[-100:]:
            try:
                value = read_receipt(workspace, path)
                if _valid_hash_seal(value, RECEIPT_SCHEMA, "receipt_sha256"):
                    current.append(
                        {
                            "path": path.relative_to(workspace).as_posix(),
                            "marker": value.get("marker"),
                            "ok": value.get("ok"),
                            "candidate": value.get("candidate"),
                            "receipt_sha256": value.get("receipt_sha256"),
                        }
                    )
                elif value.get("schema") == RECEIPT_SCHEMA:
                    invalid.append(path.relative_to(workspace).as_posix())
            except (
                OSError,
                UnicodeDecodeError,
                json.JSONDecodeError,
                TypeError,
                ValueError,
            ):
                invalid.append(path.relative_to(workspace).as_posix())
    return {
        "schema": "factory.appforge.device-reality-projection.v1",
        "marker": "APPFORGE_DEVICE_REALITY_READ_ONLY",
        "current_count": len(current),
        "invalid_count": len(invalid),
        "latest": current[-1] if current else None,
        "invalid": invalid,
        "authority": {
            **AUTHORITY,
            "device_control": False,
            "capture_execution": False,
            "app_store_connect_write": False,
            "testflight_upload": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "Read-only local receipt status; not device control, a device test, Apple submission, or Apple approval.",
    }


DEVICE_FIRST_PROOF_SCHEMA = "factory.appforge.device-first-proof.v1"
DEVICE_FIRST_PROOF_APPROVAL_SCHEMA = "factory.appforge.device-first-proof-approval.v1"
DEVICE_FIRST_PROOF_RECEIPT_SCHEMA = "factory.appforge.device-first-proof-receipt.v1"
ANDROID_OBSERVATION_SCHEMA = "factory.appforge.android-instrumentation-observation.v1"
_DEVICE_TEST_RUNNERS = {
    "ios": {"xcuitest", "maestro", "detox"},
    "android": {"espresso", "maestro", "detox", "android-instrumentation"},
}
_DEVICE_PROOF_PHASES = ("baseline", "mutant", "restore")
_MAX_BUILD_BYTES = 1024 * MAX_BYTES


def _proof_require(condition: bool, detail: str) -> None:
    if not condition:
        raise RevenueForgeError("APPFORGE_DEVICE_FIRST_PROOF_INVALID", detail)


def _proof_time(value: object) -> datetime:
    try:
        moment = datetime.fromisoformat(
            _text(value, "timestamp").replace("Z", "+00:00")
        )
        if moment.utcoffset() is not None:
            return moment
    except ValueError:
        pass
    raise RevenueForgeError(
        "APPFORGE_DEVICE_FIRST_PROOF_INVALID", "timestamp must include a timezone"
    )


def _proof_artifact(
    root: Path, value: object, label: str, *, limit: int = MAX_CAPTURE_BYTES
) -> tuple[Path, str]:
    _proof_require(isinstance(value, dict), f"{label} must be an artifact reference")
    assert isinstance(value, dict)
    path = _local(root, Path(_text(value.get("path"), f"{label}.path", limit=512)))
    digest = _digest(value.get("sha256"), f"{label}.sha256")
    _proof_require(
        0 < path.stat().st_size <= limit, f"{label} artifact size is invalid"
    )
    _proof_require(_file_sha(path) == digest, f"{label} artifact digest differs")
    return path, digest


def _device_xml(raw: bytes) -> ElementTree.Element:
    xml = raw.decode("utf-8-sig")
    _proof_require(
        "<!DOCTYPE" not in xml.upper() and "<!ENTITY" not in xml.upper(),
        "XML must omit DTD and entity declarations",
    )
    return ElementTree.fromstring(xml)


def _device_junit_outcome(
    path: Path, digest: str, classname: str, name: str, assertion: str
) -> str:
    with path.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    _proof_require(
        len(raw) <= MAX_BYTES and sha256(raw).hexdigest() == digest,
        "JUnit result changed or exceeds 1 MiB",
    )
    try:
        tree = _device_xml(raw)
    except (ElementTree.ParseError, UnicodeError) as error:
        raise RevenueForgeError(
            "APPFORGE_DEVICE_FIRST_PROOF_INVALID",
            "JUnit result must be valid UTF-8 XML",
        ) from error
    _proof_require(tree.tag in {"testsuites", "testsuite"}, "invalid JUnit result root")
    cases = list(tree.iter("testcase"))
    if len(cases) != 1 or (cases[0].get("classname"), cases[0].get("name")) != (
        classname,
        name,
    ):
        return "test_selection_incomplete"
    case = cases[0]
    if case.find("error") is not None or case.find("skipped") is not None:
        return "test_incomplete"
    failures = case.findall("failure")
    if not failures:
        return "passed"
    if (
        len(failures) == 1
        and failures[0].get("message") == f"APPFORGE_ASSERTION:{assertion}"
    ):
        return "named_assertion_failed"
    return "other_failure"


def _device_accessibility_tree(raw: bytes) -> bool:
    if raw.removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"<"):
        tree = _device_xml(raw)
        return tree.tag in {
            "hierarchy",
            "node",
            "accessibility",
            "accessibility-tree",
        } and (bool(tree.attrib) or len(tree) > 0)
    tree = json.loads(raw)
    return isinstance(tree, dict) and bool(
        tree.keys() & {"role", "AXRole", "type", "class", "children", "nodes", "root"}
    )


def _device_oracle_digest(root: Path, name: str, value: object, purpose: str) -> str:
    limit = MAX_CAPTURE_BYTES if name == "screenshot" else MAX_BYTES
    path, digest = _proof_artifact(root, value, f"{name} {purpose}", limit=limit)
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    _proof_require(len(raw) <= limit, f"{name} {purpose} exceeds the size limit")
    _proof_require(
        sha256(raw).hexdigest() == digest, f"{name} {purpose} changed during validation"
    )
    try:
        if name == "screenshot":
            _image_info(path, raw)
        else:
            _proof_require(
                _device_accessibility_tree(raw),
                f"{name} {purpose} has invalid tree shape",
            )
    except (
        StoreMediaError,
        ElementTree.ParseError,
        UnicodeError,
        ValueError,
        RecursionError,
    ) as error:
        raise RevenueForgeError(
            "APPFORGE_DEVICE_FIRST_PROOF_INVALID",
            f"{name} {purpose} has invalid artifact format",
        ) from error
    return digest


def _device_proof_oracles(
    root: Path, approved: object, observed: object
) -> dict[str, dict[str, Any]]:
    if approved is None and observed is None:
        return {}
    _proof_require(
        isinstance(approved, dict)
        and isinstance(observed, dict)
        and bool(approved)
        and set(approved) == set(observed)
        and set(approved) <= {"screenshot", "accessibility_tree"},
        "oracle observations must match approved oracle categories",
    )
    assert isinstance(approved, dict) and isinstance(observed, dict)
    results = {}
    for name, reference in sorted(approved.items()):
        expected = _device_oracle_digest(root, name, reference, "reference")
        actual = _device_oracle_digest(root, name, observed[name], "observation")
        results[name] = {
            "comparison": "exact_artifact_bytes",
            "reference_sha256": expected,
            "observed_sha256": actual,
            "matches": expected == actual,
        }
    return results


def _device_proof_run_outcome(
    path: Path, digest: str, test: dict[str, str], returncode: int
) -> str:
    outcome = _device_junit_outcome(
        path, digest, test["classname"], test["name"], test["assertion"]
    )
    if {"passed": returncode == 0, "named_assertion_failed": returncode != 0}.get(
        outcome, True
    ):
        return outcome
    return "runner_result_inconsistent"


def _android_observation(
    root: Path, run: dict, binary: str, assertion: str, outcome: str
) -> str:
    observation, digest = _proof_artifact(
        root, run.get("native_observation"), "native observation", limit=MAX_BYTES
    )
    record, observed_digest = _artifact_json(
        observation,
        "APPFORGE_DEVICE_FIRST_PROOF",
        MAX_BYTES,
        schema=ANDROID_OBSERVATION_SCHEMA,
        include_digest=True,
    )
    _proof_require(
        observed_digest == digest
        and record.get("run_id") == run["run_id"]
        and record.get("device_id") == run["device_id"]
        and record.get("installed_before_sha256") == binary
        and record.get("installed_after_sha256") == binary,
        "Android observation disagrees with the run or installed build",
    )
    transcript, transcript_digest = _proof_artifact(
        root, record.get("transcript"), "instrumentation transcript", limit=MAX_BYTES
    )
    with transcript.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    _proof_require(
        sha256(raw).hexdigest() == transcript_digest,
        "Android instrumentation transcript changed during verification",
    )
    lines = raw.decode("utf-8").splitlines()
    codes = [line for line in lines if line.startswith("INSTRUMENTATION_CODE:")]
    run_ids = [
        line for line in lines if line.startswith("INSTRUMENTATION_RESULT: run_id=")
    ]
    prefix = f"INSTRUMENTATION_RESULT: {assertion}="
    statuses = [line.removeprefix(prefix) for line in lines if line.startswith(prefix)]
    observed = {"passed": ["passed"], "named_assertion_failed": ["failed"]}.get(outcome)
    _proof_require(
        codes == ["INSTRUMENTATION_CODE: -1"]
        and run_ids == [f"INSTRUMENTATION_RESULT: run_id={run['run_id']}"]
        and observed is not None
        and statuses == observed,
        "Android instrumentation transcript disagrees with the named test outcome",
    )
    return digest


def _device_proof_records(
    root: Path,
    runs: list[dict[str, Any]],
    device: dict[str, str],
    test: dict[str, str],
    source_digests: dict[str, str],
    binary_digests: dict[str, str],
    approved_time: datetime,
    runner: str,
) -> list[dict[str, Any]]:
    records = []
    report_paths = set()
    report_digests = set()
    previous_end = approved_time
    for phase, run in zip(_DEVICE_PROOF_PHASES, runs, strict=True):
        _proof_require(
            isinstance(run, dict) and run.get("phase") == phase,
            "run phases must be baseline, mutant, restore",
        )
        run_id = _text(run.get("run_id"), f"{phase}.run_id", limit=160)
        started = _proof_time(run.get("started_at"))
        finished = _proof_time(run.get("finished_at"))
        _proof_require(
            previous_end < started < finished, f"{phase} timestamp order differs"
        )
        previous_end = finished
        build = "baseline" if phase == "restore" else phase
        _, binary_sha = _proof_artifact(
            root, run.get("binary"), f"{phase}.binary", limit=_MAX_BUILD_BYTES
        )
        _, source_sha = _proof_artifact(
            root,
            run.get("source_snapshot"),
            f"{phase}.source_snapshot",
            limit=_MAX_BUILD_BYTES,
        )
        _proof_require(
            binary_sha == binary_digests[build]
            and source_sha == source_digests[build]
            and run.get("device_id") == device["id"]
            and run.get("device_kind") == device["kind"]
            and run.get("os_version") == device["os_version"],
            f"{phase} device, source, or installed binary differs",
        )
        report, report_sha = _proof_artifact(
            root, run.get("report"), f"{phase}.report", limit=MAX_BYTES
        )
        _proof_require(
            report not in report_paths and report_sha not in report_digests,
            "each phase requires a distinct report path and digest",
        )
        report_paths.add(report)
        report_digests.add(report_sha)
        returncode = run.get("returncode")
        _proof_require(
            type(returncode) is int and 0 <= returncode <= 65535,
            "runner returncode is invalid",
        )
        outcome = _device_proof_run_outcome(report, report_sha, test, returncode)
        native = (
            _android_observation(root, run, binary_sha, test["assertion"], outcome)
            if runner == "android-instrumentation"
            else None
        )
        records.append(
            {
                "phase": phase,
                "run_id": run_id,
                "started_at": started.isoformat(),
                "finished_at": finished.isoformat(),
                "report_sha256": report_sha,
                "binary_sha256": binary_sha,
                "source_sha256": source_sha,
                "returncode": returncode,
                "outcome": outcome,
                **({"native_observation_sha256": native} if native else {}),
            }
        )
    _proof_require(
        len({run["run_id"] for run in records}) == 3, "run IDs must be distinct"
    )
    return records


def verify_device_first_proof(
    root: Path, path: Path, *, expected_sha256: str | None = None
) -> dict[str, Any]:
    """Verify imported device runs and produce a read-only sealed receipt."""
    root = Path(root).resolve()
    source = _local(root, path)
    evidence, evidence_sha = _artifact_json(
        source,
        "APPFORGE_DEVICE_REALITY",
        MAX_BYTES,
        schema=DEVICE_FIRST_PROOF_SCHEMA,
        include_digest=True,
    )
    if expected_sha256 is not None:
        _proof_require(
            evidence_sha == _digest(expected_sha256, "expected_sha256"),
            "evidence digest differs",
        )
    approval_path, approval_sha = _proof_artifact(
        root, evidence.get("approval"), "approval", limit=MAX_BYTES
    )
    approval, parsed_approval_sha = _artifact_json(
        approval_path,
        "APPFORGE_DEVICE_REALITY",
        MAX_BYTES,
        schema=DEVICE_FIRST_PROOF_APPROVAL_SCHEMA,
        include_digest=True,
    )
    _proof_require(
        parsed_approval_sha == approval_sha, "approval changed during verification"
    )
    candidate = _candidate(approval.get("candidate"), "approval.candidate")
    platform = _text(approval.get("platform"), "approval.platform")
    runner = _text(approval.get("runner"), "approval.runner")
    _proof_require(
        runner in _DEVICE_TEST_RUNNERS.get(platform, ()),
        "runner is incompatible with platform",
    )
    classname = _text(approval.get("test_classname"), "approval.test_classname")
    test_name = _text(approval.get("test_name"), "approval.test_name")
    assertion = _text(approval.get("assertion"), "approval.assertion")
    reviewer = _text(approval.get("approved_by"), "approval.approved_by")
    approved_time = _proof_time(approval.get("approved_at"))
    source_digests = {
        phase: _digest(
            approval.get(f"{phase}_source_sha256"), f"approval.{phase}_source_sha256"
        )
        for phase in ("baseline", "mutant")
    }
    binary_digests = {
        phase: _digest(
            approval.get(f"{phase}_binary_sha256"), f"approval.{phase}_binary_sha256"
        )
        for phase in ("baseline", "mutant")
    }
    _proof_require(
        len(set(source_digests.values())) == len(set(binary_digests.values())) == 2,
        "approved mutant requires distinct source and binary digests",
    )
    _proof_require(
        _candidate(evidence.get("candidate"), "evidence.candidate") == candidate
        and evidence.get("platform") == platform
        and evidence.get("runner") == runner,
        "evidence candidate, platform, and runner must match approval",
    )
    device = _text(evidence.get("device_id"), "device_id", limit=160)
    os_version = _text(evidence.get("os_version"), "os_version", limit=80)
    device_kind = _text(evidence.get("device_kind"), "device_kind")
    _proof_require(
        device_kind in {"physical", "virtual"},
        "device_kind must be physical or virtual",
    )
    runs = evidence.get("runs")
    _proof_require(
        isinstance(runs, list) and len(runs) == 3,
        "exactly three ordered runs are required",
    )
    device_profile = {"id": device, "kind": device_kind, "os_version": os_version}
    test = {"classname": classname, "name": test_name, "assertion": assertion}
    records = _device_proof_records(
        root,
        runs,
        device_profile,
        test,
        source_digests,
        binary_digests,
        approved_time,
        runner,
    )
    oracles = _device_proof_oracles(
        root, approval.get("oracles"), runs[-1].get("oracles")
    )
    baseline, mutant, restore = (record["outcome"] for record in records)
    status = "INCOMPLETE"
    if baseline == restore == "passed":
        status = {"named_assertion_failed": "CAUGHT", "passed": "MISSED"}.get(
            mutant, status
        )
    oracle_pass = all(item["matches"] for item in oracles.values())
    core = {
        "schema": DEVICE_FIRST_PROOF_RECEIPT_SCHEMA,
        "marker": f"APPFORGE_DEVICE_FIRST_PROOF_{status}",
        "ok": status == "CAUGHT" and oracle_pass,
        "status": status,
        "evidence_sha256": evidence_sha,
        "approval_sha256": approval_sha,
        **(
            {
                "mutation_sha256": _digest(
                    approval["mutation_sha256"], "approval.mutation_sha256"
                )
            }
            if "mutation_sha256" in approval
            else {}
        ),
        "approved_by": reviewer,
        "candidate": candidate,
        "platform": platform,
        "runner": runner,
        "device": device_profile,
        "test": test,
        "runs": records,
        "oracles": oracles,
        "authority": {**AUTHORITY, "device_control": False, "capture_execution": False},
        "claim_boundary": "Imported results and local artifact bytes; device and build installation identities are supplied by the evidence producer.",
    }
    return {**core, "receipt_sha256": _sha(core)}


PHYSICAL_RELEASE_MATRIX_SCHEMA = "factory.appforge.physical-release-matrix.v1"
_PHYSICAL_JOURNEYS = frozenset({"upgrade", "offline", "accessibility", "rollback"})
_PHYSICAL_RUNNERS = {"ios": "xcuitest", "android": "android-instrumentation"}


def _matrix_require(condition: bool, detail: str) -> None:
    if not condition:
        raise RevenueForgeError("APPFORGE_PHYSICAL_RELEASE_MATRIX_BLOCKED", detail)


def _physical_inventory(
    root: Path, platform: str, value: object
) -> tuple[str, set[str]]:
    path, digest = _proof_artifact(
        root, value, f"{platform} device inventory", limit=MAX_BYTES
    )
    with path.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    _matrix_require(
        len(raw) <= MAX_BYTES and sha256(raw).hexdigest() == digest,
        f"{platform}: inventory changed",
    )
    if platform == "ios":
        # xctrace list devices separates physical devices and simulators.
        devices = (
            raw.decode("utf-8-sig").partition("== Devices ==")[2].split("==", 1)[0]
        )
        ids = {
            match.lower()
            for match in re.findall(
                r"\(([0-9a-f]{8}-[0-9a-f]{16}|[0-9a-f]{40})\)\s*$",
                devices,
                flags=re.I | re.M,
            )
        }
    else:
        devices = raw.decode("utf-8-sig").partition("List of devices attached")[2]
        ids = {
            line[0]
            for line in map(str.split, devices.splitlines())
            if len(line) > 2
            and line[1] == "device"
            and not line[0].startswith("emulator-")
            and any(field.startswith("usb:") for field in line[2:])
        }
    _matrix_require(
        bool(ids), f"{platform}: physical device inventory is missing or empty"
    )
    return digest, ids


def _matrix_billing_policy(
    rows: dict, candidate: dict[str, str], expected_sha256: str | None
) -> dict[str, dict[str, str]]:
    exemptions = {}
    for platform, row in sorted(rows.items()):
        _matrix_require(isinstance(row, dict), f"{platform}: platform row missing")
        billing = row.get("billing")
        _matrix_require(
            type(billing) is bool, f"{platform}: declare billing applicability"
        )
        if billing:
            continue
        _matrix_require(
            expected_sha256 is not None,
            f"{platform}: billing proof is required without an externally pinned billing policy",
        )
        exemption = row.get("billing_exemption")
        artifact = row.get("artifact")
        _matrix_require(
            isinstance(exemption, dict), f"{platform}: billing exemption missing"
        )
        _matrix_require(
            isinstance(artifact, dict), f"{platform}: release artifact missing"
        )
        exemptions[platform] = {
            "artifact_sha256": _digest(
                artifact.get("sha256"), f"{platform}.artifact.sha256"
            ),
            "reviewed_by": _text(
                exemption.get("reviewed_by"),
                f"{platform}.billing_exemption.reviewed_by",
            ),
            "reason": _text(
                exemption.get("reason"), f"{platform}.billing_exemption.reason"
            ),
        }
    if expected_sha256 is not None:
        _matrix_require(
            _sha({"candidate": candidate, "exemptions": exemptions})
            == _digest(expected_sha256, "billing_policy_sha256"),
            "billing policy digest differs from its externally approved pin",
        )
    return exemptions


def _matrix_platform(
    root: Path,
    platform: str,
    row: dict,
    candidate: dict[str, str],
    billing_exemption: dict[str, str] | None,
) -> dict[str, Any]:
    required = (
        {*_PHYSICAL_JOURNEYS, "billing"}
        if billing_exemption is None
        else _PHYSICAL_JOURNEYS
    )
    proofs = row.get("proofs")
    _matrix_require(
        isinstance(proofs, dict) and set(proofs) == required,
        f"{platform}: provide exactly these journeys: {', '.join(sorted(required))}",
    )
    _, binary = _proof_artifact(
        root,
        row.get("artifact"),
        f"{platform} release artifact",
        limit=_MAX_BUILD_BYTES,
    )
    inventory, device_ids = _physical_inventory(root, platform, row.get("inventory"))
    journeys = {}
    for journey, ref in sorted(proofs.items()):
        label = f"{platform}/{journey}"
        path, digest = _proof_artifact(root, ref, label, limit=MAX_BYTES)
        proof = verify_device_first_proof(root, path, expected_sha256=digest)
        device_id = proof["device"]["id"]
        _matrix_require(
            proof["ok"]
            and proof["candidate"] == candidate
            and proof["platform"] == platform
            and proof["runner"] == _PHYSICAL_RUNNERS[platform]
            and proof["device"]["kind"] == "physical"
            and (device_id.lower() if platform == "ios" else device_id) in device_ids
            and proof["test"]["assertion"] == journey
            and proof["runs"][0]["binary_sha256"]
            == proof["runs"][-1]["binary_sha256"]
            == binary
            and (
                journey != "accessibility" or "accessibility_tree" in proof["oracles"]
            ),
            f"{label}: CAUGHT proof, candidate, release artifact, native device, or journey does not match",
        )
        journeys[journey] = proof["receipt_sha256"]
    return {
        "artifact_sha256": binary,
        "inventory_sha256": inventory,
        "proofs": journeys,
        **({"billing_exemption": billing_exemption} if billing_exemption else {}),
    }


def verify_physical_release_matrix(
    root: Path, path: Path, *, billing_policy_sha256: str | None = None
) -> dict[str, Any]:
    """Replay hash-pinned physical iOS and Android qualification from local inputs."""
    root = Path(root).resolve()
    platforms: dict[str, Any] = {}
    candidate: dict[str, str] = {}
    matrix_sha256 = None
    finding = None
    try:
        source = _local(root, path)
        matrix, matrix_sha256 = _artifact_json(
            source,
            "APPFORGE_DEVICE_REALITY",
            MAX_BYTES,
            schema=PHYSICAL_RELEASE_MATRIX_SCHEMA,
            include_digest=True,
        )
        candidate = _candidate(matrix.get("candidate"), "matrix.candidate")
        _matrix_require(
            bool(
                re.fullmatch(
                    r"[0-9a-f]{40}(?:[0-9a-f]{24})?", candidate["source_commit"]
                )
            ),
            "candidate needs a full source commit",
        )
        rows = matrix.get("platforms")
        _matrix_require(
            isinstance(rows, dict) and set(rows) == set(_PHYSICAL_RUNNERS),
            "matrix requires both iOS and Android rows",
        )
        exemptions = _matrix_billing_policy(rows, candidate, billing_policy_sha256)
        for platform in sorted(_PHYSICAL_RUNNERS):
            platforms[platform] = _matrix_platform(
                root, platform, rows[platform], candidate, exemptions.get(platform)
            )
        _matrix_require(
            platforms["ios"]["artifact_sha256"]
            != platforms["android"]["artifact_sha256"],
            "iOS and Android must bind distinct release artifacts",
        )
    except (RevenueForgeError, OSError, ValueError) as exc:
        finding = {
            "code": getattr(exc, "code", "APPFORGE_PHYSICAL_RELEASE_MATRIX_INVALID"),
            "detail": str(exc),
        }
    core = {
        "schema": "factory.appforge.physical-release-matrix-receipt.v1",
        "marker": "APPFORGE_PHYSICAL_RELEASE_MATRIX_BLOCKED"
        if finding
        else "APPFORGE_PHYSICAL_RELEASE_MATRIX_READY",
        "ok": finding is None,
        "matrix_sha256": matrix_sha256,
        "billing_policy_sha256": billing_policy_sha256,
        "candidate": candidate,
        "platforms": platforms,
        "findings": [finding] if finding else [],
        "authority": {**AUTHORITY, "device_control": False, "capture_execution": False},
        "claim_boundary": "Replay of imported native runs and device inventory. The producer supplies device identity and test observations.",
    }
    return {**core, "receipt_sha256": _sha(core)}


def _matrix_mutation_proof(
    root: Path,
    platform: str,
    row: dict,
    qualification: dict,
    candidate: dict,
    mutation: dict,
    ref: object,
) -> dict:
    path, digest = _proof_artifact(
        root, ref, f"{platform} mutation proof", limit=MAX_BYTES
    )
    proof = verify_device_first_proof(root, path, expected_sha256=digest)
    inventory_sha, device_ids = _physical_inventory(root, platform, row["inventory"])
    sources = mutation["platforms"][platform]
    device_id = proof["device"]["id"]
    runs = proof["runs"]
    _matrix_require(
        proof["ok"]
        and proof["status"] == "CAUGHT"
        and proof["candidate"] == candidate
        and proof["platform"] == platform
        and proof["runner"] == _PHYSICAL_RUNNERS[platform]
        and proof["device"]["kind"] == "physical"
        and (device_id.lower() if platform == "ios" else device_id) in device_ids
        and inventory_sha == qualification["inventory_sha256"]
        and proof.get("mutation_sha256") == mutation["mutation_sha256"]
        and proof["test"]["assertion"] == mutation["assertion"]
        and runs[0]["source_sha256"]
        == runs[2]["source_sha256"]
        == sources["baseline_source_sha256"]
        and runs[1]["source_sha256"] == sources["mutant_source_sha256"]
        and runs[0]["binary_sha256"]
        == runs[2]["binary_sha256"]
        == qualification["artifact_sha256"],
        f"{platform}: mutation CAUGHT, source, candidate, native device, or release artifact does not match",
    )
    return {
        "artifact_sha256": qualification["artifact_sha256"],
        "proof_sha256": proof["receipt_sha256"],
    }


def _approved_physical_mutation(value: object) -> dict:
    _matrix_require(isinstance(value, dict), "approved mutation must be an object")
    _matrix_require(
        set(value) == {"assertion", "mutation_sha256", "platforms"},
        "approved mutation fields differ",
    )
    sources = value["platforms"]
    _matrix_require(
        isinstance(sources, dict) and set(sources) == set(_PHYSICAL_RUNNERS),
        "mutation requires both iOS and Android source bindings",
    )
    normalized_sources = {}
    for platform, row in sources.items():
        _matrix_require(
            isinstance(row, dict)
            and set(row) == {"baseline_source_sha256", "mutant_source_sha256"},
            f"{platform}: mutation source fields differ",
        )
        normalized_sources[platform] = {
            key: _digest(digest, f"{platform}.{key}") for key, digest in row.items()
        }
        _matrix_require(
            len(set(normalized_sources[platform].values())) == 2,
            f"{platform}: mutation source must differ",
        )
    return {
        "assertion": _text(value["assertion"], "mutation assertion"),
        "mutation_sha256": _digest(value["mutation_sha256"], "mutation identity"),
        "platforms": normalized_sources,
    }


def verify_physical_mutation_proofs(
    root: Path,
    matrix_path: Path,
    *,
    matrix_sha256: str,
    billing_policy_sha256: str | None,
    candidate: dict,
    mutation: dict,
    proofs: dict,
) -> dict[str, Any]:
    """Replay both physical mutation proofs against reviewed matrix, candidate and mutation pins.

    ``mutation`` binds the common assertion and mutation identity SHA-256 plus
    the approved baseline/mutant source SHA-256 pairs for each platform.
    ``proofs`` maps each platform to a workspace-relative evidence artifact
    reference containing ``path`` and ``sha256``. Returns sealed read-only
    evidence on success or raises RevenueForgeError on invalid evidence.
    """
    root = Path(root).resolve()
    expected = _digest(matrix_sha256, "matrix SHA-256")
    bound_candidate = _candidate(candidate, "mutation candidate")
    approved = _approved_physical_mutation(mutation)
    _matrix_require(
        isinstance(proofs, dict) and set(proofs) == set(_PHYSICAL_RUNNERS),
        "mutation proof requires both iOS and Android",
    )
    matrix = verify_physical_release_matrix(
        root, matrix_path, billing_policy_sha256=billing_policy_sha256
    )
    _matrix_require(
        matrix["ok"]
        and matrix["matrix_sha256"] == expected
        and matrix["candidate"] == bound_candidate,
        "physical matrix is blocked or differs from approved identity",
    )
    raw, digest = _artifact_json(
        _local(root, matrix_path),
        "APPFORGE_DEVICE_REALITY",
        MAX_BYTES,
        schema=PHYSICAL_RELEASE_MATRIX_SCHEMA,
        include_digest=True,
    )
    _matrix_require(
        digest == expected, "physical matrix changed during mutation verification"
    )
    platforms = {
        platform: _matrix_mutation_proof(
            root,
            platform,
            raw["platforms"][platform],
            matrix["platforms"][platform],
            bound_candidate,
            approved,
            proofs[platform],
        )
        for platform in sorted(_PHYSICAL_RUNNERS)
    }
    core = {
        "schema": "factory.appforge.physical-mutation-proofs-receipt.v1",
        "ok": True,
        "candidate": bound_candidate,
        "matrix_sha256": expected,
        "matrix_receipt_sha256": matrix["receipt_sha256"],
        "mutation": approved,
        "platforms": platforms,
        "authority": {**AUTHORITY, "device_control": False, "capture_execution": False},
        "claim_boundary": "Replayed imported native observations and approved local pins; does not authenticate evidence producers or execute devices.",
    }
    return {**core, "receipt_sha256": _sha(core)}
