"""Validate the shared SpecLine delivery packet and ForgeLine state."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .revenueforge import RevenueForgeError


def specforge_digest(v: object) -> str:
    """Hash a value with the canonical encoding used for SpecForge delivery."""
    return hashlib.sha256(
        json.dumps(v, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def validate_delivery_packet(spec: dict[str, Any]) -> None:
    """Reject packets without the exact spec, approval, obligation, and gate fields."""
    valid = (
        set(spec) == {"schema", "intent", "approval", "obligations", "required_gates"}
        and spec.get("schema") == "factory.specline.delivery-packet.v1"
        and isinstance(spec.get("intent"), dict)
        and isinstance(spec.get("obligations"), list)
        and isinstance(spec.get("required_gates"), list)
        and all(isinstance(item, str) and item for item in spec["required_gates"])
    )
    if not valid:
        raise RevenueForgeError(
            "SPECFORGE_SPEC_INVALID",
            "SpecLine packet must contain intent, approval, obligations, and explicit required_gates",
        )


def delivery_packet_findings(spec: dict[str, Any]) -> list[str]:
    """Report unapproved intent or obligations without a declared required gate."""
    findings: list[str] = []
    approval = spec["approval"]
    if not isinstance(approval, dict) or approval.get("origin") not in {
        "human_confirmed",
        "trusted_source",
    }:
        findings.append("E_SPECLINE_AUTHORITY_MISSING")
    obligations = spec["obligations"]
    if not obligations or not all(
        isinstance(item, dict)
        and item.get("id")
        and item.get("forbidden_behavior")
        and isinstance(item.get("gate"), str)
        and item["gate"] in spec["required_gates"]
        for item in obligations
    ):
        findings.append("E_SPECLINE_OBLIGATION_LOOSE")
    return findings


def delivery_state_findings(
    spec: dict[str, Any], forge: dict[str, Any], digest: str
) -> list[str]:
    """Report intent drift, missing gate evidence, or an unverified ForgeLine state."""
    findings: list[str] = []
    if (
        set(forge) != {"schema", "intent_sha256", "state", "gates"}
        or forge.get("schema") != "factory.forgeline.delivery-state.v1"
        or forge.get("intent_sha256") != digest
    ):
        findings.append("E_FORGELINE_INTENT_DRIFT")
    gates = forge.get("gates") if isinstance(forge.get("gates"), dict) else {}
    for gate in spec["required_gates"]:
        if gates.get(gate) is not True:
            findings.append("E_FORGELINE_REQUIRED_GATE_MISSING:" + gate)
    if forge.get("state") != "verified":
        findings.append("E_FORGELINE_STATE_NOT_VERIFIED")
    return findings
