"""Privacy-plane primitives: Merkle disclosure plus honest optional adapters."""

from __future__ import annotations

import hashlib
from typing import Any, Iterable

from .control_plane import canonical_json, sha256
from . import CodedRuntimeError
from datetime import datetime, timezone


PRIVACY_SCHEMA = "factory.privacy.v1"


class PrivacyError(CodedRuntimeError):
    pass


def _leaf(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PrivacyError("E_LEAF_REQUIRED", "Merkle leaves must be non-empty strings")
    return value.strip()


def _parent(left: str, right: str) -> str:
    return hashlib.sha256((left + right).encode("ascii")).hexdigest()


def merkle_root(leaves: Iterable[str]) -> str:
    """Compute a deterministic Merkle root for ordered disclosure values."""
    values = sorted({_leaf(value) for value in leaves})
    if not values:
        raise PrivacyError(
            "E_EMPTY_MERKLE", "Merkle commitment needs at least one leaf"
        )
    level = values
    while len(level) > 1:
        next_level = []
        for index in range(0, len(level), 2):
            right = level[index + 1] if index + 1 < len(level) else level[index]
            next_level.append(_parent(level[index], right))
        level = next_level
    return level[0]


def merkle_disclosure(leaves: Iterable[str], disclosed: str) -> dict[str, Any]:
    """Build a Merkle inclusion disclosure for one value or fail if it is absent."""
    values = sorted({_leaf(value) for value in leaves})
    disclosed = _leaf(disclosed)
    if disclosed not in values:
        raise PrivacyError("E_LEAF_NOT_FOUND", "disclosed leaf is not in commitment")
    index = values.index(disclosed)
    proof: list[dict[str, str]] = []
    level = values
    cursor = index
    while len(level) > 1:
        sibling_index = cursor - 1 if cursor % 2 else cursor + 1
        if sibling_index >= len(level):
            sibling_index = cursor
        proof.append(
            {
                "position": "left" if cursor % 2 else "right",
                "digest": level[sibling_index],
            }
        )
        next_level = []
        for offset in range(0, len(level), 2):
            right = level[offset + 1] if offset + 1 < len(level) else level[offset]
            next_level.append(_parent(level[offset], right))
        level = next_level
        cursor //= 2
    result = {
        "schema": "factory.merkle.disclosure.v1",
        "root": level[0],
        "leaf": disclosed,
        "proof": proof,
        "disclosure": "one-leaf-plus-path",
    }
    result["disclosure_sha256"] = sha256(canonical_json(result))
    return result


def verify_merkle_disclosure(disclosure: dict[str, Any]) -> bool:
    """Verify a Merkle disclosure without accepting malformed proof directions."""
    current = _leaf(disclosure.get("leaf"))
    for step in disclosure.get("proof", []):
        sibling = _leaf(step.get("digest"))
        current = (
            _parent(sibling, current)
            if step.get("position") == "left"
            else _parent(current, sibling)
        )
    return current == disclosure.get("root")


def _optional_backend_status(
    module: str, schema: str, error_code: str, error_message: str
) -> dict[str, Any]:
    try:
        __import__(module)
    except ImportError:
        return {
            "schema": schema,
            "available": False,
            "verdict": "UNAVAILABLE",
            "error": {"code": error_code, "message": error_message},
        }
    return {"schema": schema, "available": True, "verdict": "BACKEND_PRESENT"}


def bbs_status() -> dict[str, Any]:
    """Report the bounded status of optional BBS selective-disclosure support."""
    return _optional_backend_status(
        "bbs",
        "factory.bbs.status.v1",
        "E_BBS_UNAVAILABLE",
        "install and configure a reviewed BBS backend before issuing credentials",
    )


def issue_bbs_credential(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Refuse unavailable BBS issuance with an explicit, stable privacy error."""
    status = bbs_status()
    if not status["available"]:
        raise PrivacyError(status["error"]["code"], status["error"]["message"])
    raise PrivacyError(
        "E_BBS_REVIEW_REQUIRED",
        "BBS backend is present but issuance requires a reviewed integration",
    )


def zkvm_pilot_status() -> dict[str, Any]:
    """Report the non-production status and constraints of the zkVM pilot."""
    return _optional_backend_status(
        "factory_zkvm_backend",
        "factory.zkvm.pilot.v1",
        "E_ZKVM_UNAVAILABLE",
        "zkVM pilot backend is not installed",
    )


# Versioned, non-certifying compliance evidence packs.
COMPLIANCE_SCHEMA = "factory.compliance.v1"
OSCAL_SCHEMA = "https://docs.oasis-open.org/oscal/assessment-common/v1.1/oscal-assessment-common.json"


class ComplianceError(CodedRuntimeError):
    pass


# These are deliberately factory-owned mappings, not claims of complete
# coverage of any external standard. Each pack must be versioned and reviewed.
CONTROL_PACKS: dict[str, dict[str, Any]] = {
    "nist-ssdf": {
        "version": "factory-baseline-1",
        "source": "NIST SSDF",
        "controls": [
            {
                "id": "PW.1",
                "title": "Prepare and maintain well-secured software",
                "evidence": ["spec", "policy"],
            },
            {
                "id": "PW.7",
                "title": "Review and/or analyze human-readable code",
                "evidence": ["tests", "review"],
            },
            {
                "id": "RV.1",
                "title": "Identify and confirm vulnerabilities",
                "evidence": ["sbom", "vex"],
            },
        ],
    },
    "owasp-asvs": {
        "version": "factory-baseline-1",
        "source": "OWASP ASVS",
        "controls": [
            {
                "id": "V1",
                "title": "Architecture, design and threat modeling",
                "evidence": ["spec", "graph"],
            },
            {
                "id": "V2",
                "title": "Authentication",
                "evidence": ["identity", "approval"],
            },
            {"id": "V14", "title": "Configuration", "evidence": ["policy", "receipt"]},
        ],
    },
    "soc2": {
        "version": "factory-baseline-1",
        "source": "SOC 2 Trust Services Criteria",
        "controls": [
            {
                "id": "CC6",
                "title": "Logical and physical access controls",
                "evidence": ["identity", "audit"],
            },
            {
                "id": "CC7",
                "title": "System operations monitoring",
                "evidence": ["telemetry", "vulnerability"],
            },
            {
                "id": "CC8",
                "title": "Change management",
                "evidence": ["approval", "trace"],
            },
        ],
    },
    "iso27001": {
        "version": "factory-baseline-1",
        "source": "ISO/IEC 27001",
        "controls": [
            {
                "id": "A.5",
                "title": "Organizational controls",
                "evidence": ["policy", "approval"],
            },
            {
                "id": "A.8",
                "title": "Technological controls",
                "evidence": ["sbom", "vex", "telemetry"],
            },
            {
                "id": "A.8.25",
                "title": "Secure development life cycle",
                "evidence": ["spec", "tests", "trace"],
            },
        ],
    },
    "customer": {
        "version": "factory-baseline-1",
        "source": "Customer policy mapping",
        "controls": [],
    },
}


def _control_pack(
    name: str, controls: Iterable[dict[str, Any]] | None = None
) -> dict[str, Any]:
    name = name.strip().lower()
    if name not in CONTROL_PACKS:
        raise ComplianceError("E_CONTROL_PACK", f"unknown control pack: {name}")
    pack = CONTROL_PACKS[name]
    selected = list(controls) if controls is not None else list(pack["controls"])
    for control in selected:
        if (
            not isinstance(control, dict)
            or not control.get("id")
            or not control.get("title")
        ):
            raise ComplianceError("E_CONTROL", "controls need id and title")
    return {
        "name": name,
        "version": pack["version"],
        "source": pack["source"],
        "controls": selected,
    }


def build_oscal_assessment(
    pack_name: str,
    *,
    tenant_id: str,
    evidence: Iterable[dict[str, Any]],
    custom_controls: Iterable[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build an OSCAL assessment from evidence, failing closed on invalid controls."""
    pack = _control_pack(pack_name, custom_controls)
    tenant_id = tenant_id.strip()
    if not tenant_id:
        raise ComplianceError("E_TENANT_REQUIRED", "tenant_id is required")
    evidence_list = [item for item in evidence if isinstance(item, dict)]
    evidence_controls = {
        control_id
        for item in evidence_list
        for control_id in item.get("control_ids", item.get("controls", []))
        if isinstance(control_id, str)
    }
    observations = []
    findings = []
    for control in sorted(pack["controls"], key=lambda item: item["id"]):
        satisfied = control["id"] in evidence_controls
        observation = {
            "uuid": hashlib.sha256(
                f"{tenant_id}:{pack['name']}:{control['id']}".encode()
            ).hexdigest()[:32],
            "title": control["title"],
            "props": [
                {
                    "name": "factory_status",
                    "value": "satisfied" if satisfied else "not_assessed",
                },
                {
                    "name": "factory_evidence_types",
                    "value": ",".join(control.get("evidence", [])),
                },
            ],
        }
        observations.append(observation)
        if not satisfied:
            findings.append(
                {
                    "target": {"type": "control-id", "id": control["id"]},
                    "status": {"state": "not-satisfied"},
                }
            )
    result = {
        "schema": COMPLIANCE_SCHEMA,
        "oscal_schema": OSCAL_SCHEMA,
        "assessment-results": {
            "uuid": hashlib.sha256(
                canonical_json({"tenant_id": tenant_id, "pack": pack})
            ).hexdigest()[:32],
            "metadata": {
                "title": f"FactoryLine assessment: {pack['source']}",
                "version": pack["version"],
                "last-modified": datetime.now(timezone.utc).isoformat(),
                "props": [
                    {"name": "tenant_id", "value": tenant_id},
                    {"name": "certification", "value": "not-a-certification"},
                ],
            },
            "results": [
                {
                    "title": "FactoryLine evidence result",
                    "observations": observations,
                    "findings": findings,
                }
            ],
        },
    }
    result["assessment_sha256"] = sha256(canonical_json(result))
    return result
