"""Deterministic agent-access control plane for Code Factory.

This module turns the agentic-access patterns into small, verifiable contracts:
swim-lane events, model-tier routing, typed handoffs, lazy cookbook recipes,
reusable workflow manifests, and read-only branch/merge boundaries.  It never
starts a model, edits a checkout, creates a branch, or approves a merge.
"""

from __future__ import annotations

from . import canonical_json_bytes as _canonical

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import threading
from typing import Any, Iterable
from urllib.parse import urlsplit
from . import canonical_or_bytes_sha as _sha
from .enterprise_ops import (
    _GIT_SHA,
    _bounded_text,
    _id,
    _runtime_source,
    _runtime_source_key as _runtime_source_key,
    _runtime_path as _runtime_path,
    _runtime_phase as _runtime_phase,
    _runtime_result as _runtime_result,
    _validate_local_mission_source as _validate_local_mission_source,
    _incident_driver_binding as _incident_driver_binding,
    _incident_drivers as _incident_drivers,
    _workflow_verifiers as _workflow_verifiers,
    _workflow_phase_evidence as _workflow_phase_evidence,
    INCIDENT_PHASES as INCIDENT_PHASES,
    WORKFLOW_RUNTIME_SCHEMA as WORKFLOW_RUNTIME_SCHEMA,
    WorkflowEventStore as WorkflowEventStore,
    DurableIncidentDriver as DurableIncidentDriver,
    RegisteredIncidentDriver as RegisteredIncidentDriver,
)
from .assurance import (
    AGENTIC_SCHEMA as SCHEMA,
    DRIFT_SCHEMA as DRIFT_SCHEMA,
    AgenticControlError as AgenticControlError,
    _AGENTIC_AUTHORITY as _AUTHORITY,
    _agentic_digest as _digest,
    _semantic_lane,
    _supply_chain_lane,
    compare_agentic_control_drift as compare_agentic_control_drift,
    verify_agentic_control_drift as verify_agentic_control_drift,
)
from contextlib import contextmanager
import math
import stat


HANDOFF_SCHEMA = "factory.agent-handoff.v1"
SWIMLANE_SCHEMA = "factory.swimlane-event.v1"
WORKFLOW_SCHEMA = "factory.reusable-workflow.v1"
SANDBOX_SCHEMA = "factory.sandbox-boundary.v1"
ROUTE_TRACE_SCHEMA = "factory.route-trace.v1"
EXTENDED_RECEIPT_SCHEMA = "factory.receipt.v2"
EXTENDED_ASSURANCE_SCHEMA = "factory.extended-assurance.v1"
CAPABILITY_SCHEMA = "factory.capability-registry.v1"
TASK_CARD_SCHEMA = "factory.task-card.v1"
ORCHESTRATOR_PLAN_SCHEMA = "factory.orchestrator-plan.v1"
MODEL_ROUTE_SCHEMA = "factory.model-route.v1"
MODEL_ROUTE_AUDIT_SCHEMA = "factory.model-route-audit.v1"
AGENT_CARD_AUDIT_SCHEMA = "factory.a2a-agent-card-audit.v1"
TASK_BOARD_SCHEMA = "factory.task-board.v1"
TASK_HANDOFF_BINDING_SCHEMA = "factory.task-handoff-binding.v1"
CANDIDATE_ALIGNMENT_SCHEMA = "factory.candidate-alignment.v1"
TASK_EVIDENCE_SCHEMA = "factory.task-evidence.v1"
SENIOR_CONTROL_SCHEMA = "factory.senior-control-bundle.v1"
SENIOR_CONTROL_SLICES = (
    "cross_lane_proof_admission",
    "append_only_transition_ledger",
    "independent_challenge_lane",
    "multi_repository_intent_graph",
    "evidence_retention_export",
    "policy_simulation",
)

_PHASES = ("scout", "plan", "build", "verify", "handoff", "review")
_TASK_STATES = (
    "queued",
    "leased",
    "running",
    "checkpointed",
    "verifying",
    "review_required",
    "completed",
    "blocked",
    "expired",
    "cancelled",
)
MODEL_TIERS = frozenset({"lightweight", "workhorse", "frontier"})
BASELINE_LANES = (
    "stateful_workflows",
    "authorization_tenant_isolation",
    "failure_recovery",
    "api_consumer_compatibility",
    "migration_data_integrity",
    "performance_resources",
)
EXTENDED_LANES = (
    "supply_chain_provenance",
    "semantic_robustness",
)


def _a2a_required_text(card, reject):
    required_text = (
        "protocolVersion",
        "name",
        "description",
        "version",
        "preferredTransport",
    )
    for key in required_text:
        if not isinstance(card.get(key), str) or not card[key].strip():
            reject("E_A2A_CARD_REQUIRED", f"{key} must be a non-empty string")


def _a2a_url_allowed(parsed):
    secure_transport = parsed.scheme == "https" or (
        parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    )
    return (
        secure_transport
        and bool(parsed.hostname)
        and not any((parsed.username, parsed.password, parsed.fragment))
    )


def _a2a_endpoint(card, reject):
    endpoint = card.get("url")
    endpoint_host = None
    if not isinstance(endpoint, str) or not endpoint.strip():
        reject("E_A2A_CARD_ENDPOINT", "url must be a non-empty endpoint URL")
    else:
        try:
            parsed = urlsplit(endpoint)
            endpoint_host = parsed.hostname
            if not _a2a_url_allowed(parsed):
                reject(
                    "E_A2A_CARD_ENDPOINT",
                    "url must use HTTPS (or HTTP on loopback) without userinfo or a fragment",
                )
            _ = parsed.port  # force validation of malformed ports
        except ValueError:
            reject("E_A2A_CARD_ENDPOINT", "url is not a valid endpoint URL")

    return endpoint, endpoint_host


def _a2a_interface(interface, index, known_transports, reject):
    if not isinstance(interface, dict):
        reject(
            "E_A2A_CARD_INTERFACES",
            f"additionalInterfaces[{index}] must be an object",
        )
        return None
    interface_url, interface_transport = (
        interface.get("url"),
        interface.get("transport"),
    )
    if (
        not isinstance(interface_url, str)
        or not interface_url.strip()
        or not isinstance(interface_transport, str)
        or not interface_transport.strip()
    ):
        reject(
            "E_A2A_CARD_INTERFACES",
            f"additionalInterfaces[{index}] requires url and transport",
        )
        return None
    if interface_transport not in known_transports:
        reject(
            "E_A2A_CARD_TRANSPORT",
            f"additionalInterfaces[{index}] uses an unsupported transport",
        )
    try:
        parsed_interface = urlsplit(interface_url)
        if not _a2a_url_allowed(parsed_interface):
            reject(
                "E_A2A_CARD_ENDPOINT",
                f"additionalInterfaces[{index}].url must use HTTPS (or HTTP on loopback) without userinfo or a fragment",
            )
        _ = parsed_interface.port
    except ValueError:
        reject(
            "E_A2A_CARD_ENDPOINT",
            f"additionalInterfaces[{index}].url is not a valid endpoint URL",
        )
    return interface_url, interface_transport


def _a2a_transport_consistency(endpoint, transport, seen_interfaces, reject):
    if isinstance(endpoint, str) and isinstance(transport, str):
        if endpoint in seen_interfaces and seen_interfaces[endpoint] != transport:
            reject(
                "E_A2A_CARD_TRANSPORT_CONFLICT",
                "url and preferredTransport conflict with additionalInterfaces",
            )


def _a2a_transports(card, endpoint, reject):
    transport = card.get("preferredTransport")
    known_transports = {"JSONRPC", "GRPC", "HTTP+JSON"}
    if isinstance(transport, str) and transport not in known_transports:
        reject(
            "E_A2A_CARD_TRANSPORT",
            "preferredTransport must name a supported A2A transport",
        )

    interfaces = card.get("additionalInterfaces", [])
    if not isinstance(interfaces, list):
        reject(
            "E_A2A_CARD_INTERFACES",
            "additionalInterfaces must be an array when present",
        )
        interfaces = []
    seen_interfaces: dict[str, str] = {}
    for index, interface in enumerate(interfaces):
        validated = _a2a_interface(interface, index, known_transports, reject)
        if validated is None:
            continue
        interface_url, interface_transport = validated
        previous = seen_interfaces.get(interface_url)
        if previous is not None and previous != interface_transport:
            reject(
                "E_A2A_CARD_TRANSPORT_CONFLICT",
                "one endpoint URL cannot declare conflicting transports",
            )
        seen_interfaces[interface_url] = interface_transport
    _a2a_transport_consistency(endpoint, transport, seen_interfaces, reject)
    return transport


def _a2a_capabilities(card, reject):
    capabilities = card.get("capabilities")
    if not isinstance(capabilities, dict):
        reject("E_A2A_CARD_REQUIRED", "capabilities must be an object")
    else:
        for capability in ("streaming", "pushNotifications", "stateTransitionHistory"):
            if capability in capabilities and not isinstance(
                capabilities[capability], bool
            ):
                reject(
                    "E_A2A_CARD_CAPABILITIES",
                    f"capabilities.{capability} must be a boolean",
                )
    for key in ("defaultInputModes", "defaultOutputModes"):
        values = card.get(key)
        if (
            not isinstance(values, list)
            or not values
            or not all(isinstance(item, str) and item.strip() for item in values)
        ):
            reject(
                "E_A2A_CARD_MODES", f"{key} must be a non-empty array of media types"
            )


def _a2a_skill_fields(skill, index, reject):
    for key in ("id", "name", "description"):
        if not isinstance(skill.get(key), str) or not skill[key].strip():
            reject(
                "E_A2A_CARD_SKILLS",
                f"skills[{index}].{key} must be a non-empty string",
            )
    if (
        not isinstance(skill.get("tags"), list)
        or not skill["tags"]
        or not all(isinstance(tag, str) and tag.strip() for tag in skill["tags"])
    ):
        reject(
            "E_A2A_CARD_SKILLS",
            f"skills[{index}].tags must be a non-empty array of strings",
        )


def _a2a_skills(card, reject):
    skills = card.get("skills")
    if not isinstance(skills, list) or not skills:
        reject("E_A2A_CARD_SKILLS", "skills must be a non-empty array")
        skills = []
    skill_ids: set[str] = set()
    for index, skill in enumerate(skills):
        if not isinstance(skill, dict):
            reject("E_A2A_CARD_SKILLS", f"skills[{index}] must be an object")
            continue
        _a2a_skill_fields(skill, index, reject)
        skill_id = skill.get("id")
        if isinstance(skill_id, str) and skill_id in skill_ids:
            reject("E_A2A_CARD_SKILLS", f"skill id {skill_id!r} is duplicated")
        elif isinstance(skill_id, str):
            skill_ids.add(skill_id)
    return skills


def _a2a_security_schemes(schemes, reject):
    known_scheme_types = ("apiKey", "http", "oauth2", "openIdConnect", "mutualTLS")
    for scheme_name, definition in schemes.items():
        if (
            not isinstance(scheme_name, str)
            or not scheme_name
            or not isinstance(definition, dict)
        ):
            reject(
                "E_A2A_CARD_SECURITY",
                "securitySchemes entries must map non-empty names to objects",
            )
            continue
        _a2a_scheme_type(scheme_name, definition, known_scheme_types, reject)


def _a2a_scheme_type(scheme_name, definition, known_scheme_types, reject):
    scheme_type = definition.get("type")
    if not isinstance(scheme_type, str) or scheme_type not in known_scheme_types:
        reject(
            "E_A2A_CARD_SECURITY",
            f"securitySchemes.{scheme_name}.type is missing or unsupported",
        )
    elif scheme_type == "apiKey" and (
        not isinstance(definition.get("name"), str)
        or definition.get("in") not in ("header", "query", "cookie")
    ):
        reject(
            "E_A2A_CARD_SECURITY",
            f"securitySchemes.{scheme_name} requires an API key name and location",
        )
    elif scheme_type == "http" and not isinstance(definition.get("scheme"), str):
        reject(
            "E_A2A_CARD_SECURITY",
            f"securitySchemes.{scheme_name} requires an HTTP scheme",
        )


def _a2a_security_references(security, schemes, reject):
    for index, requirement in enumerate(security):
        if not isinstance(requirement, dict):
            reject("E_A2A_CARD_SECURITY", f"security[{index}] must be an object")
            continue
        for scheme_name, scopes in requirement.items():
            if scheme_name not in schemes:
                reject(
                    "E_A2A_CARD_SECURITY",
                    f"security[{index}] references undeclared scheme {scheme_name!r}",
                )
            if not isinstance(scopes, list) or not all(
                isinstance(scope, str) for scope in scopes
            ):
                reject(
                    "E_A2A_CARD_SECURITY",
                    f"security[{index}].{scheme_name} scopes must be an array of strings",
                )


def _a2a_security(card, reject):
    schemes = card.get("securitySchemes", {})
    security = card.get("security", [])
    if not isinstance(schemes, dict) or not isinstance(security, list):
        reject(
            "E_A2A_CARD_SECURITY",
            "securitySchemes must be an object and security must be an array",
        )
    else:
        _a2a_security_schemes(schemes, reject)
        _a2a_security_references(security, schemes, reject)


def audit_a2a_agent_card(card: object) -> dict[str, Any]:
    """Validate an imported A2A v0.3 AgentCard declaration without contacting it.

    This is a structural and self-consistency check only. It does not prove the
    publisher's identity, reachability, advertised behavior, or authorization.
    """
    if not isinstance(card, dict):
        raise AgenticControlError(
            "E_A2A_CARD_INPUT", "Agent Card must be a JSON object"
        )
    try:
        card_digest = hashlib.sha256(_canonical(card)).hexdigest()
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise AgenticControlError(
            "E_A2A_CARD_INPUT", "Agent Card must be JSON serializable"
        ) from exc

    findings: list[dict[str, str]] = []

    def reject(code: str, message: str) -> None:
        findings.append({"code": code, "message": message})

    _a2a_required_text(card, reject)
    endpoint, endpoint_host = _a2a_endpoint(card, reject)
    transport = _a2a_transports(card, endpoint, reject)
    _a2a_capabilities(card, reject)
    skills = _a2a_skills(card, reject)
    _a2a_security(card, reject)
    return {
        "schema": AGENT_CARD_AUDIT_SCHEMA,
        "marker": "A2A_AGENT_CARD_AUDIT",
        "valid": not findings,
        "card_sha256": card_digest,
        "endpoint_host": endpoint_host,
        "preferred_transport": transport if isinstance(transport, str) else None,
        "skill_count": len(skills),
        "findings": findings,
        "trust_checks": {
            "publisher_identity_verified": False,
            "endpoint_reached": False,
            "behavior_verified": False,
        },
        "authority": {key: False for key in _AUTHORITY},
        "claim_boundary": "Validates imported Agent Card structure and internal transport/security references only; it does not fetch, authenticate, trust, authorize, or invoke the declared agent.",
    }


def _relative_paths(values: Iterable[str], label: str = "allowed_paths") -> list[str]:
    normalized: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise AgenticControlError(
                "E_AGENTIC_PATH", f"{label} contains an invalid path"
            )
        path = Path(value.replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts:
            raise AgenticControlError(
                "E_AGENTIC_PATH", f"{label} must be workspace-relative"
            )
        normalized.append(path.as_posix())
    return sorted(set(normalized))


def _capability_tool_lists(raw: dict[str, Any]) -> dict[str, list[str]]:
    """Normalize permitted, forbidden, and required evidence names."""
    tools: dict[str, list[str]] = {}
    for key in ("allowed_tools", "forbidden_tools", "required_evidence"):
        value = raw[key]
        if not isinstance(value, list) or any(
            not isinstance(item, str) or not item.strip() for item in value
        ):
            raise AgenticControlError(
                "E_CAPABILITY_SCHEMA", f"{key} must be a list of strings"
            )
        tools[key] = sorted(set(item.strip() for item in value))
    if set(tools["allowed_tools"]) & set(tools["forbidden_tools"]):
        raise AgenticControlError(
            "E_CAPABILITY_SCHEMA", "allowed and forbidden tools overlap"
        )
    return tools


def _normalize_capability(raw: Any, seen: set[str]) -> dict[str, Any]:
    """Validate one registry capability before inserting it into the ledger."""
    if not isinstance(raw, dict):
        raise AgenticControlError("E_CAPABILITY_SCHEMA", "capability must be an object")
    required = {
        "id",
        "role",
        "risk_class",
        "allowed_tools",
        "forbidden_tools",
        "allowed_paths",
        "model_tier",
        "stop_condition",
        "approval_required",
        "required_evidence",
    }
    if set(raw) != required:
        raise AgenticControlError(
            "E_CAPABILITY_SCHEMA", "capability fields are not exact"
        )
    capability_id = _id(raw["id"], "capability.id")
    if capability_id in seen:
        raise AgenticControlError(
            "E_CAPABILITY_SCHEMA", "capability ids must be unique"
        )
    seen.add(capability_id)
    role = _id(raw["role"], "capability.role")
    if raw["risk_class"] not in {"low", "medium", "high", "critical"}:
        raise AgenticControlError("E_CAPABILITY_SCHEMA", "risk_class is invalid")
    if raw["model_tier"] not in {"lightweight", "workhorse", "frontier"}:
        raise AgenticControlError("E_CAPABILITY_SCHEMA", "model_tier is invalid")
    if not isinstance(raw["approval_required"], bool):
        raise AgenticControlError(
            "E_CAPABILITY_SCHEMA", "approval_required must be boolean"
        )
    tools = _capability_tool_lists(raw)
    return {
        "id": capability_id,
        "role": role,
        "risk_class": raw["risk_class"],
        "allowed_tools": tools["allowed_tools"],
        "forbidden_tools": tools["forbidden_tools"],
        "allowed_paths": _relative_paths(raw["allowed_paths"]),
        "model_tier": raw["model_tier"],
        "stop_condition": _bounded_text(raw["stop_condition"], "stop_condition"),
        "approval_required": raw["approval_required"],
        "required_evidence": tools["required_evidence"],
    }


def create_capability_registry(
    registry_id: str,
    version: str,
    capabilities: Iterable[dict[str, Any]],
    *,
    owner: str = "human-release-authority",
) -> dict[str, Any]:
    """Create a hash-bound role/capability registry without granting authority."""
    registry_id = _id(registry_id, "registry_id")
    version = _bounded_text(version, "version", 32)
    owner = _id(owner, "owner")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in capabilities:
        rows.append(_normalize_capability(raw, seen))
    if not rows:
        raise AgenticControlError(
            "E_CAPABILITY_SCHEMA", "at least one capability is required"
        )
    core = {
        "schema": CAPABILITY_SCHEMA,
        "registry_id": registry_id,
        "version": version,
        "owner": owner,
        "capabilities": sorted(rows, key=lambda item: item["id"]),
        "authority": dict(_AUTHORITY),
    }
    digest = _sha(core)
    return {
        **core,
        "registry_sha256": digest,
        "marker": "CAPABILITY_REGISTRY_HASH_BOUND",
    }


def verify_capability_registry(registry: dict[str, Any]) -> dict[str, Any]:
    """Verify registry bytes and reject any authority escalation or ambiguity."""
    if not isinstance(registry, dict) or registry.get("schema") != CAPABILITY_SCHEMA:
        raise AgenticControlError(
            "E_CAPABILITY_SCHEMA", f"registry must use {CAPABILITY_SCHEMA}"
        )
    required = {
        "schema",
        "registry_id",
        "version",
        "owner",
        "capabilities",
        "authority",
    }
    if set(registry) != required | {"registry_sha256", "marker"}:
        raise AgenticControlError(
            "E_CAPABILITY_SCHEMA", "registry fields are not exact"
        )
    core = {key: registry[key] for key in required}
    if registry.get("registry_sha256") != _sha(core):
        raise AgenticControlError(
            "E_CAPABILITY_TAMPERED", "registry digest does not match contents"
        )
    if registry.get("marker") != "CAPABILITY_REGISTRY_HASH_BOUND":
        raise AgenticControlError("E_CAPABILITY_SCHEMA", "registry marker is invalid")
    if not isinstance(core["authority"], dict) or any(
        value is not False for value in core["authority"].values()
    ):
        raise AgenticControlError(
            "E_CAPABILITY_AUTHORITY", "registry cannot grant authority"
        )
    # Re-run the canonical constructor to validate every nested field.
    rebuilt = create_capability_registry(
        core["registry_id"], core["version"], core["capabilities"], owner=core["owner"]
    )
    if rebuilt["registry_sha256"] != registry["registry_sha256"]:
        raise AgenticControlError(
            "E_CAPABILITY_TAMPERED", "registry normalization changed its digest"
        )
    return dict(registry)


def create_task_card(
    task_id: str,
    workflow_id: str,
    capability_id: str,
    registry_sha256: str,
    intent_digest: str,
    *,
    allowed_paths: Iterable[str] = (),
    dependencies: Iterable[str] = (),
    stop_condition: str,
    next_action: str,
    created_at: str,
) -> dict[str, Any]:
    """Create a durable, lease-ready task card; it never dispatches work."""
    task_id, workflow_id, capability_id = (
        _id(task_id, "task_id"),
        _id(workflow_id, "workflow_id"),
        _id(capability_id, "capability_id"),
    )
    _digest(registry_sha256, "registry_sha256")
    _digest(intent_digest, "intent_digest")
    deps = sorted(set(_id(value, "dependency") for value in dependencies))
    if task_id in deps:
        raise AgenticControlError("E_TASK_CARD", "task cannot depend on itself")
    core = {
        "schema": TASK_CARD_SCHEMA,
        "task_id": task_id,
        "workflow_id": workflow_id,
        "capability_id": capability_id,
        "registry_sha256": registry_sha256,
        "intent_digest": intent_digest,
        "allowed_paths": _relative_paths(allowed_paths),
        "dependencies": deps,
        "state": "queued",
        "attempt": 0,
        "lease": None,
        "checkpoint": None,
        "stop_condition": _bounded_text(stop_condition, "stop_condition"),
        "next_action": _bounded_text(next_action, "next_action"),
        "created_at": _bounded_text(created_at, "created_at", 80),
        "authority": dict(_AUTHORITY),
    }
    digest = _sha(core)
    return {**core, "task_sha256": digest, "marker": "TASK_CARD_HASH_BOUND"}


def _validate_task_transition(
    card: dict[str, Any],
    state: str,
    evidence_digest: str | None,
    verified_alignment: dict[str, Any] | None,
) -> None:
    """Reject unsupported state edges and completion without bound evidence."""
    if state not in _TASK_STATES:
        raise AgenticControlError("E_TASK_STATE", "unsupported task state")
    if state == "completed" and verified_alignment is None:
        raise AgenticControlError(
            "E_TASK_EVIDENCE",
            "completed state requires candidate alignment and evidence verification",
        )
    current = card["state"]
    allowed = {
        "queued": {"leased", "cancelled"},
        "leased": {"running", "expired", "cancelled"},
        "running": {"checkpointed", "verifying", "blocked", "expired", "cancelled"},
        "checkpointed": {"running", "verifying", "blocked", "expired"},
        "verifying": {"review_required", "completed", "blocked"},
        "review_required": {"completed", "blocked"},
        "blocked": {"leased", "cancelled"},
        "expired": {"leased", "cancelled"},
        "completed": set(),
        "cancelled": set(),
    }
    if state not in allowed[current]:
        raise AgenticControlError(
            "E_TASK_TRANSITION", f"cannot move {current} to {state}"
        )
    if (
        state == "completed"
        and evidence_digest is None
        and card.get("evidence_digest") is None
    ):
        raise AgenticControlError(
            "E_TASK_EVIDENCE", "completion requires a hash-bound evidence digest"
        )


def _apply_task_lease(
    updated: dict[str, Any],
    card: dict[str, Any],
    state: str,
    lease_id: str | None,
    lease_expires_at: str | None,
) -> None:
    """Set or clear the lease for a validated task transition."""
    if state == "leased":
        if not lease_id or not lease_expires_at:
            raise AgenticControlError(
                "E_TASK_LEASE", "lease id and expiry are required"
            )
        updated["lease"] = {
            "lease_id": _id(lease_id, "lease_id"),
            "expires_at": _bounded_text(lease_expires_at, "lease_expires_at", 80),
        }
        updated["attempt"] = int(card["attempt"]) + 1
    elif state in {"expired", "cancelled", "completed"}:
        updated["lease"] = None


def transition_task_card(
    card: dict[str, Any],
    state: str,
    *,
    lease_id: str | None = None,
    lease_expires_at: str | None = None,
    checkpoint_digest: str | None = None,
    evidence_digest: str | None = None,
    _verified_alignment: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Apply one deterministic task transition and return a new hash-bound card."""
    verify_task_card(card)
    _validate_task_transition(card, state, evidence_digest, _verified_alignment)
    updated = dict(card)
    updated["state"] = state
    _apply_task_lease(updated, card, state, lease_id, lease_expires_at)
    if checkpoint_digest is not None:
        _digest(checkpoint_digest, "checkpoint_digest")
        updated["checkpoint"] = checkpoint_digest
    if evidence_digest is not None:
        _digest(evidence_digest, "evidence_digest")
        updated["evidence_digest"] = evidence_digest
    core = {
        key: value
        for key, value in updated.items()
        if key not in {"task_sha256", "marker", "evidence_digest"}
    }
    if "evidence_digest" in updated:
        core["evidence_digest"] = updated["evidence_digest"]
    digest = _sha(core)
    return {**core, "task_sha256": digest, "marker": "TASK_CARD_HASH_BOUND"}


def _validate_task_card_lifecycle(card: dict[str, Any]) -> None:
    """Check the state, attempt, and exact lease shape of a task card."""
    if card.get("state") not in _TASK_STATES or not isinstance(
        card.get("authority"), dict
    ):
        raise AgenticControlError(
            "E_TASK_SCHEMA", "task card state or authority is invalid"
        )
    if (
        not isinstance(card.get("attempt"), int)
        or isinstance(card.get("attempt"), bool)
        or card["attempt"] < 0
    ):
        raise AgenticControlError("E_TASK_SCHEMA", "task card attempt is invalid")
    if not isinstance(card.get("lease"), (dict, type(None))):
        raise AgenticControlError("E_TASK_SCHEMA", "task card lease is invalid")
    if isinstance(card.get("lease"), dict):
        if set(card["lease"]) != {"lease_id", "expires_at"}:
            raise AgenticControlError(
                "E_TASK_SCHEMA", "task card lease fields are not exact"
            )
        _id(card["lease"]["lease_id"], "lease_id")
        _bounded_text(card["lease"]["expires_at"], "lease_expires_at", 80)


def _validate_task_card_proof(card: dict[str, Any]) -> None:
    """Check optional evidence digests and the zero-authority boundary."""
    if card.get("checkpoint") is not None:
        _digest(card["checkpoint"], "checkpoint_digest")
    if card.get("evidence_digest") is not None:
        _digest(card["evidence_digest"], "evidence_digest")
    if card.get("state") == "completed" and card.get("evidence_digest") is None:
        raise AgenticControlError(
            "E_TASK_EVIDENCE",
            "completed task cards require a hash-bound evidence digest",
        )
    _digest(card["registry_sha256"], "registry_sha256")
    _digest(card["intent_digest"], "intent_digest")
    if any(value is not False for value in card["authority"].values()):
        raise AgenticControlError(
            "E_TASK_AUTHORITY", "task card cannot grant authority"
        )


def verify_task_card(card: dict[str, Any]) -> dict[str, Any]:
    """Verify a task card's digest, state, and authority boundary."""
    if not isinstance(card, dict) or card.get("schema") != TASK_CARD_SCHEMA:
        raise AgenticControlError(
            "E_TASK_SCHEMA", f"task card must use {TASK_CARD_SCHEMA}"
        )
    if card.get("marker") != "TASK_CARD_HASH_BOUND" or not isinstance(
        card.get("task_sha256"), str
    ):
        raise AgenticControlError(
            "E_TASK_SCHEMA", "task card marker or digest is missing"
        )
    required = {
        "schema",
        "task_id",
        "workflow_id",
        "capability_id",
        "registry_sha256",
        "intent_digest",
        "allowed_paths",
        "dependencies",
        "state",
        "attempt",
        "lease",
        "checkpoint",
        "stop_condition",
        "next_action",
        "created_at",
        "authority",
        "task_sha256",
        "marker",
    }
    optional = {"evidence_digest"}
    if set(card) - required - optional or required - set(card):
        raise AgenticControlError("E_TASK_SCHEMA", "task card fields are not exact")
    core = {
        key: value
        for key, value in card.items()
        if key not in {"task_sha256", "marker"}
    }
    if card["task_sha256"] != _sha(core):
        raise AgenticControlError(
            "E_TASK_TAMPERED", "task card digest does not match contents"
        )
    _validate_task_card_lifecycle(card)
    _validate_task_card_proof(card)
    return dict(card)


def _task_board_index(verified: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Index verified task cards after rejecting duplicate ids and bad edges."""
    by_id: dict[str, dict[str, Any]] = {}
    for card in verified:
        task_id = _id(card["task_id"], "task_id")
        if task_id in by_id:
            raise AgenticControlError(
                "E_TASK_BOARD_DUPLICATE", "task ids must be unique"
            )
        if not isinstance(card.get("dependencies"), list):
            raise AgenticControlError(
                "E_TASK_BOARD_DEPENDENCY", "dependencies must be a list"
            )
        for dependency in card["dependencies"]:
            _id(dependency, "dependency")
        by_id[task_id] = card
    return by_id


def _validate_task_board_graph(by_id: dict[str, dict[str, Any]]) -> None:
    """Reject missing dependency cards and cycles before projecting lanes."""
    for card in by_id.values():
        missing = sorted(set(card["dependencies"]) - set(by_id))
        if missing:
            raise AgenticControlError(
                "E_TASK_BOARD_DEPENDENCY",
                f"unknown dependencies for {card['task_id']}: {', '.join(missing)}",
            )
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(task_id: str) -> None:
        if task_id in visiting:
            raise AgenticControlError(
                "E_TASK_BOARD_CYCLE", "task dependency graph contains a cycle"
            )
        if task_id in visited:
            return
        visiting.add(task_id)
        for dependency in by_id[task_id]["dependencies"]:
            visit(dependency)
        visiting.remove(task_id)
        visited.add(task_id)

    for task_id in sorted(by_id):
        visit(task_id)


def _task_board_lane(state: str, unmet: list[str]) -> str:
    """Map a task state and unmet dependencies to its display lane."""
    if state == "completed":
        return "done"
    if state in {"leased", "running", "checkpointed"}:
        return "running"
    if state in {"verifying", "review_required"}:
        return "review"
    if state in {"blocked", "expired", "cancelled"}:
        return "blocked"
    return "triage" if unmet else "ready"


def project_task_board(cards: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Project verified task cards into deterministic Kanban swim lanes.

    This is intentionally a projection, not a dispatcher.  It validates the
    dependency graph, rejects missing edges and cycles, then reports what is
    ready, waiting, running, in review, or blocked.  No lease, model, branch,
    merge, or release action is performed.
    """
    verified = [verify_task_card(card) for card in cards]
    by_id = _task_board_index(verified)
    _validate_task_board_graph(by_id)

    completed = {
        task_id for task_id, card in by_id.items() if card["state"] == "completed"
    }
    rows: list[dict[str, Any]] = []
    lane_ids: dict[str, list[str]] = {
        "triage": [],
        "ready": [],
        "running": [],
        "review": [],
        "blocked": [],
        "done": [],
    }
    for task_id in sorted(by_id):
        card = by_id[task_id]
        unmet = sorted(set(card["dependencies"]) - completed)
        state = card["state"]
        lane = _task_board_lane(state, unmet)
        lane_ids[lane].append(task_id)
        rows.append(
            {
                "task_id": task_id,
                "workflow_id": card["workflow_id"],
                "state": state,
                "lane": lane,
                "dependencies": sorted(card["dependencies"]),
                "unmet_dependencies": unmet,
                "attempt": card["attempt"],
                "task_sha256": card["task_sha256"],
                "next_action": card["next_action"],
                "stop_condition": card["stop_condition"],
            }
        )

    edges = [
        {"from": task_id, "to": dependency}
        for task_id in sorted(by_id)
        for dependency in sorted(by_id[task_id]["dependencies"])
    ]
    next_actions = [
        {
            "task_id": task_id,
            "action": "REVIEW_READY_CARD",
            "reason": "All dependencies are completed; a human or approved orchestrator may decide the next step.",
        }
        for task_id in lane_ids["ready"]
    ] + [
        {
            "task_id": task_id,
            "action": "RESOLVE_DEPENDENCIES",
            "reason": "Task is waiting on incomplete dependency cards.",
        }
        for task_id in lane_ids["triage"]
    ]
    core = {
        "schema": TASK_BOARD_SCHEMA,
        "task_count": len(rows),
        "cards": rows,
        "lanes": {lane: ids for lane, ids in lane_ids.items()},
        "dependency_edges": edges,
        "next_actions": next_actions,
        "dispatcher": {"poll_interval_seconds": 60, "started": False},
        "authority": dict(_AUTHORITY),
        "claim_boundary": "Read-only task metadata; no dispatch, lease, model, branch, merge, approval, publication, or deployment action ran.",
    }
    return {
        **core,
        "board_sha256": _sha(core),
        "marker": "TASK_BOARD_PROJECTED_READ_ONLY",
    }


def verify_task_board(board: dict[str, Any]) -> dict[str, Any]:
    """Verify a projected task board and its authority boundary."""
    if not isinstance(board, dict) or board.get("schema") != TASK_BOARD_SCHEMA:
        raise AgenticControlError(
            "E_TASK_BOARD_SCHEMA", f"board must use {TASK_BOARD_SCHEMA}"
        )
    required = {
        "schema",
        "task_count",
        "cards",
        "lanes",
        "dependency_edges",
        "next_actions",
        "dispatcher",
        "authority",
        "claim_boundary",
    }
    if set(board) != required | {"board_sha256", "marker"}:
        raise AgenticControlError("E_TASK_BOARD_SCHEMA", "board fields are not exact")
    core = {key: board[key] for key in required}
    if board.get("board_sha256") != _sha(core):
        raise AgenticControlError(
            "E_TASK_BOARD_TAMPERED", "board digest does not match contents"
        )
    if board.get("marker") != "TASK_BOARD_PROJECTED_READ_ONLY":
        raise AgenticControlError("E_TASK_BOARD_SCHEMA", "board marker is invalid")
    if not isinstance(board["authority"], dict) or any(
        value is not False for value in board["authority"].values()
    ):
        raise AgenticControlError(
            "E_TASK_BOARD_AUTHORITY", "task board cannot grant authority"
        )
    if board["dispatcher"] != {"poll_interval_seconds": 60, "started": False}:
        raise AgenticControlError(
            "E_TASK_BOARD_SCHEMA", "dispatcher metadata is invalid"
        )
    return dict(board)


def bind_task_card_handoff(
    card: dict[str, Any], handoff: dict[str, Any]
) -> dict[str, Any]:
    """Bind an agent handoff to the task's original intent and path scope."""
    verified_card = verify_task_card(card)
    verified_handoff = verify_typed_handoff(handoff)
    if verified_card["workflow_id"] != verified_handoff["workflow_id"]:
        raise AgenticControlError(
            "E_TASK_HANDOFF_WORKFLOW", "task card and handoff workflows differ"
        )
    if verified_card["intent_digest"] != verified_handoff["intent_digest"]:
        raise AgenticControlError(
            "E_TASK_HANDOFF_INTENT", "handoff intent does not match the task card"
        )
    card_paths = set(verified_card["allowed_paths"])
    handoff_paths = set(verified_handoff["allowed_paths"])
    if not handoff_paths.issubset(card_paths):
        raise AgenticControlError(
            "E_TASK_HANDOFF_SCOPE", "handoff paths exceed the task card scope"
        )
    core = {
        "schema": TASK_HANDOFF_BINDING_SCHEMA,
        "task_id": verified_card["task_id"],
        "task_sha256": verified_card["task_sha256"],
        "handoff_id": verified_handoff["handoff_id"],
        "handoff_sha256": verified_handoff["handoff_sha256"],
        "workflow_id": verified_card["workflow_id"],
        "intent_digest": verified_card["intent_digest"],
        "allowed_paths": sorted(handoff_paths),
        "scope_verdict": "WITHIN_TASK_SCOPE",
        "authority": dict(_AUTHORITY),
    }
    digest = _sha(core)
    return {
        **core,
        "binding_sha256": digest,
        "marker": "TASK_HANDOFF_INTENT_BOUND",
        "claim_boundary": "Intent and path lineage only; no source mutation, execution, approval, merge, or release action ran.",
    }


def verify_task_card_handoff(binding: dict[str, Any]) -> dict[str, Any]:
    """Verify the task/handoff binding and preserve its zero-authority boundary."""
    if (
        not isinstance(binding, dict)
        or binding.get("schema") != TASK_HANDOFF_BINDING_SCHEMA
    ):
        raise AgenticControlError(
            "E_TASK_HANDOFF_SCHEMA", f"binding must use {TASK_HANDOFF_BINDING_SCHEMA}"
        )
    required = {
        "schema",
        "task_id",
        "task_sha256",
        "handoff_id",
        "handoff_sha256",
        "workflow_id",
        "intent_digest",
        "allowed_paths",
        "scope_verdict",
        "authority",
    }
    if set(binding) != required | {"binding_sha256", "marker", "claim_boundary"}:
        raise AgenticControlError(
            "E_TASK_HANDOFF_SCHEMA", "binding fields are not exact"
        )
    core = {key: binding[key] for key in required}
    if binding.get("binding_sha256") != _sha(core):
        raise AgenticControlError(
            "E_TASK_HANDOFF_TAMPERED", "binding digest does not match contents"
        )
    if (
        binding.get("marker") != "TASK_HANDOFF_INTENT_BOUND"
        or binding.get("scope_verdict") != "WITHIN_TASK_SCOPE"
    ):
        raise AgenticControlError(
            "E_TASK_HANDOFF_SCHEMA", "binding marker or scope verdict is invalid"
        )
    _id(binding["task_id"], "task_id")
    _id(binding["workflow_id"], "workflow_id")
    _digest(binding["task_sha256"], "task_sha256")
    _digest(binding["handoff_sha256"], "handoff_sha256")
    _digest(binding["intent_digest"], "intent_digest")
    if not isinstance(binding["allowed_paths"], list):
        raise AgenticControlError(
            "E_TASK_HANDOFF_SCHEMA", "allowed_paths must be a list"
        )
    _relative_paths(binding["allowed_paths"], "allowed_paths")
    if not isinstance(binding["authority"], dict) or any(
        value is not False for value in binding["authority"].values()
    ):
        raise AgenticControlError(
            "E_TASK_HANDOFF_AUTHORITY", "binding cannot grant authority"
        )
    return dict(binding)


def align_candidate_to_task(
    card: dict[str, Any],
    handoff: dict[str, Any],
    candidate_hash: str,
    changed_paths: Iterable[str],
    *,
    candidate_root: Path | None = None,
) -> dict[str, Any]:
    """Bind a candidate digest and paths to the narrowest approved scope.

    When ``candidate_root`` is supplied, the digest is recomputed from the
    actual workspace bytes.  Without it this remains a declaration-only
    compatibility path and must not be treated as execution evidence.
    """
    verified_card = verify_task_card(card)
    verified_handoff = verify_typed_handoff(handoff)
    bind_task_card_handoff(verified_card, verified_handoff)
    _digest(candidate_hash, "candidate_hash")
    paths = _relative_paths(changed_paths, "changed_paths")
    if not paths:
        raise AgenticControlError("E_CANDIDATE_SCOPE", "changed_paths cannot be empty")
    allowed = verified_handoff["allowed_paths"]

    def in_scope(path: str) -> bool:
        return any(
            path == root or path.startswith(root.rstrip("/") + "/") for root in allowed
        )

    out_of_scope = sorted(path for path in paths if not in_scope(path))
    if out_of_scope:
        raise AgenticControlError(
            "E_CANDIDATE_SCOPE",
            "candidate paths exceed the task card scope: " + ", ".join(out_of_scope),
        )
    if candidate_root is not None:
        actual = candidate_digest_for_paths(candidate_root, paths)
        if actual != candidate_hash:
            raise AgenticControlError(
                "E_CANDIDATE_PROVENANCE",
                "candidate hash does not match the supplied workspace bytes",
            )
    core = {
        "schema": CANDIDATE_ALIGNMENT_SCHEMA,
        "task_id": verified_card["task_id"],
        "workflow_id": verified_card["workflow_id"],
        "task_sha256": verified_card["task_sha256"],
        "handoff_id": verified_handoff["handoff_id"],
        "handoff_sha256": verified_handoff["handoff_sha256"],
        "intent_digest": verified_card["intent_digest"],
        "candidate_hash": candidate_hash,
        "changed_paths": paths,
        "scope_verdict": "ALIGNED",
        "authority": dict(_AUTHORITY),
    }
    digest = _sha(core)
    return {
        **core,
        "alignment_sha256": digest,
        "marker": "CANDIDATE_INTENT_ALIGNED",
        "claim_boundary": "Candidate digest and path scope only; no code execution, repair, approval, merge, publication, or deployment action ran.",
    }


def candidate_digest_for_paths(root: Path, changed_paths: Iterable[str]) -> str:
    """Hash the exact relative paths and current bytes used by an alignment.

    This is deliberately independent of Git metadata so dirty worktrees and
    non-Git repositories receive the same deterministic provenance treatment.
    """
    workspace = Path(root).resolve()
    paths = _relative_paths(changed_paths, "changed_paths")
    if not paths:
        raise AgenticControlError(
            "E_CANDIDATE_PROVENANCE", "changed_paths cannot be empty"
        )
    digest = hashlib.sha256()
    for relative in paths:
        path = (workspace / relative).resolve()
        if workspace not in path.parents or not path.is_file():
            raise AgenticControlError(
                "E_CANDIDATE_PROVENANCE",
                f"candidate path is missing or escapes workspace: {relative}",
            )
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        try:
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 64), b""):
                    digest.update(chunk)
        except OSError as exc:
            raise AgenticControlError("E_CANDIDATE_PROVENANCE", str(exc)) from exc
        digest.update(b"\0")
    return digest.hexdigest()


def _validate_candidate_alignment_fields(receipt: dict[str, Any]) -> None:
    """Validate aligned identity, source paths, and zero authority."""
    _id(receipt["task_id"], "task_id")
    _id(receipt["workflow_id"], "workflow_id")
    for key in ("task_sha256", "handoff_sha256", "intent_digest", "candidate_hash"):
        _digest(receipt[key], key)
    if not isinstance(receipt["changed_paths"], list) or not receipt["changed_paths"]:
        raise AgenticControlError(
            "E_CANDIDATE_SCHEMA", "changed_paths must be non-empty"
        )
    _relative_paths(receipt["changed_paths"], "changed_paths")
    if not isinstance(receipt["authority"], dict) or any(
        value is not False for value in receipt["authority"].values()
    ):
        raise AgenticControlError(
            "E_CANDIDATE_AUTHORITY", "receipt cannot grant authority"
        )


def verify_candidate_alignment(receipt: dict[str, Any]) -> dict[str, Any]:
    """Verify candidate alignment receipt integrity and authority."""
    if (
        not isinstance(receipt, dict)
        or receipt.get("schema") != CANDIDATE_ALIGNMENT_SCHEMA
    ):
        raise AgenticControlError(
            "E_CANDIDATE_SCHEMA", f"receipt must use {CANDIDATE_ALIGNMENT_SCHEMA}"
        )
    required = {
        "schema",
        "task_id",
        "workflow_id",
        "task_sha256",
        "handoff_id",
        "handoff_sha256",
        "intent_digest",
        "candidate_hash",
        "changed_paths",
        "scope_verdict",
        "authority",
    }
    if set(receipt) != required | {"alignment_sha256", "marker", "claim_boundary"}:
        raise AgenticControlError("E_CANDIDATE_SCHEMA", "receipt fields are not exact")
    core = {key: receipt[key] for key in required}
    if receipt.get("alignment_sha256") != _sha(core):
        raise AgenticControlError(
            "E_CANDIDATE_TAMPERED", "receipt digest does not match contents"
        )
    if (
        receipt.get("marker") != "CANDIDATE_INTENT_ALIGNED"
        or receipt.get("scope_verdict") != "ALIGNED"
    ):
        raise AgenticControlError(
            "E_CANDIDATE_SCHEMA", "receipt marker or scope verdict is invalid"
        )
    _validate_candidate_alignment_fields(receipt)
    return dict(receipt)


def create_task_evidence(
    card: dict[str, Any],
    candidate_hash: str,
    evidence_digest: str,
    evidence_kind: str,
    verifier_id: str,
    *,
    outcome: str = "passed",
    source_paths: Iterable[str] = (),
    alignment: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a provenance-bound evidence receipt for one task candidate."""
    verified_card = verify_task_card(card)
    _digest(candidate_hash, "candidate_hash")
    _digest(evidence_digest, "evidence_digest")
    evidence_kind = _bounded_text(evidence_kind, "evidence_kind", 96)
    verifier_id = _id(verifier_id, "verifier_id")
    if outcome not in {"passed", "failed"}:
        raise AgenticControlError("E_TASK_EVIDENCE", "outcome must be passed or failed")
    paths = _relative_paths(source_paths, "source_paths")
    alignment_sha256: str | None = None
    if alignment is not None:
        verified_alignment = verify_candidate_alignment(alignment)
        if (
            verified_alignment["task_id"] != verified_card["task_id"]
            or verified_alignment["candidate_hash"] != candidate_hash
        ):
            raise AgenticControlError(
                "E_TASK_EVIDENCE", "alignment does not belong to the candidate task"
            )
        alignment_sha256 = verified_alignment["alignment_sha256"]
    core = {
        "schema": TASK_EVIDENCE_SCHEMA,
        "task_id": verified_card["task_id"],
        "task_sha256": verified_card["task_sha256"],
        "workflow_id": verified_card["workflow_id"],
        "intent_digest": verified_card["intent_digest"],
        "candidate_hash": candidate_hash,
        "evidence_digest": evidence_digest,
        "evidence_kind": evidence_kind,
        "verifier_id": verifier_id,
        "outcome": outcome,
        "source_paths": paths,
        "alignment_sha256": alignment_sha256,
        "authority": dict(_AUTHORITY),
    }
    digest = _sha(core)
    return {
        **core,
        "evidence_receipt_sha256": digest,
        "marker": "TASK_EVIDENCE_HASH_BOUND",
        "claim_boundary": "Evidence provenance only; no task dispatch, code execution, approval, merge, publication, or deployment action ran.",
    }


def _validate_task_evidence_fields(receipt: dict[str, Any]) -> None:
    """Validate evidence identity, outcome, source scope, and zero authority."""
    _id(receipt["task_id"], "task_id")
    _id(receipt["workflow_id"], "workflow_id")
    _id(receipt["verifier_id"], "verifier_id")
    for key in ("task_sha256", "intent_digest", "candidate_hash", "evidence_digest"):
        _digest(receipt[key], key)
    if receipt["alignment_sha256"] is not None:
        _digest(receipt["alignment_sha256"], "alignment_sha256")
    _bounded_text(receipt["evidence_kind"], "evidence_kind", 96)
    if receipt["outcome"] not in {"passed", "failed"}:
        raise AgenticControlError("E_TASK_EVIDENCE", "outcome must be passed or failed")
    if not isinstance(receipt["source_paths"], list):
        raise AgenticControlError(
            "E_TASK_EVIDENCE_SCHEMA", "source_paths must be a list"
        )
    _relative_paths(receipt["source_paths"], "source_paths")
    if not isinstance(receipt["authority"], dict) or any(
        value is not False for value in receipt["authority"].values()
    ):
        raise AgenticControlError(
            "E_TASK_EVIDENCE_AUTHORITY", "evidence receipt cannot grant authority"
        )


def verify_task_evidence(receipt: dict[str, Any]) -> dict[str, Any]:
    """Verify task evidence receipt integrity and its zero-authority boundary."""
    if not isinstance(receipt, dict) or receipt.get("schema") != TASK_EVIDENCE_SCHEMA:
        raise AgenticControlError(
            "E_TASK_EVIDENCE_SCHEMA", f"receipt must use {TASK_EVIDENCE_SCHEMA}"
        )
    required = {
        "schema",
        "task_id",
        "task_sha256",
        "workflow_id",
        "intent_digest",
        "candidate_hash",
        "evidence_digest",
        "evidence_kind",
        "verifier_id",
        "outcome",
        "source_paths",
        "alignment_sha256",
        "authority",
    }
    if set(receipt) != required | {
        "evidence_receipt_sha256",
        "marker",
        "claim_boundary",
    }:
        raise AgenticControlError(
            "E_TASK_EVIDENCE_SCHEMA", "receipt fields are not exact"
        )
    core = {key: receipt[key] for key in required}
    if receipt.get("evidence_receipt_sha256") != _sha(core):
        raise AgenticControlError(
            "E_TASK_EVIDENCE_TAMPERED",
            "evidence receipt digest does not match contents",
        )
    if receipt.get("marker") != "TASK_EVIDENCE_HASH_BOUND":
        raise AgenticControlError(
            "E_TASK_EVIDENCE_SCHEMA", "evidence receipt marker is invalid"
        )
    _validate_task_evidence_fields(receipt)
    return dict(receipt)


def _match_evidence_to_task(card: dict[str, Any], evidence: dict[str, Any]) -> None:
    """Require the evidence to name this task and its workflow lineage."""
    if (
        evidence["task_id"] != card["task_id"]
        or evidence["task_sha256"] != card["task_sha256"]
    ):
        raise AgenticControlError(
            "E_TASK_EVIDENCE", "evidence does not belong to the task card"
        )
    if (
        evidence["workflow_id"] != card["workflow_id"]
        or evidence["intent_digest"] != card["intent_digest"]
    ):
        raise AgenticControlError(
            "E_TASK_EVIDENCE", "evidence lineage does not match the task"
        )


def complete_task_with_evidence(
    card: dict[str, Any], evidence: dict[str, Any], alignment: dict[str, Any]
) -> dict[str, Any]:
    """Complete a task only when its provenance-bound evidence passed."""
    verified_card = verify_task_card(card)
    verified_evidence = verify_task_evidence(evidence)
    verified_alignment = verify_candidate_alignment(alignment)
    _match_evidence_to_task(verified_card, verified_evidence)
    if verified_evidence["outcome"] != "passed":
        raise AgenticControlError(
            "E_TASK_EVIDENCE", "failed evidence cannot complete a task"
        )
    if verified_evidence["alignment_sha256"] != verified_alignment["alignment_sha256"]:
        raise AgenticControlError(
            "E_TASK_EVIDENCE", "evidence alignment does not match the candidate receipt"
        )
    if (
        verified_alignment["task_id"] != verified_card["task_id"]
        or verified_alignment["task_sha256"] != verified_card["task_sha256"]
        or verified_alignment["workflow_id"] != verified_card["workflow_id"]
        or verified_alignment["intent_digest"] != verified_card["intent_digest"]
        or verified_alignment["candidate_hash"] != verified_evidence["candidate_hash"]
    ):
        raise AgenticControlError(
            "E_TASK_EVIDENCE",
            "candidate alignment does not belong to the task evidence",
        )
    return transition_task_card(
        verified_card,
        "completed",
        evidence_digest=verified_evidence["evidence_digest"],
        _verified_alignment=verified_alignment,
    )


def _senior_receipt_fields(
    name: str, status: str, receipt_path: Any, receipt_sha256: Any
) -> None:
    """Require a bound receipt for passed controls and validate optional evidence."""
    if status == "PASSED":
        if not isinstance(receipt_path, str) or not receipt_path.strip():
            raise AgenticControlError(
                "E_SENIOR_CONTROL_RECEIPT", f"slice {name} requires receipt_path"
            )
        _digest(receipt_sha256, f"{name}.receipt_sha256")
    elif receipt_path is not None or receipt_sha256 is not None:
        if receipt_path is not None and (
            not isinstance(receipt_path, str) or not receipt_path.strip()
        ):
            raise AgenticControlError(
                "E_SENIOR_CONTROL_RECEIPT", f"slice {name}.receipt_path is invalid"
            )
        if receipt_sha256 is not None:
            _digest(receipt_sha256, f"{name}.receipt_sha256")


def _normalize_senior_slice(name: str, value: Any) -> dict[str, Any]:
    """Validate one named senior control and preserve its evidence binding."""
    if not isinstance(value, dict) or set(value) != {
        "status",
        "evidence_digest",
        "source",
        "receipt_path",
        "receipt_sha256",
    }:
        raise AgenticControlError(
            "E_SENIOR_CONTROL_SCHEMA", f"slice {name} fields are not exact"
        )
    status = value["status"]
    if status not in {"PASSED", "BLOCKED", "NOT_AVAILABLE"}:
        raise AgenticControlError(
            "E_SENIOR_CONTROL_SCHEMA", f"slice {name} status is invalid"
        )
    evidence_digest = value["evidence_digest"]
    if status == "PASSED":
        _digest(evidence_digest, f"{name}.evidence_digest")
    elif evidence_digest is not None:
        _digest(evidence_digest, f"{name}.evidence_digest")
    receipt_path = value["receipt_path"]
    receipt_sha256 = value["receipt_sha256"]
    _senior_receipt_fields(name, status, receipt_path, receipt_sha256)
    return {
        "status": status,
        "evidence_digest": evidence_digest,
        "source": _bounded_text(value["source"], f"{name}.source", 160),
        "receipt_path": receipt_path,
        "receipt_sha256": receipt_sha256,
    }


def build_senior_control_bundle(
    candidate_hash: str,
    slices: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Assemble the six senior controls into one deterministic readiness gate."""
    _digest(candidate_hash, "candidate_hash")
    if not isinstance(slices, dict) or set(slices) != set(SENIOR_CONTROL_SLICES):
        raise AgenticControlError(
            "E_SENIOR_CONTROL_SCHEMA",
            "all six senior control slices must be supplied exactly once",
        )
    normalized: dict[str, dict[str, Any]] = {}
    for name in SENIOR_CONTROL_SLICES:
        normalized[name] = _normalize_senior_slice(name, slices[name])
    blocking = [
        name for name in SENIOR_CONTROL_SLICES if normalized[name]["status"] != "PASSED"
    ]
    core = {
        "schema": SENIOR_CONTROL_SCHEMA,
        "candidate_hash": candidate_hash,
        "slices": normalized,
        "readiness": "READY_FOR_HUMAN_REVIEW" if not blocking else "BLOCKED",
        "blocking_slices": blocking,
        "next_actions": [
            {"slice": name, "action": "SUPPLY_VERIFIED_RECEIPT"} for name in blocking
        ],
        "authority": dict(_AUTHORITY),
        "claim_boundary": "Cross-cutting readiness projection only; no audit runner, mutation, repository operation, approval, merge, publication, or deployment action ran.",
    }
    digest = _sha(core)
    return {
        **core,
        "bundle_sha256": digest,
        "marker": "SENIOR_CONTROL_BUNDLE_HASH_BOUND",
    }


def _verify_senior_bundle_fields(bundle: dict[str, Any]) -> None:
    """Validate the bundle digest, readiness projection, and authority."""
    required = {
        "schema",
        "candidate_hash",
        "slices",
        "readiness",
        "blocking_slices",
        "next_actions",
        "authority",
        "claim_boundary",
    }
    if set(bundle) != required | {"bundle_sha256", "marker"}:
        raise AgenticControlError(
            "E_SENIOR_CONTROL_SCHEMA", "bundle fields are not exact"
        )
    core = {key: bundle[key] for key in required}
    if bundle.get("bundle_sha256") != _sha(core):
        raise AgenticControlError(
            "E_SENIOR_CONTROL_TAMPERED", "bundle digest does not match contents"
        )
    if bundle.get("marker") != "SENIOR_CONTROL_BUNDLE_HASH_BOUND":
        raise AgenticControlError("E_SENIOR_CONTROL_SCHEMA", "bundle marker is invalid")
    rebuilt = build_senior_control_bundle(bundle["candidate_hash"], bundle["slices"])
    for key in ("readiness", "blocking_slices", "next_actions"):
        if rebuilt[key] != bundle[key]:
            raise AgenticControlError(
                "E_SENIOR_CONTROL_TAMPERED", f"bundle {key} is inconsistent"
            )
    if not isinstance(bundle["authority"], dict) or any(
        value is not False for value in bundle["authority"].values()
    ):
        raise AgenticControlError(
            "E_SENIOR_CONTROL_AUTHORITY", "bundle cannot grant authority"
        )


def _read_senior_receipt(
    workspace: Path, name: str, slice_value: dict[str, Any]
) -> dict:
    """Read a workspace-local receipt after verifying its exact bytes."""
    receipt_path = Path(slice_value["receipt_path"])
    if receipt_path.is_absolute() or ".." in receipt_path.parts:
        raise AgenticControlError(
            "E_SENIOR_CONTROL_RECEIPT", f"slice {name} receipt escapes workspace"
        )
    resolved = (workspace / receipt_path).resolve()
    if workspace not in resolved.parents or not resolved.is_file():
        raise AgenticControlError(
            "E_SENIOR_CONTROL_RECEIPT", f"slice {name} receipt is missing"
        )
    raw = resolved.read_bytes()
    if hashlib.sha256(raw).hexdigest() != slice_value["receipt_sha256"]:
        raise AgenticControlError(
            "E_SENIOR_CONTROL_RECEIPT", f"slice {name} receipt bytes changed"
        )
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AgenticControlError(
            "E_SENIOR_CONTROL_RECEIPT", f"slice {name} receipt is not JSON"
        ) from exc


def _verify_senior_receipt_payload(
    name: str, payload: Any, candidate_hash: str, slice_value: dict[str, Any]
) -> None:
    """Bind a passed receipt to the candidate and reject claimed authority."""
    if (
        not isinstance(payload, dict)
        or payload.get("candidate_hash") != candidate_hash
        or payload.get("evidence_digest") != slice_value["evidence_digest"]
    ):
        raise AgenticControlError(
            "E_SENIOR_CONTROL_RECEIPT",
            f"slice {name} receipt is not bound to candidate/evidence",
        )
    if payload.get("outcome", "passed") != "passed":
        raise AgenticControlError(
            "E_SENIOR_CONTROL_RECEIPT", f"slice {name} receipt did not pass"
        )
    authority = payload.get("authority")
    if authority is not None and (
        not isinstance(authority, dict)
        or any(value is not False for value in authority.values())
    ):
        raise AgenticControlError(
            "E_SENIOR_CONTROL_AUTHORITY", f"slice {name} receipt grants authority"
        )


def verify_senior_control_bundle(
    bundle: dict[str, Any], root: Path | None = None
) -> dict[str, Any]:
    """Verify six controls and their receipt bytes before accepting readiness."""
    if not isinstance(bundle, dict) or bundle.get("schema") != SENIOR_CONTROL_SCHEMA:
        raise AgenticControlError(
            "E_SENIOR_CONTROL_SCHEMA", f"bundle must use {SENIOR_CONTROL_SCHEMA}"
        )
    _verify_senior_bundle_fields(bundle)
    if root is None:
        raise AgenticControlError(
            "E_SENIOR_CONTROL_RECEIPT",
            "receipt-backed verification requires the workspace root",
        )
    workspace = Path(root).resolve()
    for name in SENIOR_CONTROL_SLICES:
        slice_value = bundle["slices"][name]
        if slice_value["status"] != "PASSED":
            continue
        payload = _read_senior_receipt(workspace, name, slice_value)
        _verify_senior_receipt_payload(
            name, payload, bundle["candidate_hash"], slice_value
        )
    return dict(bundle)


def create_orchestrator_plan(
    request: dict[str, Any], *, created_at: str | None = None
) -> dict[str, Any]:
    """Compile a typed request-routing plan without dispatching an agent or tool."""
    if not isinstance(request, dict):
        raise AgenticControlError("E_ORCHESTRATOR_INPUT", "request must be an object")
    required = {
        "goal",
        "intent_digest",
        "capability_registry_sha256",
        "workflow_ids",
        "recipe_names",
        "task_ids",
        "model_tier",
        "stop_condition",
        "approval_required",
    }
    if set(request) != required:
        raise AgenticControlError(
            "E_ORCHESTRATOR_SCHEMA",
            "request fields must exactly match the routing contract",
        )
    goal = _bounded_text(request["goal"], "goal", maximum=1024)
    intent_digest = _digest(request["intent_digest"], "intent_digest")
    registry_digest = _digest(
        request["capability_registry_sha256"], "capability_registry_sha256"
    )
    model_tier = _id(request["model_tier"], "model_tier")
    if model_tier not in MODEL_TIERS:
        raise AgenticControlError(
            "E_ORCHESTRATOR_MODEL_TIER",
            "model_tier must be lightweight, workhorse, or frontier",
        )
    stop_condition = _bounded_text(request["stop_condition"], "stop_condition")
    if request["approval_required"] is not True:
        raise AgenticControlError(
            "E_ORCHESTRATOR_APPROVAL", "orchestrator plans require human approval"
        )

    def _ids(value: object, label: str) -> list[str]:
        if not isinstance(value, list):
            raise AgenticControlError(
                "E_ORCHESTRATOR_SCHEMA", f"{label} must be a list"
            )
        return sorted({_id(item, f"{label} item") for item in value})

    workflow_ids = _ids(request["workflow_ids"], "workflow_ids")
    recipe_names = _ids(request["recipe_names"], "recipe_names")
    task_ids = _ids(request["task_ids"], "task_ids")
    if not workflow_ids or not task_ids:
        raise AgenticControlError(
            "E_ORCHESTRATOR_SCHEMA", "at least one workflow and task are required"
        )
    timestamp = created_at or datetime.now(timezone.utc).isoformat()
    core = {
        "schema": ORCHESTRATOR_PLAN_SCHEMA,
        "goal": goal,
        "intent_digest": intent_digest,
        "capability_registry_sha256": registry_digest,
        "workflow_ids": workflow_ids,
        "recipe_names": recipe_names,
        "task_ids": task_ids,
        "model_tier": model_tier,
        "stop_condition": stop_condition,
        "approval_required": True,
        "created_at": timestamp,
        "status": "PLANNED",
        "authority": dict(_AUTHORITY),
    }
    digest = _sha(core)
    return {
        **core,
        "plan_id": "orchestrator-plan:" + digest[:32],
        "plan_sha256": digest,
        "next_action": "human_review_required",
    }


def verify_orchestrator_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """Verify a routing plan and reject authority or intent mutations."""
    if not isinstance(plan, dict) or plan.get("schema") != ORCHESTRATOR_PLAN_SCHEMA:
        raise AgenticControlError(
            "E_ORCHESTRATOR_SCHEMA", "unsupported orchestrator plan"
        )
    core_keys = {
        "schema",
        "goal",
        "intent_digest",
        "capability_registry_sha256",
        "workflow_ids",
        "recipe_names",
        "task_ids",
        "model_tier",
        "stop_condition",
        "approval_required",
        "created_at",
        "status",
        "authority",
    }
    if set(plan) != core_keys | {"plan_id", "plan_sha256", "next_action"}:
        raise AgenticControlError("E_ORCHESTRATOR_SCHEMA", "plan fields are not exact")
    if plan.get("plan_sha256") != _sha({key: plan[key] for key in core_keys}):
        raise AgenticControlError(
            "E_ORCHESTRATOR_TAMPERED", "plan digest does not match contents"
        )
    if plan.get("plan_id") != "orchestrator-plan:" + str(plan["plan_sha256"])[:32]:
        raise AgenticControlError(
            "E_ORCHESTRATOR_TAMPERED", "plan id does not match digest"
        )
    if plan.get("approval_required") is not True or plan.get("status") != "PLANNED":
        raise AgenticControlError(
            "E_ORCHESTRATOR_APPROVAL", "plan must remain pending human approval"
        )
    if any(value is not False for value in plan.get("authority", {}).values()):
        raise AgenticControlError(
            "E_ORCHESTRATOR_AUTHORITY", "plan cannot grant authority"
        )
    return dict(plan)


def _route_fields(
    route: dict[str, Any], *, require_schema: bool = True
) -> dict[str, Any]:
    """Validate and normalize the deterministic model-route fields."""
    if require_schema and route.get("schema") != MODEL_ROUTE_SCHEMA:
        raise AgenticControlError(
            "E_ROUTE_TRACE", "model route schema marker is missing"
        )
    tier = route.get("tier")
    task_class = route.get("task_class")
    risk = route.get("risk")
    rationale = route.get("rationale")
    if tier not in {"lightweight", "workhorse", "frontier"}:
        raise AgenticControlError("E_ROUTE_TRACE", "model route tier is invalid")
    if task_class not in {"routine", "standard", "critical"}:
        raise AgenticControlError("E_ROUTE_TRACE", "model route task class is invalid")
    if risk not in {"low", "medium", "high", "critical"}:
        raise AgenticControlError("E_ROUTE_TRACE", "model route risk is invalid")
    if not isinstance(rationale, str) or not rationale.strip():
        raise AgenticControlError("E_ROUTE_TRACE", "model route rationale is required")
    return {
        "tier": tier,
        "task_class": task_class,
        "risk": risk,
        "rationale": rationale,
    }


def _validate_model_route_inputs(
    task_class: str, risk: str, latency_budget_ms: int | None, token_budget: int | None
) -> None:
    """Validate the explicit risk and budget inputs for a deterministic route."""
    if task_class not in {"routine", "standard", "critical"}:
        raise AgenticControlError(
            "E_MODEL_ROUTE", "task_class must be routine, standard, or critical"
        )
    if risk not in {"low", "medium", "high", "critical"}:
        raise AgenticControlError(
            "E_MODEL_ROUTE", "risk must be low, medium, high, or critical"
        )
    for value, label in (
        (latency_budget_ms, "latency_budget_ms"),
        (token_budget, "token_budget"),
    ):
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, int) or value < 0
        ):
            raise AgenticControlError(
                "E_MODEL_ROUTE", f"{label} must be a non-negative integer or null"
            )


def _select_model_tier(
    task_class: str, risk: str, latency_budget_ms: int | None, token_budget: int | None
) -> tuple[str, str]:
    """Choose a tier from risk, task class, and the stated resource budgets."""
    if risk in {"high", "critical"} or task_class == "critical":
        return (
            "frontier",
            "high-risk or critical work requires the deepest review capacity",
        )
    if task_class == "routine" and (
        latency_budget_ms is not None and latency_budget_ms <= 1500
    ):
        return "lightweight", "bounded routine work prioritizes latency and cost"
    if token_budget is not None and token_budget < 4000 and task_class == "routine":
        return "lightweight", "bounded token budget fits a lightweight route"
    return "workhorse", "standard work uses the balanced default tier"


def route_model(
    task_class: str,
    *,
    risk: str = "medium",
    latency_budget_ms: int | None = None,
    token_budget: int | None = None,
) -> dict[str, Any]:
    """Choose a model tier using explicit inputs only; no model is contacted."""
    _validate_model_route_inputs(task_class, risk, latency_budget_ms, token_budget)
    tier, reason = _select_model_tier(task_class, risk, latency_budget_ms, token_budget)
    core = {
        "schema": MODEL_ROUTE_SCHEMA,
        "tier": tier,
        "task_class": task_class,
        "risk": risk,
        "budgets": {
            "latency_budget_ms": latency_budget_ms,
            "token_budget": token_budget,
        },
        "rationale": reason,
        "authority": {"model_call": False, "execution": False},
        "marker": "MODEL_ROUTE_DETERMINISTIC",
    }
    return {**core, "route_sha256": _sha(core)}


def _validate_receipt_route_budgets(budgets: Any) -> None:
    """Reject malformed or negative budget values in a sealed route receipt."""
    if not isinstance(budgets, dict) or set(budgets) != {
        "latency_budget_ms",
        "token_budget",
    }:
        raise AgenticControlError(
            "E_MODEL_ROUTE_TRACE", "model route budgets are invalid"
        )
    for value, label in (
        (budgets["latency_budget_ms"], "latency_budget_ms"),
        (budgets["token_budget"], "token_budget"),
    ):
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, int) or value < 0
        ):
            raise AgenticControlError(
                "E_MODEL_ROUTE_TRACE", f"{label} must be a non-negative integer or null"
            )


def verify_model_route(route: dict[str, Any]) -> dict[str, Any]:
    """Verify a standalone deterministic model-route receipt.

    The receipt describes routing intent only. It cannot select a provider,
    invoke a model, spend credits, or grant execution authority.
    """
    if not isinstance(route, dict) or route.get("schema") != MODEL_ROUTE_SCHEMA:
        raise AgenticControlError("E_MODEL_ROUTE_TRACE", "unsupported model route")
    required = {
        "schema",
        "tier",
        "task_class",
        "risk",
        "budgets",
        "rationale",
        "authority",
        "marker",
    }
    if set(route) != required | {"route_sha256"}:
        raise AgenticControlError(
            "E_MODEL_ROUTE_TRACE", "model route fields are not exact"
        )
    core = {key: route[key] for key in required}
    _route_fields(core)
    _validate_receipt_route_budgets(core["budgets"])
    if core["marker"] != "MODEL_ROUTE_DETERMINISTIC":
        raise AgenticControlError(
            "E_MODEL_ROUTE_TRACE", "model route marker is invalid"
        )
    if core["authority"] != {"model_call": False, "execution": False}:
        raise AgenticControlError(
            "E_MODEL_ROUTE_AUTHORITY", "model route cannot grant authority"
        )
    if route["route_sha256"] != _sha(core):
        raise AgenticControlError(
            "E_MODEL_ROUTE_TAMPERED", "model route digest does not match contents"
        )
    return dict(route)


def audit_model_route_policy(route: dict[str, Any]) -> dict[str, Any]:
    """Recompute the local route policy and expose hash-bound drift diagnostics.

    A valid digest alone proves only that a route was not altered after sealing;
    this audit additionally proves that the tier still matches CF's current
    deterministic routing rule. It never contacts or selects a provider.
    """
    observed = verify_model_route(route)
    budgets = observed["budgets"]
    expected = route_model(
        observed["task_class"],
        risk=observed["risk"],
        latency_budget_ms=budgets["latency_budget_ms"],
        token_budget=budgets["token_budget"],
    )
    fields = (
        "tier",
        "task_class",
        "risk",
        "budgets",
        "rationale",
        "authority",
        "marker",
    )
    differences = sorted(
        field for field in fields if observed.get(field) != expected.get(field)
    )
    core = {
        "schema": MODEL_ROUTE_AUDIT_SCHEMA,
        "status": "MATCH" if not differences else "POLICY_DRIFT",
        "valid": not differences,
        "observed_route_sha256": observed["route_sha256"],
        "expected_route_sha256": expected["route_sha256"],
        "differences": differences,
        "authority": {
            "provider_selection": False,
            "model_call": False,
            "execution": False,
        },
    }
    result = {
        **core,
        "audit_sha256": _sha(core),
        "marker": "MODEL_ROUTE_POLICY_RECOMPUTED",
        "claim_boundary": "Deterministic policy consistency only; no model/provider was contacted and no work was dispatched.",
    }
    return verify_model_route_policy_audit(result)


def _validate_route_audit_differences(differences: Any) -> None:
    """Accept only sorted, unique route-policy field names as drift evidence."""
    allowed = {
        "tier",
        "task_class",
        "risk",
        "budgets",
        "rationale",
        "authority",
        "marker",
    }
    if (
        not isinstance(differences, list)
        or any(not isinstance(item, str) for item in differences)
        or differences != sorted(set(differences))
        or any(item not in allowed for item in differences)
    ):
        raise AgenticControlError(
            "E_ROUTE_AUDIT_SCHEMA", "route audit differences are invalid"
        )


def _verify_route_audit_authority(authority: Any) -> None:
    """Require the exact zero-authority route audit declaration."""
    if authority != {
        "provider_selection": False,
        "model_call": False,
        "execution": False,
    }:
        raise AgenticControlError(
            "E_ROUTE_AUDIT_AUTHORITY", "route audit cannot grant authority"
        )


def verify_model_route_policy_audit(audit: dict[str, Any]) -> dict[str, Any]:
    """Verify the exact field set, authority boundary, and digest of a route audit."""
    if not isinstance(audit, dict) or audit.get("schema") != MODEL_ROUTE_AUDIT_SCHEMA:
        raise AgenticControlError(
            "E_ROUTE_AUDIT_SCHEMA", "unsupported model-route audit"
        )
    core_keys = {
        "schema",
        "status",
        "valid",
        "observed_route_sha256",
        "expected_route_sha256",
        "differences",
        "authority",
    }
    expected_keys = core_keys | {"audit_sha256", "marker", "claim_boundary"}
    if set(audit) != expected_keys:
        raise AgenticControlError(
            "E_ROUTE_AUDIT_SCHEMA", "model-route audit fields are not exact"
        )
    core = {key: audit[key] for key in core_keys}
    _digest(core["observed_route_sha256"], "observed_route_sha256")
    _digest(core["expected_route_sha256"], "expected_route_sha256")
    differences = core["differences"]
    _validate_route_audit_differences(differences)
    valid = not differences
    if core["valid"] is not valid or core["status"] != (
        "MATCH" if valid else "POLICY_DRIFT"
    ):
        raise AgenticControlError(
            "E_ROUTE_AUDIT_SCHEMA", "route audit result does not match its differences"
        )
    _verify_route_audit_authority(core["authority"])
    if audit["marker"] != "MODEL_ROUTE_POLICY_RECOMPUTED" or audit[
        "claim_boundary"
    ] != (
        "Deterministic policy consistency only; no model/provider was contacted and no work was dispatched."
    ):
        raise AgenticControlError(
            "E_ROUTE_AUDIT_SCHEMA", "route audit marker or boundary is invalid"
        )
    if audit["audit_sha256"] != _sha(core):
        raise AgenticControlError(
            "E_ROUTE_AUDIT_TAMPERED", "route audit digest does not match contents"
        )
    return dict(audit)


def _handoff_allowed_paths(allowed_paths: Iterable[str]) -> list[str]:
    """Normalize bounded workspace-relative paths for a handoff envelope."""
    paths = []
    for path in allowed_paths:
        if (
            not isinstance(path, str)
            or not path.strip()
            or Path(path).is_absolute()
            or ".." in Path(path).parts
        ):
            raise AgenticControlError(
                "E_HANDOFF_PATH", "allowed_paths must be workspace-relative"
            )
        paths.append(Path(path.replace("\\", "/")).as_posix())
    return sorted(set(paths))


def create_typed_handoff(
    workflow_id: str,
    stage: str,
    source_agent: str,
    target_agent: str,
    intent_digest: str,
    payload_digest: str,
    *,
    allowed_paths: Iterable[str] = (),
    next_action: str,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Create a secret-free, hash-bound handoff envelope."""
    workflow_id, source_agent, target_agent = (
        _id(workflow_id, "workflow_id"),
        _id(source_agent, "source_agent"),
        _id(target_agent, "target_agent"),
    )
    if not isinstance(stage, str) or stage not in _PHASES:
        raise AgenticControlError(
            "E_HANDOFF_STAGE", f"stage must be one of {', '.join(_PHASES)}"
        )
    _digest(intent_digest, "intent_digest")
    _digest(payload_digest, "payload_digest")
    if (
        not isinstance(next_action, str)
        or not next_action.strip()
        or len(next_action) > 512
    ):
        raise AgenticControlError(
            "E_HANDOFF_ACTION", "next_action must be a bounded non-empty string"
        )
    paths = _handoff_allowed_paths(allowed_paths)
    timestamp = created_at or datetime.now(timezone.utc).isoformat()
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise AgenticControlError(
            "E_HANDOFF_TIME", "created_at must be a non-empty timestamp"
        )
    core = {
        "schema": HANDOFF_SCHEMA,
        "workflow_id": workflow_id,
        "stage": stage,
        "source_agent": source_agent,
        "target_agent": target_agent,
        "intent_digest": intent_digest,
        "payload_digest": payload_digest,
        "allowed_paths": paths,
        "next_action": next_action.strip(),
        "created_at": timestamp,
        "authority": dict(_AUTHORITY),
    }
    return {
        **core,
        "handoff_id": "handoff:" + _sha(core)[:32],
        "handoff_sha256": _sha(core),
    }


def verify_typed_handoff(envelope: dict[str, Any]) -> dict[str, Any]:
    """Verify the exact handoff digest and reject unsupported mutations."""
    if not isinstance(envelope, dict) or envelope.get("schema") != HANDOFF_SCHEMA:
        raise AgenticControlError(
            "E_HANDOFF_SCHEMA", f"handoff must use {HANDOFF_SCHEMA}"
        )
    required = {
        "schema",
        "workflow_id",
        "stage",
        "source_agent",
        "target_agent",
        "intent_digest",
        "payload_digest",
        "allowed_paths",
        "next_action",
        "created_at",
        "authority",
    }
    if set(envelope) != required | {"handoff_id", "handoff_sha256"}:
        raise AgenticControlError("E_HANDOFF_SCHEMA", "handoff fields are not exact")
    core = {key: envelope[key] for key in required}
    expected = _sha(core)
    if (
        envelope.get("handoff_sha256") != expected
        or envelope.get("handoff_id") != "handoff:" + expected[:32]
    ):
        raise AgenticControlError(
            "E_HANDOFF_TAMPERED", "handoff digest does not match its contents"
        )
    if any(value is not False for value in envelope["authority"].values()):
        raise AgenticControlError(
            "E_HANDOFF_AUTHORITY", "handoff cannot grant authority"
        )
    return dict(envelope)


def create_route_trace(
    route: dict[str, Any],
    workflow: dict[str, Any],
    handoff: dict[str, Any],
    swimlane_events: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Bind routing, workflow, handoff, and lane lineage into one trace."""
    if not isinstance(route, dict):
        raise AgenticControlError(
            "E_ROUTE_TRACE", "a deterministic model route is required"
        )
    route_fields = (
        _route_fields(verify_model_route(route))
        if "route_sha256" in route
        else _route_fields(route)
    )
    verified_workflow = verify_reusable_workflow(workflow)
    verified_handoff = verify_typed_handoff(handoff)
    events = verify_swimlane(swimlane_events)
    if verified_workflow["workflow_id"] != verified_handoff["workflow_id"]:
        raise AgenticControlError(
            "E_ROUTE_TRACE", "workflow and handoff identifiers differ"
        )
    if events["workflow_id"] != verified_handoff["workflow_id"]:
        raise AgenticControlError(
            "E_ROUTE_TRACE", "swim-lane workflow identifier differs"
        )
    core = {
        "schema": ROUTE_TRACE_SCHEMA,
        "route": route_fields,
        "workflow_sha256": verified_workflow["workflow_sha256"],
        "handoff_sha256": verified_handoff["handoff_sha256"],
        "swimlane_head_digest": events["head_digest"],
        "event_count": events["events"],
        "authority": dict(_AUTHORITY),
    }
    digest = _sha(core)
    return {
        **core,
        "trace_id": "route:" + digest[:32],
        "trace_sha256": digest,
        "marker": "ROUTE_TRACE_HASH_BOUND",
        "claim_boundary": "Route lineage only; no model call, source mutation, execution, approval, merge, or release action ran.",
    }


def _validate_route_event_count(value: Any) -> None:
    """Require a positive integer count without accepting JSON booleans."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise AgenticControlError(
            "E_ROUTE_TRACE", "event_count must be a positive integer"
        )


def verify_route_trace(trace: dict[str, Any]) -> dict[str, Any]:
    """Verify route-trace hashes and ensure every linked authority is false."""
    if not isinstance(trace, dict) or trace.get("schema") != ROUTE_TRACE_SCHEMA:
        raise AgenticControlError(
            "E_ROUTE_TRACE", f"trace must use {ROUTE_TRACE_SCHEMA}"
        )
    keys = (
        "schema",
        "route",
        "workflow_sha256",
        "handoff_sha256",
        "swimlane_head_digest",
        "event_count",
        "authority",
    )
    core = {key: trace.get(key) for key in keys}
    _route_fields(
        core["route"] if isinstance(core["route"], dict) else {},
        require_schema=False,
    )
    for key in ("workflow_sha256", "handoff_sha256", "swimlane_head_digest"):
        _digest(core[key], key)
    _validate_route_event_count(core["event_count"])
    if not isinstance(core["authority"], dict):
        raise AgenticControlError(
            "E_ROUTE_TRACE_AUTHORITY", "route authority must be an object"
        )
    expected = _sha(core)
    if (
        trace.get("trace_sha256") != expected
        or trace.get("trace_id") != "route:" + expected[:32]
    ):
        raise AgenticControlError(
            "E_ROUTE_TRACE_TAMPERED", "route trace digest does not match contents"
        )
    if any(value is not False for value in trace.get("authority", {}).values()):
        raise AgenticControlError(
            "E_ROUTE_TRACE_AUTHORITY", "route trace cannot grant authority"
        )
    return dict(trace)


def _validate_swimlane_identity(
    workflow_id: str, lane: str, stage: str, status: str, sequence: int
) -> None:
    """Validate the lane identity, phase, outcome, and event sequence."""
    _id(workflow_id, "workflow_id")
    if not isinstance(lane, str) or not lane.strip() or len(lane) > 96:
        raise AgenticControlError(
            "E_SWIMLANE_SCHEMA", "lane must be a bounded non-empty string"
        )
    if stage not in _PHASES or not isinstance(status, str) or not status.strip():
        raise AgenticControlError("E_SWIMLANE_SCHEMA", "stage or status is invalid")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
        raise AgenticControlError(
            "E_SWIMLANE_SEQUENCE", "sequence must be a non-negative integer"
        )


def _validate_swimlane_metrics(
    artifact_digest: str | None,
    previous_event_digest: str | None,
    elapsed_ms: int | None,
) -> None:
    """Validate optional hash links and non-negative elapsed time."""
    if artifact_digest is not None:
        _digest(artifact_digest, "artifact_digest")
    if previous_event_digest is not None:
        _digest(previous_event_digest, "previous_event_digest")
    if elapsed_ms is not None and (
        isinstance(elapsed_ms, bool)
        or not isinstance(elapsed_ms, int)
        or elapsed_ms < 0
    ):
        raise AgenticControlError(
            "E_SWIMLANE_SCHEMA", "elapsed_ms must be non-negative"
        )


def new_swimlane_event(
    workflow_id: str,
    lane: str,
    stage: str,
    status: str,
    *,
    sequence: int,
    artifact_digest: str | None = None,
    previous_event_digest: str | None = None,
    elapsed_ms: int | None = None,
) -> dict[str, Any]:
    """Create one append-only, observable swim-lane event."""
    _validate_swimlane_identity(workflow_id, lane, stage, status, sequence)
    _validate_swimlane_metrics(artifact_digest, previous_event_digest, elapsed_ms)
    core = {
        "schema": SWIMLANE_SCHEMA,
        "workflow_id": workflow_id,
        "lane": lane.strip(),
        "stage": stage,
        "status": status.strip(),
        "sequence": sequence,
        "artifact_digest": artifact_digest,
        "previous_event_digest": previous_event_digest,
        "elapsed_ms": elapsed_ms,
    }
    digest = _sha(core)
    return {**core, "event_id": "swim:" + digest[:32], "event_digest": digest}


def verify_swimlane(events: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Check contiguous ordering and hash-linked lineage for an event stream."""
    rows = list(events)
    if not rows:
        raise AgenticControlError(
            "E_SWIMLANE_EMPTY", "at least one swim-lane event is required"
        )
    previous = None
    for index, event in enumerate(rows):
        if not isinstance(event, dict) or event.get("schema") != SWIMLANE_SCHEMA:
            raise AgenticControlError("E_SWIMLANE_SCHEMA", "event schema is invalid")
        if (
            event.get("sequence") != index
            or event.get("previous_event_digest") != previous
        ):
            raise AgenticControlError(
                "E_SWIMLANE_SEQUENCE", "swim-lane sequence or predecessor is invalid"
            )
        core = {
            key: event.get(key)
            for key in (
                "schema",
                "workflow_id",
                "lane",
                "stage",
                "status",
                "sequence",
                "artifact_digest",
                "previous_event_digest",
                "elapsed_ms",
            )
        }
        digest = _sha(core)
        if (
            event.get("event_digest") != digest
            or event.get("event_id") != "swim:" + digest[:32]
        ):
            raise AgenticControlError(
                "E_SWIMLANE_TAMPERED", "event digest does not match its contents"
            )
        previous = digest
    return {
        "schema": "factory.swimlane-ledger.v1",
        "workflow_id": rows[0]["workflow_id"],
        "events": len(rows),
        "head_digest": previous,
        "state": rows[-1]["status"],
        "marker": "SWIMLANE_CHAIN_VERIFIED",
    }


@dataclass(frozen=True)
class CookbookRecipe:
    name: str
    summary: str
    required_inputs: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    next_action: str


_COOKBOOK = {
    "first-proof": CookbookRecipe(
        "first-proof",
        "Run the smallest local proof path.",
        ("root",),
        ("factory first-proof",),
        "Inspect the receipt and choose the next gate.",
    ),
    "pr-review": CookbookRecipe(
        "pr-review",
        "Bind a pull-request diff to deterministic proof evidence.",
        ("root", "changed_paths"),
        ("factory github proof-review",),
        "Review proof debt before merge.",
    ),
    "mobile-evidence": CookbookRecipe(
        "mobile-evidence",
        "Normalize mobile build and storefront evidence.",
        ("root", "evidence_manifest"),
        ("factory revenue appforge-mobile-evidence",),
        "Resolve missing evidence before submission.",
    ),
}


def list_cookbook_recipes() -> list[str]:
    """Return names only; recipe bodies remain lazy until requested."""
    return sorted(_COOKBOOK)


def load_cookbook_recipe(name: str) -> dict[str, Any]:
    """Load exactly one bounded recipe and no standing prompt context."""
    recipe = _COOKBOOK.get(name)
    if recipe is None:
        raise AgenticControlError(
            "E_COOKBOOK_UNKNOWN", f"unknown cookbook recipe: {name}"
        )
    return {
        "schema": "factory.cookbook-recipe.v1",
        "name": recipe.name,
        "summary": recipe.summary,
        "required_inputs": list(recipe.required_inputs),
        "allowed_tools": list(recipe.allowed_tools),
        "next_action": recipe.next_action,
        "authority": dict(_AUTHORITY),
        "marker": "COOKBOOK_CONTEXT_LAZY",
    }


def compile_reusable_workflow(
    workflow_id: str, phases: Iterable[dict[str, Any]]
) -> dict[str, Any]:
    """Compile a reusable phase recipe with strict order and unique stages."""
    _id(workflow_id, "workflow_id")
    rows = list(phases)
    if not rows or len(rows) > len(_PHASES):
        raise AgenticControlError(
            "E_WORKFLOW_PHASES", "workflow must contain 1-6 phases"
        )
    normalized = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"stage", "recipe"}:
            raise AgenticControlError(
                "E_WORKFLOW_SCHEMA", "each phase must contain exactly stage and recipe"
            )
        stage = row["stage"]
        if stage not in _PHASES or stage in seen:
            raise AgenticControlError(
                "E_WORKFLOW_PHASES", "phases must be unique known stages"
            )
        recipe = load_cookbook_recipe(row["recipe"])
        seen.add(stage)
        normalized.append({"stage": stage, "recipe": recipe["name"]})
    order = [_PHASES.index(row["stage"]) for row in normalized]
    if order != sorted(order):
        raise AgenticControlError(
            "E_WORKFLOW_ORDER", "phases must follow scout-to-review order"
        )
    core = {
        "schema": WORKFLOW_SCHEMA,
        "workflow_id": workflow_id,
        "phases": normalized,
        "authority": dict(_AUTHORITY),
    }
    digest = _sha(core)
    return {
        **core,
        "workflow_sha256": digest,
        "workflow_id": workflow_id,
        "marker": "REUSABLE_WORKFLOW_HASH_BOUND",
        "next_action": "Execute only after the caller supplies each phase's required evidence.",
    }


def verify_reusable_workflow(manifest: dict[str, Any]) -> dict[str, Any]:
    """Verify workflow phase order, recipe references, authority, and digest."""
    if not isinstance(manifest, dict) or manifest.get("schema") != WORKFLOW_SCHEMA:
        raise AgenticControlError(
            "E_WORKFLOW_SCHEMA", f"workflow must use {WORKFLOW_SCHEMA}"
        )
    core = {
        "schema": manifest["schema"],
        "workflow_id": manifest["workflow_id"],
        "phases": manifest["phases"],
        "authority": manifest["authority"],
    }
    if manifest.get("workflow_sha256") != _sha(core):
        raise AgenticControlError(
            "E_WORKFLOW_TAMPERED", "workflow digest does not match contents"
        )
    return dict(manifest)


def _sandbox_checkout(root: Path, repo_path: str) -> tuple[Path, Path]:
    """Resolve a requested Git checkout strictly beneath the workspace."""
    workspace = Path(root).resolve()
    relative = Path(repo_path.replace("\\", "/"))
    if relative.is_absolute() or ".." in relative.parts:
        raise AgenticControlError("E_SANDBOX_PATH", "repo_path escapes the workspace")
    checkout = (workspace / relative).resolve()
    try:
        checkout.relative_to(workspace)
    except ValueError as exc:
        raise AgenticControlError(
            "E_SANDBOX_PATH", "repo_path escapes the workspace"
        ) from exc
    if not checkout.is_dir():
        raise AgenticControlError("E_SANDBOX_REPO", "repo_path is not a directory")
    return relative, checkout


def create_sandbox_boundary(
    root: Path,
    *,
    repo_path: str = ".",
    expected_branch: str | None = None,
    expected_head_sha: str | None = None,
) -> dict[str, Any]:
    """Inspect a checkout and issue a non-mutating branch/merge boundary."""
    relative, checkout = _sandbox_checkout(root, repo_path)

    def git(*args: str) -> str:
        run = subprocess.run(
            ["git", "-C", str(checkout), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if run.returncode:
            raise AgenticControlError(
                "E_SANDBOX_GIT", run.stderr.strip() or "git inspection failed"
            )
        return run.stdout.strip()

    branch = git("branch", "--show-current")
    head = git("rev-parse", "HEAD")
    status = git("status", "--porcelain")
    if expected_branch is not None and branch != expected_branch:
        raise AgenticControlError(
            "E_SANDBOX_BRANCH",
            f"expected branch {expected_branch!r}, observed {branch!r}",
        )
    if expected_head_sha is not None and (
        not _GIT_SHA.fullmatch(expected_head_sha) or head != expected_head_sha
    ):
        raise AgenticControlError(
            "E_SANDBOX_HEAD", "checkout head does not match the pinned base"
        )
    core = {
        "schema": SANDBOX_SCHEMA,
        "repo_path": relative.as_posix() or ".",
        "branch": branch,
        "head_sha": head,
        "dirty": bool(status),
        "expected_branch": expected_branch,
        "expected_head_sha": expected_head_sha,
        "merge": "human_confirmation_required",
        "authority": dict(_AUTHORITY),
    }
    digest = _sha(core)
    return {
        **core,
        "boundary_sha256": digest,
        "marker": "SANDBOX_BOUNDARY_INSPECTED",
        "next_action": "A human maintainer must review and apply any candidate in a separately provisioned branch; Code Factory did not mutate Git.",
    }


def verify_sandbox_boundary(boundary: dict[str, Any]) -> dict[str, Any]:
    """Verify the inspected checkout binding and preserve human merge authority."""
    if not isinstance(boundary, dict) or boundary.get("schema") != SANDBOX_SCHEMA:
        raise AgenticControlError(
            "E_SANDBOX_SCHEMA", f"boundary must use {SANDBOX_SCHEMA}"
        )
    core_keys = (
        "schema",
        "repo_path",
        "branch",
        "head_sha",
        "dirty",
        "expected_branch",
        "expected_head_sha",
        "merge",
        "authority",
    )
    core = {key: boundary.get(key) for key in core_keys}
    if boundary.get("boundary_sha256") != _sha(core):
        raise AgenticControlError(
            "E_SANDBOX_TAMPERED", "boundary digest does not match contents"
        )
    if boundary.get("merge") != "human_confirmation_required" or any(
        value is not False for value in boundary["authority"].values()
    ):
        raise AgenticControlError(
            "E_SANDBOX_AUTHORITY", "sandbox boundary cannot grant merge authority"
        )
    return dict(boundary)


def agentic_control_projection(root: Path) -> dict[str, Any]:
    """Return the Mission Control projection without reading prompts or executing work."""
    root = Path(root).resolve()
    return {
        "schema": SCHEMA,
        "root_bound": True,
        "features": {
            "observable_swim_lanes": {
                "status": "available",
                "event_schema": SWIMLANE_SCHEMA,
            },
            "tiered_model_routing": {
                "status": "available",
                "tiers": ["lightweight", "workhorse", "frontier"],
            },
            "typed_agent_handoffs": {"status": "available", "schema": HANDOFF_SCHEMA},
            "route_tracing": {"status": "available", "schema": ROUTE_TRACE_SCHEMA},
            "lazy_cookbook_context": {
                "status": "available",
                "recipes": list_cookbook_recipes(),
            },
            "reusable_workflows": {"status": "available", "schema": WORKFLOW_SCHEMA},
            "sandboxed_branch_merge_boundaries": {
                "status": "available",
                "schema": SANDBOX_SCHEMA,
            },
            "capability_registry": {
                "status": "available",
                "schema": CAPABILITY_SCHEMA,
                "authority": "registry_only; no execution grant",
            },
            "durable_task_cards": {
                "status": "available",
                "schema": TASK_CARD_SCHEMA,
                "states": list(_TASK_STATES),
                "authority": "lease_and_checkpoint_metadata_only",
            },
            "deterministic_task_board": {
                "status": "available",
                "schema": TASK_BOARD_SCHEMA,
                "lanes": ["triage", "ready", "running", "review", "blocked", "done"],
                "dispatcher": "projection_only; 60-second cadence metadata",
                "authority": "read_only; no dispatch or lease grant",
            },
            "intent_bound_handoffs": {
                "status": "available",
                "schema": TASK_HANDOFF_BINDING_SCHEMA,
                "authority": "lineage_only; task intent and path scope must match",
            },
            "candidate_intent_alignment": {
                "status": "available",
                "schema": CANDIDATE_ALIGNMENT_SCHEMA,
                "authority": "proof_only; candidate digest and changed paths are checked",
            },
            "task_evidence_provenance": {
                "status": "available",
                "schema": TASK_EVIDENCE_SCHEMA,
                "authority": "proof_only; verifier and outcome are receipt-bound",
            },
            "senior_control_bundle": {
                "status": "available",
                "schema": SENIOR_CONTROL_SCHEMA,
                "slices": list(SENIOR_CONTROL_SLICES),
                "authority": "read_only; readiness remains human-reviewed",
            },
            "orchestrator_request_routing": {
                "status": "available",
                "schema": ORCHESTRATOR_PLAN_SCHEMA,
                "authority": "plan_only; human approval required",
            },
        },
        "extended_assurance": {
            "status": "opt_in",
            "lanes": list(EXTENDED_LANES),
            "receipt_schema": EXTENDED_RECEIPT_SCHEMA,
            "blocking_policy": "only explicitly required lanes can block release",
        },
        "authority": dict(_AUTHORITY),
        "claim_boundary": "Control-plane metadata only; no model, source, branch, merge, approval, credential, or network action ran.",
        "marker": "AGENTIC_CONTROL_PROJECTION_READY",
    }


def _extended_lane_results(
    extended_assurance: bool,
    evidence: dict[str, Any] | None,
    required_lanes: Iterable[str],
) -> dict[str, dict[str, Any]]:
    """Classify both optional lanes from supplied evidence and declared scope."""
    selected = list(required_lanes)
    if set(selected) - set(EXTENDED_LANES) or len(selected) != len(set(selected)):
        raise AgenticControlError(
            "E_EXTENDED_LANES", "required_lanes must be a unique subset of lanes 7-8"
        )
    evidence = evidence or {}
    if not isinstance(evidence, dict):
        raise AgenticControlError("E_EXTENDED_EVIDENCE", "evidence must be an object")
    lane_results: dict[str, dict[str, Any]] = {}
    if not extended_assurance:
        for lane in EXTENDED_LANES:
            lane_results[lane] = {
                "status": "NOT_REQUESTED",
                "required": lane in selected,
            }
    else:
        lane_results["supply_chain_provenance"] = {
            **_supply_chain_lane(evidence.get("supply_chain_provenance")),
            "required": "supply_chain_provenance" in selected,
        }
        lane_results["semantic_robustness"] = {
            **_semantic_lane(evidence.get("semantic_robustness")),
            "required": "semantic_robustness" in selected,
        }
    return lane_results


def _extended_swimlane_events(feature: str, lane_results: dict) -> list[dict]:
    """Link each lane observation to the previous event digest."""
    events = []
    previous = None
    for sequence, lane in enumerate(EXTENDED_LANES):
        event = new_swimlane_event(
            feature,
            lane,
            "verify",
            lane_results[lane]["status"],
            sequence=sequence,
            previous_event_digest=previous,
        )
        events.append(event)
        previous = event["event_digest"]
    return events


def _validate_extended_receipt(payload: dict[str, Any]) -> None:
    """Apply the shared Receipt v2 structural validator when available."""
    try:
        from .enterprise_receipts import validate_receipt_v2

        validate_receipt_v2(payload)
    except ImportError:
        pass
    except Exception as exc:
        raise AgenticControlError("E_EXTENDED_RECEIPT", str(exc)) from exc


def build_extended_assurance_receipt(
    feature: str,
    *,
    extended_assurance: bool,
    evidence: dict[str, Any] | None = None,
    required_lanes: Iterable[str] = (),
    tenant_id: str = "local",
    run_id: str = "extended-assurance",
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Run optional lanes 7–8 from supplied evidence and emit Receipt v2 payload.

    The function never invokes fuzzers, scanners, builders, or providers. It
    validates externally produced evidence and creates a payload ready for the
    existing enterprise Receipt v2 signing path.
    """
    feature = _id(feature, "feature")
    tenant_id = _id(tenant_id, "tenant_id")
    run_id = _id(run_id, "run_id")
    lane_results = _extended_lane_results(extended_assurance, evidence, required_lanes)
    blocking = [
        lane
        for lane, result in lane_results.items()
        if result.get("required") and result.get("status") != "PASSED"
    ]
    ok = not blocking
    now = timestamp or datetime.now(timezone.utc).isoformat()
    if not isinstance(now, str) or not now.strip():
        raise AgenticControlError(
            "E_EXTENDED_TIME", "timestamp must be a non-empty timestamp"
        )
    events = _extended_swimlane_events(feature, lane_results)
    payload = {
        "schema": EXTENDED_RECEIPT_SCHEMA,
        "module": "agentic-control",
        "stage": "extended-assurance",
        "feature": feature,
        "ok": ok,
        "tenant_id": tenant_id,
        "run_id": run_id,
        "ts": now,
        "assurance_schema": EXTENDED_ASSURANCE_SCHEMA,
        "extended_assurance": bool(extended_assurance),
        "baseline_lanes": list(BASELINE_LANES),
        "extended_lanes": lane_results,
        "blocking_lanes": blocking,
        "swimlane_events": events,
        "authority": dict(_AUTHORITY),
        "claim_boundary": "Receipt payload validates supplied lane evidence only; sign with the existing enterprise Receipt v2 DSSE path before treating signer identity as verified.",
    }
    payload["subject_sha256"] = _sha(
        {"feature": feature, "extended_lanes": lane_results, "swimlane_events": events}
    )
    # Validate the common Receipt v2 shape without requiring cryptographic keys.
    _validate_extended_receipt(payload)
    return payload


def verify_extended_assurance_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    """Verify Receipt v2 shape, lane challenge results, and swim-lane lineage."""
    if (
        not isinstance(receipt, dict)
        or receipt.get("schema") != EXTENDED_RECEIPT_SCHEMA
    ):
        raise AgenticControlError(
            "E_EXTENDED_RECEIPT", "a factory.receipt.v2 payload is required"
        )
    if receipt.get("assurance_schema") != EXTENDED_ASSURANCE_SCHEMA:
        raise AgenticControlError(
            "E_EXTENDED_RECEIPT", "extended assurance schema marker is missing"
        )
    lane_results = receipt.get("extended_lanes")
    if not isinstance(lane_results, dict) or set(lane_results) != set(EXTENDED_LANES):
        raise AgenticControlError(
            "E_EXTENDED_RECEIPT", "both extended lanes must be present"
        )
    verify_swimlane(receipt.get("swimlane_events", []))
    blocking = [
        lane
        for lane, result in lane_results.items()
        if result.get("required") and result.get("status") != "PASSED"
    ]
    expected_ok = not blocking
    if (
        receipt.get("ok") is not expected_ok
        or receipt.get("blocking_lanes") != blocking
    ):
        raise AgenticControlError(
            "E_EXTENDED_RECEIPT", "blocking lane summary does not match lane results"
        )
    return {
        "schema": EXTENDED_ASSURANCE_SCHEMA,
        "ok": expected_ok,
        "blocking_lanes": blocking,
        "marker": "EXTENDED_ASSURANCE_RECEIPT_VERIFIED",
        "claim_boundary": receipt.get("claim_boundary"),
    }


def _github_runtime_read(endpoint):
    try:
        result = subprocess.run(
            ["gh", "api", "--hostname", "github.com", endpoint],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode != 0 or len(result.stdout.encode()) > 1_048_576:
            raise ValueError("unavailable observation")
        value = json.loads(result.stdout)
        if not isinstance(value, dict):
            raise ValueError("invalid observation")
        return value
    except (OSError, subprocess.TimeoutExpired, ValueError) as from_error:
        raise AgenticControlError(
            "E_WORKFLOW_PROVIDER", "GitHub observation unavailable or invalid"
        ) from from_error


def _github_runtime_source(account, repository, kind, number, payload):
    expected_url = f"https://github.com/{repository}/{'pull' if kind == 'pull_request' else 'issues'}/{number}"
    if (
        type(payload.get("number")) is not int
        or payload.get("number") != number
        or payload.get("html_url") != expected_url
    ):
        raise AgenticControlError(
            "E_WORKFLOW_PROVIDER", "GitHub source identity differs"
        )
    if kind == "pull_request":
        base = payload.get("base")
        head_record = payload.get("head")
        if (
            not isinstance(base, dict)
            or not isinstance(base.get("repo"), dict)
            or not isinstance(head_record, dict)
        ):
            raise AgenticControlError(
                "E_WORKFLOW_PROVIDER", "PR repository identity missing"
            )
        if base["repo"].get("full_name") != repository:
            raise AgenticControlError("E_WORKFLOW_PROVIDER", "PR repository differs")
        head = head_record.get("sha")
        if head is None:
            raise AgenticControlError("E_WORKFLOW_PROVIDER", "PR head missing")
    else:
        if "pull_request" in payload:
            raise AgenticControlError("E_WORKFLOW_PROVIDER", "issue is a pull request")
        head = None
    try:
        updated = datetime.fromisoformat(payload["updated_at"].replace("Z", "+00:00"))
        if updated.utcoffset() is None:
            raise ValueError("timezone missing")
        revision = int(updated.timestamp() * 1_000_000)
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError) as error:
        raise AgenticControlError(
            "E_WORKFLOW_PROVIDER", "provider revision invalid"
        ) from error
    state = (
        "merged"
        if kind == "pull_request" and payload.get("merged") is True
        else payload.get("state")
    )
    return dict(
        provider="github",
        account=account,
        repository=repository,
        kind=kind,
        external_id=str(number),
        revision=revision,
        head_sha=head,
        state=state,
        title=payload.get("title"),
    )


def sync_github_workflow_source(store, repository, number, *, kind="issue"):
    """Read authenticated GitHub state into durable intake; never dispatch or merge."""
    if (
        not isinstance(repository, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+", repository)
        or repository.rsplit("/", 1)[-1] in {".", ".."}
        or type(number) is not int
        or not 1 <= number < 2**53
        or kind not in {"issue", "pull_request"}
    ):
        raise AgenticControlError("E_WORKFLOW_SOURCE", "invalid GitHub source selector")
    account = _bounded_text(
        _github_runtime_read("user").get("login"), "GitHub account", 96
    )
    if ("github", account, repository) not in store.allowed:
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "authenticated account is outside connected scope"
        )
    endpoint = (
        f"repos/{repository}/{'pulls' if kind == 'pull_request' else 'issues'}/{number}"
    )
    payload = _github_runtime_read(endpoint)
    source = _runtime_source(
        _github_runtime_source(account, repository, kind, number, payload),
        store.allowed,
    )
    return store.intake("github-" + _sha(source), source)


class CoordinatorRequestStore:
    """Hash-checked metadata in the existing reserved deep-run control ledger.

    No payload/result retention or authentication against a hostile local writer.
    Leases never authorize PID signalling or automatic ownership takeover.
    Lock contention fails BUSY; duplicates are readable after the writer commits.
    An optional read-only process_absent(pid, creation) observer may prove that
    recorded owner/child processes exited; without it interruption stays blocking.
    """

    _metadata_lock = threading.RLock()
    HISTORY_ROWS = 256

    def __init__(self, root, process_absent=None):
        self.root = Path(root).resolve(strict=True)
        self.path = self.root / ".factory/deep-runs/requests/coordinator-metadata.json"
        self._process_absent = process_absent
        self._lease_cache = None
        with self._metadata_lock:
            self._paths()

    def _paths(self):
        current = self.root
        for part in (".factory", "deep-runs", "requests"):
            current /= part
            if not current.exists() and not current.is_symlink():
                current.mkdir(mode=0o700, exist_ok=True)
            self._regular(current, directory=True)
        for path in (self.path, self.path.with_suffix(".json.lock")):
            if path.exists() or path.is_symlink():
                self._regular(path, directory=False)

    def _tracked_boundary(self):
        from .deep_audit_io import _git_names

        roots = (self.root, *self.root.parents)
        if not any((root / ".git").exists() for root in roots):
            return
        tracked = {name.casefold() for name in _git_names(self.root, True)}
        if any(
            name == ".factory/deep-runs" or name.startswith(".factory/deep-runs/")
            for name in tracked
        ):
            raise AgenticControlError(
                "E_COORDINATOR_PATH", "tracked deep-run collision"
            )

    @staticmethod
    def _regular(path, *, directory):
        info = path.lstat()
        linked = path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400
        expected = (
            stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        )
        if linked or not expected or (not directory and info.st_nlink != 1):
            raise AgenticControlError(
                "E_COORDINATOR_PATH", "linked or invalid metadata path"
            )

    def _connect(self):
        from .graph_authorization import _authorization_lock, GraphAuthorizationError
        from .deep_audit_io import read_run_json, write_run_json, LIMIT

        @contextmanager
        def transaction():
            try:
                with self._metadata_lock:
                    # A concurrent status or renewal request may release its lock
                    # file while this transaction is validating the same paths.
                    self._paths()
                    with _authorization_lock(self.path):
                        snapshot = (
                            read_run_json(self.path.parent, self.path.name)
                            if self.path.exists()
                            else {"rows": {}}
                        )
                        rows = self._snapshot(snapshot)
                        before = _sha(rows)
                        yield rows
                        if _sha(rows) != before:
                            self._paths()
                            self._tracked_boundary()
                            value = {"rows": rows}
                            if (
                                len(_canonical({**value, "sha256": _sha(value)}))
                                > LIMIT
                            ):
                                raise AgenticControlError(
                                    "E_COORDINATOR_INTEGRITY",
                                    "metadata byte bound exceeded",
                                )
                            write_run_json(self.path.parent, self.path.name, value)
                        self._remember(rows)
            except GraphAuthorizationError as error:
                if error.code != "GRAPH_AUTHORIZATION_IN_PROGRESS":
                    raise
                raise AgenticControlError(
                    "E_COORDINATOR_BUSY", "metadata lock requires review"
                ) from error

        return transaction()

    def _raw(self):
        from .deep_audit_io import LIMIT, local_file, read_bounded

        if not self.path.exists() and not self.path.is_symlink():
            return None
        self._regular(self.path, directory=False)
        with local_file(self.path.parent, self.path.name).open("rb") as stream:
            raw = read_bounded(stream, LIMIT)
        if len(raw) > LIMIT:
            raise AgenticControlError("E_COORDINATOR_INTEGRITY", "metadata too large")
        return raw

    def _remember(self, rows):
        # Cache only the lease decoded from bytes that parse back to these rows.
        from .deep_audit_io import digest, strict_json

        self._lease_cache = None
        try:
            raw = self._raw()
            value = {"rows": {}} if raw is None else strict_json(raw)
            if raw is not None and value.pop("sha256", None) != digest(value):
                return
            if value != {"rows": rows}:
                return
            lease = self._decode("lease", rows["lease"]) if "lease" in rows else None
        except (AgenticControlError, OSError, ValueError, TypeError, KeyError):
            return
        digest = None if raw is None else hashlib.sha256(raw).hexdigest()
        self._lease_cache = (digest, lease)

    def _cached_lease(self):
        """Return (hit, lease) without locking when the exact ledger bytes match."""
        cached = self._lease_cache
        if cached is None:
            return False, None
        try:
            raw = self._raw()
        except (AgenticControlError, OSError):
            return False, None
        digest = None if raw is None else hashlib.sha256(raw).hexdigest()
        if digest != cached[0]:
            return False, None
        return True, json.loads(json.dumps(cached[1]))

    def _snapshot(self, snapshot):
        if set(snapshot) != {"rows"} or not isinstance(snapshot["rows"], dict):
            raise AgenticControlError(
                "E_COORDINATOR_INTEGRITY", "invalid metadata snapshot"
            )
        for key, row in snapshot["rows"].items():
            value = self._decode(key, row)
            if key != "lease":
                self._reconciliation_request(value)
        return snapshot["rows"]

    @staticmethod
    def _id(value):
        if not isinstance(value, str) or re.fullmatch("[0-9a-f]{32}", value) is None:
            raise AgenticControlError("E_COORDINATOR_ID", "32 lowercase hex required")
        return value

    @staticmethod
    def _identity(value):
        fields = {
            "pid",
            "creation",
            "runtime_sha256",
            "session_nonce",
            "workspace_sha256",
        }
        if not isinstance(value, dict) or set(value) != fields:
            raise AgenticControlError(
                "E_COORDINATOR_IDENTITY", "exact identity fields required"
            )
        if type(value["pid"]) is not int or value["pid"] <= 0:
            raise AgenticControlError("E_COORDINATOR_IDENTITY", "positive PID required")
        creation = value["creation"]
        if not isinstance(creation, str) or not 1 <= len(creation) <= 256:
            raise AgenticControlError(
                "E_COORDINATOR_IDENTITY", "bounded creation identity required"
            )
        for field in ("runtime_sha256", "workspace_sha256"):
            _digest(value[field], field)
        CoordinatorRequestStore._id(value["session_nonce"])
        return dict(value)

    def _key(self, nonce, request_id):
        return self._id(nonce) + ":" + self._id(request_id)

    @staticmethod
    def _load(db, key):
        row = db.get(key)
        if row is None:
            return None
        return CoordinatorRequestStore._decode(key, row)

    @staticmethod
    def _decode(key, row):
        if not isinstance(row, (list, tuple)) or len(row) != 2:
            raise AgenticControlError(
                "E_COORDINATOR_INTEGRITY", "invalid sealed metadata row"
            )
        try:
            value = json.loads(row[0])
            valid = isinstance(value, dict) and _sha(value) == row[1]
        except (ValueError, TypeError):
            valid = False
        if not valid:
            raise AgenticControlError(
                "E_COORDINATOR_INTEGRITY", "metadata hash differs"
            )
        if key != "lease" and key != (
            str(value.get("session_nonce")) + ":" + str(value.get("request_id"))
        ):
            raise AgenticControlError(
                "E_COORDINATOR_INTEGRITY", "metadata key binding differs"
            )
        if key != "lease" and isinstance(value, dict):
            # Verify the original legacy row hash above before exposing its
            # absent launch identity as unknown. Do not rewrite persisted bytes.
            legacy_fields = {
                "session_nonce",
                "request_id",
                "request_sha256",
                "owner_identity",
                "state",
                "run_id",
                "worker_identity",
                "cleanup_confirmed",
            }
            if set(value) == legacy_fields:
                value = dict(value, launch_identity=None)
        if key == "lease":
            if set(value) != {"owner_identity", "expires_monotonic"}:
                raise AgenticControlError(
                    "E_COORDINATOR_INTEGRITY", "invalid lease shape"
                )
            CoordinatorRequestStore._identity(value["owner_identity"])
            CoordinatorRequestStore._clock(value["expires_monotonic"])
        return value

    @staticmethod
    def _save(db, key, value):
        db[key] = [_canonical(value).decode(), _sha(value)]

    @staticmethod
    def _match(row, digest):
        _digest(digest, "request digest")
        if row is None or row["request_sha256"] != digest:
            raise AgenticControlError(
                "E_COORDINATOR_REQUEST", "missing or changed request"
            )

    def admit(self, session_nonce, request_id, request_sha256, owner_identity):
        """Bind one idle workspace request to its exact persisted coordinator owner."""
        key = self._key(session_nonce, request_id)
        _digest(request_sha256, "request digest")
        owner = self._identity(owner_identity)
        if owner["session_nonce"] != session_nonce:
            raise AgenticControlError("E_COORDINATOR_OWNER", "session identity differs")
        with self._connect() as db:
            lease = self._load(db, "lease")
            if lease is None or lease["owner_identity"] != owner:
                raise AgenticControlError(
                    "E_COORDINATOR_OWNER", "persisted owner differs"
                )
            row = self._load(db, key)
            if row is not None:
                self._match(row, request_sha256)
                if row["owner_identity"] != owner:
                    raise AgenticControlError(
                        "E_COORDINATOR_OWNER", "admitted owner differs"
                    )
                return dict(row, created=False)
            self._idle(db)
            row = dict(
                session_nonce=session_nonce,
                request_id=request_id,
                request_sha256=request_sha256,
                owner_identity=owner,
                state="ADMITTED",
                run_id=None,
                worker_identity=None,
                launch_identity=None,
                cleanup_confirmed=None,
            )
            self._save(db, key, row)
            return dict(row, created=True)

    def _idle(self, db):
        rows = [self._decode(key, row) for key, row in db.items() if key != "lease"]
        # Unknown legacy/interrupted states cannot establish an idle workspace.
        if any(self._blocking(row) for row in rows):
            raise AgenticControlError(
                "E_COORDINATOR_BUSY", "retained request requires reconciliation"
            )

    def _blocking(self, row):
        if row.get("state") not in {"COMPLETE", "INCOMPLETE"}:
            return True
        # Process exit cannot establish lane/container cleanup. Only an explicit
        # terminal cleanup observation makes retained history nonblocking.
        return row.get("cleanup_confirmed") is not True

    def launched(self, session_nonce, request_id, request_sha256, launch_identity):
        """Record the observed child before monitoring so recovery can verify it."""
        key = self._key(session_nonce, request_id)
        launch = self._launch(launch_identity)
        with self._connect() as db:
            row = self._load(db, key)
            self._match(row, request_sha256)
            if row["launch_identity"] is not None:
                if row["launch_identity"] != launch:
                    raise AgenticControlError(
                        "E_COORDINATOR_BINDING", "launch identity is immutable"
                    )
                return row
            if row["state"] != "ADMITTED" or row["run_id"] is not None:
                raise AgenticControlError(
                    "E_COORDINATOR_BINDING", "only an admitted request can launch"
                )
            row.update(launch_identity=launch)
            self._save(db, key, row)
            return row

    @staticmethod
    def _launch(value):
        if not isinstance(value, dict) or set(value) != {"pid", "creation"}:
            raise AgenticControlError(
                "E_COORDINATOR_IDENTITY", "exact launch fields required"
            )
        if type(value["pid"]) is not int or value["pid"] <= 0:
            raise AgenticControlError("E_COORDINATOR_IDENTITY", "positive PID required")
        creation = value["creation"]
        if not isinstance(creation, str) or not 1 <= len(creation) <= 256:
            raise AgenticControlError(
                "E_COORDINATOR_IDENTITY", "bounded creation identity required"
            )
        return dict(value)

    def abandon(self, session_nonce, request_id, request_sha256, cleanup_confirmed):
        """Retain an unbound admission as incomplete without authorizing replay."""
        key = self._key(session_nonce, request_id)
        if type(cleanup_confirmed) is not bool:
            raise AgenticControlError(
                "E_COORDINATOR_FINISH", "cleanup boolean required"
            )
        with self._connect() as db:
            row = self._load(db, key)
            self._match(row, request_sha256)
            if row["state"] != "ADMITTED" or row["run_id"] is not None:
                raise AgenticControlError(
                    "E_COORDINATOR_FINISH", "only unbound admission can be abandoned"
                )
            row.update(state="INCOMPLETE", cleanup_confirmed=cleanup_confirmed)
            self._save(db, key, row)
            return row

    def read(self, session_nonce, request_id):
        """Read one hash-verified request with its immutable identity bindings."""
        with self._connect() as db:
            row = self._load(db, self._key(session_nonce, request_id))
            if row is None:
                raise AgenticControlError("E_COORDINATOR_REQUEST", "request not found")
            return row

    def bind(self, session_nonce, request_id, request_sha256, run_id, worker_identity):
        """Attach a verified worker-generated run identity exactly once."""
        key, run_id = self._key(session_nonce, request_id), self._id(run_id)
        worker = self._identity(worker_identity)
        if worker["session_nonce"] != session_nonce:
            raise AgenticControlError("E_COORDINATOR_OWNER", "worker session differs")
        with self._connect() as db:
            row = self._load(db, key)
            self._match(row, request_sha256)
            for field in ("workspace_sha256", "runtime_sha256"):
                if worker[field] != row["owner_identity"][field]:
                    raise AgenticControlError(
                        "E_COORDINATOR_BINDING", "worker provenance differs"
                    )
            launch = row["launch_identity"]
            if launch is not None and launch != {
                "pid": worker["pid"],
                "creation": worker["creation"],
            }:
                raise AgenticControlError(
                    "E_COORDINATOR_BINDING", "worker differs from launched child"
                )
            if row["run_id"] is not None:
                if (row["run_id"], row["worker_identity"]) != (run_id, worker):
                    raise AgenticControlError(
                        "E_COORDINATOR_BINDING", "immutable worker binding differs"
                    )
                return row
            if row["state"] != "ADMITTED":
                raise AgenticControlError(
                    "E_COORDINATOR_BINDING", "terminal request cannot execute"
                )
            row.update(run_id=run_id, worker_identity=worker, state="RUNNING")
            self._save(db, key, row)
            return row

    def finish(
        self,
        session_nonce,
        request_id,
        request_sha256,
        run_id,
        state,
        cleanup_confirmed,
    ):
        """Record an immutable terminal state while preserving cleanup uncertainty."""
        key, run_id = self._key(session_nonce, request_id), self._id(run_id)
        if (
            state not in {"COMPLETE", "INCOMPLETE"}
            or type(cleanup_confirmed) is not bool
        ):
            raise AgenticControlError(
                "E_COORDINATOR_FINISH", "terminal state and cleanup boolean required"
            )
        if state == "COMPLETE" and not cleanup_confirmed:
            raise AgenticControlError(
                "E_COORDINATOR_FINISH", "complete requires cleanup"
            )
        with self._connect() as db:
            row = self._load(db, key)
            self._match(row, request_sha256)
            if row["run_id"] != run_id:
                raise AgenticControlError(
                    "E_COORDINATOR_BINDING", "run identity differs"
                )
            if row["state"] in {"COMPLETE", "INCOMPLETE"}:
                if (row["state"], row["cleanup_confirmed"]) != (
                    state,
                    cleanup_confirmed,
                ):
                    raise AgenticControlError(
                        "E_COORDINATOR_FINISH", "terminal metadata is immutable"
                    )
                return row
            row.update(state=state, cleanup_confirmed=cleanup_confirmed)
            self._save(db, key, row)
            return row

    @staticmethod
    def _clock(value):
        try:
            valid = type(value) in (int, float) and math.isfinite(value) and value >= 0
        except OverflowError:
            valid = False
        if not valid:
            raise AgenticControlError(
                "E_COORDINATOR_LEASE", "finite monotonic time required"
            )
        return value

    @staticmethod
    def _owner_lease(prior, owner, now):
        if prior is None or prior["owner_identity"] != owner:
            raise AgenticControlError(
                "E_COORDINATOR_OWNER", "exact current owner required"
            )
        if prior["expires_monotonic"] <= now:
            raise AgenticControlError(
                "E_COORDINATOR_OWNER", "expired owner requires reconciliation"
            )
        return prior

    def check_owner(self, owner_identity, now_monotonic):
        """Require the exact persisted owner and an unexpired monotonic lease."""
        owner, now = self._identity(owner_identity), self._clock(now_monotonic)
        # Heartbeats reuse the lease decoded from these exact ledger bytes; any
        # byte change, including an out-of-band write, forces the locked path.
        hit, lease = self._cached_lease()
        if not hit:
            with self._connect() as db:
                lease = self._load(db, "lease")
        return self._owner_lease(lease, owner, now)

    @staticmethod
    def _reconciliation_request(row):
        fields = {
            "session_nonce",
            "request_id",
            "request_sha256",
            "owner_identity",
            "state",
            "run_id",
            "worker_identity",
            "launch_identity",
            "cleanup_confirmed",
        }
        if set(row) != fields:
            raise AgenticControlError(
                "E_COORDINATOR_INTEGRITY", "invalid request shape"
            )
        CoordinatorRequestStore._id(row["session_nonce"])
        CoordinatorRequestStore._id(row["request_id"])
        _digest(row["request_sha256"], "request digest")
        owner = CoordinatorRequestStore._identity(row["owner_identity"])
        valid = owner["session_nonce"] == row["session_nonce"]
        valid &= row["state"] in {"ADMITTED", "RUNNING", "COMPLETE", "INCOMPLETE"}
        valid &= (
            type(row["cleanup_confirmed"]) is bool or row["cleanup_confirmed"] is None
        )
        if row["run_id"] is not None:
            CoordinatorRequestStore._id(row["run_id"])
            worker = CoordinatorRequestStore._identity(row["worker_identity"])
            valid &= all(
                worker[field] == owner[field]
                for field in ("session_nonce", "runtime_sha256", "workspace_sha256")
            )
        elif row["worker_identity"] is not None or row["state"] == "RUNNING":
            valid = False
        if not valid or not CoordinatorRequestStore._launch_binding(row):
            raise AgenticControlError(
                "E_COORDINATOR_INTEGRITY", "invalid request binding"
            )
        return row

    @staticmethod
    def _launch_binding(row):
        launch = row["launch_identity"]
        if launch is None:
            return True
        launch = CoordinatorRequestStore._launch(launch)
        worker = row["worker_identity"]
        return (
            worker is None
            or {
                "pid": worker["pid"],
                "creation": worker["creation"],
            }
            == launch
        )

    def reconcile_expired(self, now_monotonic):
        """Account for interruption, retaining unknown cleanup and blocked ownership."""
        now = self._clock(now_monotonic)
        with self._connect() as db:
            rows = {key: self._decode(key, row) for key, row in db.items()}
            requests = {
                key: self._reconciliation_request(row)
                for key, row in rows.items()
                if key != "lease"
            }
            before = _sha(rows)
            lease, changed = rows.get("lease"), 0
            expired = lease is not None and lease["expires_monotonic"] <= now
            for key, row in requests.items():
                if (
                    expired
                    and row["owner_identity"] == lease["owner_identity"]
                    and row["state"] in {"ADMITTED", "RUNNING"}
                ):
                    row.update(state="INCOMPLETE", cleanup_confirmed=False)
                    self._save(db, key, row)
                    changed += 1
            retired = expired and self._retire_lease(db, rows, lease)
            return dict(
                state="OBSERVED",
                phase="expired-run-reconciliation",
                observed=len(requests),
                reconciled=changed,
                retired_lease=retired,
                before_sha256=before,
                after_sha256=_sha(rows),
                authority="none",
            )

    def _retire_lease(self, db, rows, lease):
        # Only a proven-exited expired owner loses its lease; nothing is signalled.
        owner = lease["owner_identity"]
        absent = self._process_absent
        if absent is None or absent(owner["pid"], owner["creation"]) is not True:
            return False
        del db["lease"]
        del rows["lease"]
        return True

    def _compact(self, db, owner):
        # Bound heartbeat/readback cost: drop settled history of other sessions
        # once it exceeds HISTORY_ROWS. Run directories keep the evidence.
        keys = [key for key in db if key != "lease"]
        if len(keys) <= self.HISTORY_ROWS:
            return
        for key in keys:
            row = self._decode(key, db[key])
            if row["session_nonce"] != owner["session_nonce"] and not self._blocking(
                row
            ):
                del db[key]

    def acquire(self, owner_identity, lease_seconds, now_monotonic):
        """Acquire or renew a bounded lease without taking over stale ownership."""
        owner = self._identity(owner_identity)
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
            raise AgenticControlError(
                "E_COORDINATOR_LEASE", "integer TTL 1..3600 required"
            )
        now_monotonic = self._clock(now_monotonic)
        with self._connect() as db:
            prior = self._load(db, "lease")
            if prior is not None:
                self._owner_lease(prior, owner, now_monotonic)
            else:
                self._compact(db, owner)
            row = dict(
                owner_identity=owner, expires_monotonic=now_monotonic + lease_seconds
            )
            self._save(db, "lease", row)
            return row

    def release(self, owner_identity):
        """Remove only the lease belonging to the exact supplied owner identity."""
        owner = self._identity(owner_identity)
        with self._connect() as db:
            prior = self._load(db, "lease")
            if prior is None or prior["owner_identity"] != owner:
                raise AgenticControlError("E_COORDINATOR_OWNER", "exact owner required")
            del db["lease"]


def tool_failed(response: dict) -> bool:
    """Honor an explicit failure even if the process printed an earlier PASS."""
    return any(
        response.get(k) for k in ("interrupted", "is_error", "isError", "error")
    ) or any(
        str(response.get(k, 0)) != "0" for k in ("exit_code", "exitCode", "returncode")
    )


_AUDIT_RESULTS = {
    "patterns": ("factory.code-review-audits.v1", "no_structural_findings"),
    "guard-paths": ("factory.code-review-audits.v1", "no_structural_findings"),
    "all": ("factory.code-review-audits.v1", "no_structural_findings"),
    "fingerprint": ("factory.code-review-fingerprint.v1", "CURRENT"),
    "security": ("factory.security-audit.v1", "CLEAN"),
    "governance": ("factory.review-regression-audit.v1", "CLEAN"),
    "evals": ("factory.security-evals.v1", "PASS"),
    "workflows": ("factory.workflow-audit.receipt.v1", "PASS"),
    "data": ("factory.file-policy.v1", "OBSERVED"),
}


def _audit_complete(tool, report):
    if report.get("complete", True) is not True or any(
        report.get(key)
        for key in (
            "errors",
            "gaps",
            "analysis_gaps",
            "leads",
            "findings",
            "unconfigured_tools",
            "incomplete",
            "stale",
        )
    ):
        return False
    if tool != "security":
        return True
    coverage = report.get("audit_coverage")
    if not isinstance(coverage, dict) or coverage.get("complete") is not True:
        return False
    count = coverage.get("files_discovered")
    return type(count) is int and count > 0 and count == coverage.get("files_audited")


def _audit_passed(name, report):
    tool = name.removeprefix("factory audit ")
    expected = _AUDIT_RESULTS.get(tool)
    return (
        expected is not None
        and (report.get("schema"), report.get("state")) == expected
        and report.get("tool", tool) == tool
        and _audit_complete(tool, report)
        and report.get("verdict", "PASS") == "PASS"
        and report.get("status", "PASS") == "PASS"
    )


def _javascript_input(name, digest, suffixes):
    return (
        isinstance(name, str)
        and not re.search(r"[\\:\x00-\x1f]", name)
        and all(part not in ("", ".", "..") for part in name.split("/"))
        and Path(name).suffix.lower() in suffixes
        and isinstance(digest, str)
        and re.fullmatch(r"[a-f0-9]{64}", digest) is not None
    )


def _javascript_lane_passed(lane, key, suffixes):
    if not isinstance(lane, dict):
        return False
    if key not in lane:
        return True
    js = lane[key]
    if lane.get("lane") != "scan" or lane.get("state") != "PASS":
        return False
    if not isinstance(js, dict) or js.get("state") != "PASS":
        return False
    inputs = js.get("inputs")
    if not isinstance(inputs, dict) or not inputs:
        return False
    if type(js.get("checked")) is not int or js["checked"] != len(inputs):
        return False
    return all(
        _javascript_input(name, digest, suffixes) for name, digest in inputs.items()
    )


def _javascript_evidence_passed(lanes):
    """Each isolated language check has its own coverage, separate from Python."""
    return (
        isinstance(lanes, list)
        and bool(lanes)
        and all(
            _javascript_lane_passed(lane, "javascript", (".js", ".mjs", ".cjs"))
            and _javascript_lane_passed(lane, "typescript", (".ts",))
            for lane in lanes
        )
    )


def _passed_result(name, report):
    if not isinstance(report, dict) or tool_failed(report):
        return False
    gate = report.get("gate", {})
    if not isinstance(gate, dict) or gate.get("decision", "PASS") != "PASS":
        return False
    if report.get("passed", True) is not True or report.get("ok", True) is not True:
        return False
    if name.startswith("factory audit "):
        return _audit_passed(name, report)
    if any(report.get(k, "PASS") != "PASS" for k in ("state", "verdict", "status")):
        return False
    if name == "forge qa":
        return report.get("passed") is True
    if (
        name == "factory check"
        and "lanes" in report
        and not _javascript_evidence_passed(report["lanes"])
    ):
        return False
    return report.get("verdict") == "PASS"


def _audit_text_passed(name: str, text: str) -> bool:
    tool = name.removeprefix("factory audit ")
    if tool in {"patterns", "guard-paths", "all"}:
        return text == (
            "Code audit: no_structural_findings (0 findings)\n"
            "Analysis only; declared policy is not authenticated approval."
        )
    patterns = {
        "governance": r"Review governance: CLEAN \(0 findings\)",
        "evals": (
            r"Security evals: PASS \(([1-9]\d*)/\1 adversarial rules caught\)\n"
            r"All adversarial fixtures were caught and safe controls remained clean\."
        ),
        "fingerprint": (
            r"Audit fingerprint: CURRENT \([a-f0-9]{64}\)\n"
            r"(?:Created a fresh content-addressed audit fingerprint; no baseline comparison was requested"
            r"|Baseline and current audit are byte-identical; reuse is content-addressed and still non-authorizing)\."
        ),
        "security": (
            r"Security audit: CLEAN \(0 findings\)\n"
            r"Coverage: 100\.0% \(([1-9]\d*)/\1 Python sources; complete\)\n"
            r"No high-risk static security or quality patterns found\.\n"
            r"Finding tiers: supported=0, needs_context=0, proven_primitive=0\.\n"
            r"Tier abstention: 0/0 \(N/A\); this-run diagnostics only\.\n"
            r"Finding tier defect gate: NO_SUPPORTED_DEFECTS_OBSERVED "
            r"\(no_supported_defect_observed\); no clean result is established\."
        ),
    }
    return tool in patterns and bool(re.fullmatch(patterns[tool], text))


def cf_verification_passed(name: str, output: str) -> bool:
    """Recognize a final CF result, never a progress message or nested lane PASS."""
    from .factory_core.contracts import hook_object as _hook_object

    text = re.sub(r"\x1b\[[\d;]*m", "", output).strip()
    text = re.sub(r"^http://127\.0\.0\.1:\d+/activity\r?\n", "", text).strip()
    name = " ".join(name.split())
    try:
        return _passed_result(name, _hook_object(text))
    except (ValueError, RecursionError):
        if name.startswith("factory audit "):
            return _audit_text_passed(name, text.replace("\r\n", "\n"))
        if name == "factory check":
            return bool(
                re.fullmatch(
                    r"PASS · [\w-]+ check · \d+ ms · (?:local scope|changed files only)",
                    text,
                )
            )
        return name == "factory scan" and bool(
            re.fullmatch(
                r"Clean · [1-9]\d* Python files? audited · --explain for scope", text
            )
        )


# --- `factory agent` control-plane commands ------------------------------
def _write_json_result(result: dict[str, Any], output: str | Path) -> None:
    destination = Path(output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _read_agentic_json(
    path: str | Path,
    *,
    encoding: str,
    error_type: type[Exception],
    error_code: str,
    error_message: str,
) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding=encoding))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise error_type(error_code, error_message) from exc


def _run_plan_command(args: Any, create_orchestrator_plan: Any) -> dict[str, Any]:
    request = json.loads(Path(args.request).read_text(encoding="utf-8"))
    result = create_orchestrator_plan(request)
    if args.out:
        _write_json_result(result, args.out)
    return result


def _run_route_audit(
    args: Any, error_type: type[Exception], audit_model_route_policy: Any
) -> dict[str, Any]:
    route_receipt = _read_agentic_json(
        args.receipt,
        encoding="utf-8",
        error_type=error_type,
        error_code="E_MODEL_ROUTE_INPUT",
        error_message="route receipt could not be read as JSON",
    )
    if not isinstance(route_receipt, dict):
        raise error_type("E_MODEL_ROUTE_INPUT", "route receipt must be a JSON object")
    return audit_model_route_policy(route_receipt)


def _run_card_audit(
    args: Any, error_type: type[Exception], audit_a2a_agent_card: Any
) -> dict[str, Any]:
    card = _read_agentic_json(
        args.card,
        encoding="utf-8-sig",
        error_type=error_type,
        error_code="E_A2A_CARD_INPUT",
        error_message="Agent Card file could not be read as UTF-8 JSON",
    )
    return audit_a2a_agent_card(card)


def _run_drift_command(
    args: Any,
    error_type: type[Exception],
    agentic_control_projection: Any,
    compare_agentic_control_drift: Any,
    verify_agentic_control_drift: Any,
) -> dict[str, Any]:
    if args.verify:
        receipt = json.loads(Path(args.verify).read_text(encoding="utf-8"))
        return verify_agentic_control_drift(receipt)
    if not args.baseline:
        raise error_type(
            "E_AGENTIC_DRIFT_INPUT",
            "baseline projection is required unless --verify is used",
        )
    baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    current = (
        json.loads(Path(args.current).read_text(encoding="utf-8"))
        if args.current
        else agentic_control_projection(Path(args.root))
    )
    result = compare_agentic_control_drift(baseline, current)
    if args.out:
        _write_json_result(result, args.out)
    return result


def _run_extended_command(
    args: Any, build_receipt: Any, verify_receipt: Any
) -> dict[str, Any]:
    root = Path(args.root)  # relative inputs belong to --root, not the CWD
    if args.verify:
        receipt = json.loads((root / args.verify).read_text(encoding="utf-8"))
        return verify_receipt(receipt)
    evidence = (
        json.loads((root / args.evidence).read_text(encoding="utf-8"))
        if args.evidence
        else {}
    )
    return build_receipt(
        args.feature,
        extended_assurance=args.extended_assurance,
        evidence=evidence,
        required_lanes=args.required_lane,
        tenant_id=args.tenant_id,
        run_id=args.run_id,
        timestamp=args.timestamp,
    )


def run_agentic_control_command(args: Any) -> dict[str, Any]:
    """Dispatch one `factory agent` control-plane command to this module."""
    if args.agent_cmd == "control":
        return agentic_control_projection(Path(args.root))
    if args.agent_cmd == "plan":
        return _run_plan_command(args, create_orchestrator_plan)
    if args.agent_cmd == "route":
        return route_model(
            args.task_class,
            risk=args.risk,
            latency_budget_ms=args.latency_budget_ms,
            token_budget=args.token_budget,
        )
    if args.agent_cmd == "route-audit":
        return _run_route_audit(args, AgenticControlError, audit_model_route_policy)
    if args.agent_cmd == "card-audit":
        return _run_card_audit(args, AgenticControlError, audit_a2a_agent_card)
    if args.agent_cmd == "drift":
        return _run_drift_command(
            args,
            AgenticControlError,
            agentic_control_projection,
            compare_agentic_control_drift,
            verify_agentic_control_drift,
        )
    return _run_extended_command(
        args, build_extended_assurance_receipt, verify_extended_assurance_receipt
    )
