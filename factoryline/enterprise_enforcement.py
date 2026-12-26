"""Local, deterministic enterprise admission reference for FactoryLine.

The module proves a narrowly defined *decision* before a separate runner can
perform a consequential operation.  It deliberately does not invoke a tool,
authenticate a cloud workload, or enforce an Envoy/eBPF/container boundary.
Those deployment controls must call this decision surface and independently
prove their topology in a production integration.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Literal
from .protocol import normalize_agent_identity
from .enterprise_receipts import (
    EnterpriseReceiptError,
    canonical_json,
    sign_payload,
    verify_signed_document,
)
from .semantic_authority import verify_semantic_binding
from dataclasses import dataclass, replace
from datetime import date
from .enterprise_ops import (
    CommercialUsageError,
    Reservation,
    UsageLedger,
    default_home,
)
from .enterprise_receipts import (
    PRODUCT,
    SOLO_PRODUCT,
    CommercialEntitlementError,
    covering_entitlement,
    expired_entitlement_for,
    import_entitlement,
    load_activation_binding,
    load_entitlements,
    mismatched_entitlement_for,
    require_commercial_issuer,
    resolve_commercial_subject as resolve_commercial_subject,
    resolve_commercial_subject_info,
    save_activation_binding,
    verify_entitlement_envelope,
)
from .enterprise_ops import RERUN_BINDING_FIELDS
from . import utc_now as _now
from . import PrefixedCodedError
from . import PrefixedCodedRuntimeError
from uuid import uuid4
import tempfile
import secrets

WORKLOAD_IDENTITY_SCHEMA = "factory.workload-identity.v1"
WORKLOAD_IDENTITY_PAYLOAD_TYPE = "application/vnd.factory.workload-identity.v1+json"
ENFORCEMENT_POLICY_SCHEMA = "factory.enforcement-policy.v1"
ENFORCEMENT_POLICY_PAYLOAD_TYPE = "application/vnd.factory.enforcement-policy.v1+json"
WORKLOAD_REVOCATIONS_SCHEMA = "factory.workload-revocations.v1"
WORKLOAD_REVOCATIONS_PAYLOAD_TYPE = (
    "application/vnd.factory.workload-revocations.v1+json"
)
DECISION_SCHEMA = "factory.enterprise-enforcement-decision.v1"
PROJECTION_SCHEMA = "factory.enterprise-enforcement-projection.v1"
MAX_IDENTITY_LIFETIME = timedelta(hours=24)
ACTION_CLASSES = frozenset(
    {
        "read",
        "test",
        "repair",
        "merge",
        "deploy",
        "publish",
        "credential",
        "message",
        "purchase",
    }
)
AUTHORITY = {
    "execution": False,
    "approval": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class EnterpriseEnforcementError(PrefixedCodedRuntimeError):
    pass


def _stamp(value: datetime | None = None) -> str:
    return (value or _now()).isoformat().replace("+00:00", "Z")


def _time(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise EnterpriseEnforcementError(
            "E_WORKLOAD_IDENTITY_INVALID", f"{field} must be an RFC3339 timestamp"
        )
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EnterpriseEnforcementError(
            "E_WORKLOAD_IDENTITY_INVALID", f"{field} is invalid"
        ) from exc
    if result.tzinfo is None:
        raise EnterpriseEnforcementError(
            "E_WORKLOAD_IDENTITY_INVALID", f"{field} must include an offset"
        )
    return result.astimezone(timezone.utc)


def _text(value: object, field: str, *, limit: int = 160) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT",
            f"{field} must be a non-empty string up to {limit} characters",
        )
    return value.strip()


def _digest(value: object, field: str) -> str:
    result = _text(value, field, limit=64).lower()
    if len(result) != 64 or any(ch not in "0123456789abcdef" for ch in result):
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT", f"{field} must be a SHA-256 hex digest"
        )
    return result


def _paths(value: object, field: str) -> list[str]:
    if not isinstance(value, list) or not value or len(value) > 64:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT", f"{field} must contain 1 through 64 relative paths"
        )
    result: list[str] = []
    for raw in value:
        item = _text(raw, field, limit=512).replace("\\", "/")
        path = Path(item)
        if path.is_absolute() or ".." in path.parts:
            raise EnterpriseEnforcementError(
                "E_ENFORCEMENT_INPUT", f"{field} cannot escape a workspace"
            )
        result.append(item.rstrip("/") or ".")
    return sorted(set(result))


def _within_scope(requested: list[str], allowed: list[str]) -> bool:
    for candidate in requested:
        if not any(
            base == "." or candidate == base or candidate.startswith(base + "/")
            for base in allowed
        ):
            return False
    return True


def _actions(value: object, field: str, *, require_known: bool = True) -> list[str]:
    if not isinstance(value, list) or not value or len(value) > 32:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT", f"{field} must contain 1 through 32 actions"
        )
    result = sorted({_text(item, field, limit=80).lower() for item in value})
    if require_known and any(item not in ACTION_CLASSES for item in result):
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT", f"{field} includes an unknown action class"
        )
    return result


def _write_new(root: Path, output: Path, payload: dict[str, Any]) -> Path:
    root = Path(root).resolve()
    target = (
        (root / output).resolve()
        if not Path(output).is_absolute()
        else Path(output).resolve()
    )
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_PATH", "output must remain inside the workspace"
        ) from exc
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_IMMUTABLE", "refusing to overwrite an enforcement decision"
        ) from exc
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(canonical_json(payload) + b"\n")
    return target


def _decision_target(workspace: Path, output: Path, directory: Path) -> Path:
    target = (
        (workspace / output).resolve()
        if not Path(output).is_absolute()
        else Path(output).resolve()
    )
    try:
        target.relative_to(directory.resolve())
    except ValueError as exc:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_PATH",
            "decision output must stay under .factory/enterprise-enforcement/decisions",
        ) from exc
    return target


def _verification_input_path(
    workspace: Path, value: object, label: str, *, required: bool = True
) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, Path):
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT", f"{label} must be a path"
        )
    candidate = (
        value.resolve() if value.is_absolute() else (workspace / value).resolve()
    )
    try:
        relative = candidate.relative_to(workspace).as_posix()
    except ValueError as exc:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_PATH", f"{label} must remain inside the workspace"
        ) from exc
    if not candidate.is_file():
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT", f"{label} is unavailable"
        )
    return relative


def _claim_action_id(directory: Path, action_id: str) -> Path:
    """Atomically claim an action id before its immutable decision is written."""
    claim_dir = directory / ".claims"
    claim_dir.mkdir(parents=True, exist_ok=True)
    claim = claim_dir / f"{hashlib.sha256(action_id.encode('utf-8')).hexdigest()}.claim"
    try:
        descriptor = os.open(claim, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_REPLAY",
            "action_id already has an immutable enterprise decision",
        ) from exc
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(canonical_json({"action_id": action_id}) + b"\n")
    return claim


def _load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EnterpriseEnforcementError("E_ENFORCEMENT_INPUT", str(exc)) from exc
    if not isinstance(value, dict):
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT", "JSON must be an object"
        )
    return value


def validate_workload_identity(payload: object) -> dict[str, Any]:
    """Normalize one bounded workload identity before it is signed or trusted."""
    if (
        not isinstance(payload, dict)
        or payload.get("schema") != WORKLOAD_IDENTITY_SCHEMA
    ):
        raise EnterpriseEnforcementError(
            "E_WORKLOAD_IDENTITY_INVALID", f"schema must be {WORKLOAD_IDENTITY_SCHEMA}"
        )
    required = {
        "schema",
        "tenant_id",
        "workload_id",
        "subject",
        "audience",
        "issued_at",
        "expires_at",
        "agent",
        "allowed_action_classes",
    }
    missing = sorted(required - set(payload))
    if missing:
        raise EnterpriseEnforcementError(
            "E_WORKLOAD_IDENTITY_INVALID", f"missing fields: {missing}"
        )
    issued_at = _time(payload["issued_at"], "issued_at")
    expires_at = _time(payload["expires_at"], "expires_at")
    if expires_at <= issued_at or expires_at - issued_at > MAX_IDENTITY_LIFETIME:
        raise EnterpriseEnforcementError(
            "E_WORKLOAD_IDENTITY_INVALID",
            "identity must expire after issuance and within 24 hours",
        )
    return {
        "schema": WORKLOAD_IDENTITY_SCHEMA,
        "tenant_id": _text(payload["tenant_id"], "tenant_id"),
        "workload_id": _text(payload["workload_id"], "workload_id"),
        "subject": _text(payload["subject"], "subject"),
        "audience": _text(payload["audience"], "audience", limit=320),
        "issued_at": _stamp(issued_at),
        "expires_at": _stamp(expires_at),
        "agent": normalize_agent_identity(payload["agent"], "agent"),
        "allowed_action_classes": _actions(
            payload["allowed_action_classes"], "allowed_action_classes"
        ),
    }


def validate_enforcement_policy(payload: object) -> dict[str, Any]:
    """Normalize one tenant policy without granting an action or contacting a service."""
    if (
        not isinstance(payload, dict)
        or payload.get("schema") != ENFORCEMENT_POLICY_SCHEMA
    ):
        raise EnterpriseEnforcementError(
            "E_POLICY_INVALID", f"schema must be {ENFORCEMENT_POLICY_SCHEMA}"
        )
    required = {
        "schema",
        "policy_id",
        "version",
        "tenant_id",
        "audience",
        "allowed_action_classes",
        "allowed_scope_paths",
        "require_semantic_lease",
    }
    missing = sorted(required - set(payload))
    if missing:
        raise EnterpriseEnforcementError(
            "E_POLICY_INVALID", f"missing fields: {missing}"
        )
    if not isinstance(payload["require_semantic_lease"], bool):
        raise EnterpriseEnforcementError(
            "E_POLICY_INVALID", "require_semantic_lease must be boolean"
        )
    return {
        "schema": ENFORCEMENT_POLICY_SCHEMA,
        "policy_id": _text(payload["policy_id"], "policy_id"),
        "version": _text(payload["version"], "version", limit=64),
        "tenant_id": _text(payload["tenant_id"], "tenant_id"),
        "audience": _text(payload["audience"], "audience", limit=320),
        "allowed_action_classes": _actions(
            payload["allowed_action_classes"], "allowed_action_classes"
        ),
        "allowed_scope_paths": _paths(
            payload["allowed_scope_paths"], "allowed_scope_paths"
        ),
        "require_semantic_lease": payload["require_semantic_lease"],
    }


def _signed_payload(
    path: Path, *, payload_type: str, schema: str, trust_root_path: Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        verified = verify_signed_document(
            path,
            payload_type=payload_type,
            schema=schema,
            trust_root_path=trust_root_path,
        )
    except EnterpriseReceiptError as exc:
        raise EnterpriseEnforcementError(exc.code, exc.message) from exc
    return verified["payload"], verified


def verify_workload_identity(
    path: Path,
    *,
    trust_root_path: Path,
    revocations_path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify signed local identity, bounded lifetime, and optional signed revocations."""
    payload, verified = _signed_payload(
        Path(path),
        payload_type=WORKLOAD_IDENTITY_PAYLOAD_TYPE,
        schema=WORKLOAD_IDENTITY_SCHEMA,
        trust_root_path=Path(trust_root_path),
    )
    identity = validate_workload_identity(payload)
    current = now or _now()
    if _time(identity["issued_at"], "issued_at") > current:
        raise EnterpriseEnforcementError(
            "E_WORKLOAD_NOT_ACTIVE", "workload identity is not active yet"
        )
    if _time(identity["expires_at"], "expires_at") <= current:
        raise EnterpriseEnforcementError(
            "E_WORKLOAD_EXPIRED", "workload identity has expired"
        )
    revocation_status = "NOT_CHECKED"
    if revocations_path is not None:
        revocations, _ = _signed_payload(
            Path(revocations_path),
            payload_type=WORKLOAD_REVOCATIONS_PAYLOAD_TYPE,
            schema=WORKLOAD_REVOCATIONS_SCHEMA,
            trust_root_path=Path(trust_root_path),
        )
        entries = revocations.get("entries")
        if not isinstance(entries, list):
            raise EnterpriseEnforcementError(
                "E_REVOCATIONS_INVALID", "revocation entries must be a list"
            )
        for entry in entries:
            if not isinstance(entry, dict):
                raise EnterpriseEnforcementError(
                    "E_REVOCATIONS_INVALID", "revocation entry must be an object"
                )
            if all(
                entry.get(key) == identity[key]
                for key in ("tenant_id", "workload_id", "subject")
            ):
                revoked_at = _time(entry.get("revoked_at"), "revoked_at")
                if revoked_at <= current:
                    raise EnterpriseEnforcementError(
                        "E_WORKLOAD_REVOKED", "workload identity is revoked"
                    )
        revocation_status = "CHECKED"
    return {
        "identity": identity,
        "identity_sha256": verified["payload_sha256"],
        "signature": verified["signature"],
        "revocation_status": revocation_status,
        "verification": verified["verification"],
    }


def verify_enforcement_policy(path: Path, *, trust_root_path: Path) -> dict[str, Any]:
    """Verify one signed tenant policy against the explicit offline trust root."""
    payload, verified = _signed_payload(
        Path(path),
        payload_type=ENFORCEMENT_POLICY_PAYLOAD_TYPE,
        schema=ENFORCEMENT_POLICY_SCHEMA,
        trust_root_path=Path(trust_root_path),
    )
    return {
        "policy": validate_enforcement_policy(payload),
        "policy_sha256": verified["payload_sha256"],
        "signature": verified["signature"],
        "verification": verified["verification"],
    }


def _sign_and_write_envelope(
    value: dict[str, Any],
    *,
    payload_type: str,
    private_key_path: Path,
    keyid: str,
    identity: str,
    issuer: str,
    out: Path,
) -> dict[str, Any]:
    try:
        envelope = sign_payload(
            value,
            payload_type=payload_type,
            private_key_path=private_key_path,
            keyid=keyid,
            identity=identity,
            issuer=issuer,
        )
    except EnterpriseReceiptError as exc:
        raise EnterpriseEnforcementError(exc.code, exc.message) from exc
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_bytes(canonical_json(envelope) + b"\n")
    return envelope


def sign_workload_identity(
    payload: object,
    *,
    private_key_path: Path,
    keyid: str,
    identity: str,
    issuer: str,
    out: Path,
) -> dict[str, Any]:
    """Create a reviewed DSSE workload-identity envelope without granting runtime authority."""
    return _sign_and_write_envelope(
        validate_workload_identity(payload),
        payload_type=WORKLOAD_IDENTITY_PAYLOAD_TYPE,
        private_key_path=private_key_path,
        keyid=keyid,
        identity=identity,
        issuer=issuer,
        out=out,
    )


def sign_enforcement_policy(
    payload: object,
    *,
    private_key_path: Path,
    keyid: str,
    identity: str,
    issuer: str,
    out: Path,
) -> dict[str, Any]:
    """Create a reviewed DSSE tenant-policy envelope without granting runtime authority."""
    return _sign_and_write_envelope(
        validate_enforcement_policy(payload),
        payload_type=ENFORCEMENT_POLICY_PAYLOAD_TYPE,
        private_key_path=private_key_path,
        keyid=keyid,
        identity=identity,
        issuer=issuer,
        out=out,
    )


def sign_workload_revocations(
    entries: object,
    *,
    private_key_path: Path,
    keyid: str,
    identity: str,
    issuer: str,
    out: Path,
) -> dict[str, Any]:
    """Create a signed local workload-revocation list for deterministic denial checks."""
    if not isinstance(entries, list) or any(
        not isinstance(item, dict) for item in entries
    ):
        raise EnterpriseEnforcementError(
            "E_REVOCATIONS_INVALID", "entries must be a list of objects"
        )
    normalized = []
    for item in entries:
        normalized.append(
            {
                "tenant_id": _text(item.get("tenant_id"), "tenant_id"),
                "workload_id": _text(item.get("workload_id"), "workload_id"),
                "subject": _text(item.get("subject"), "subject"),
                "revoked_at": _stamp(_time(item.get("revoked_at"), "revoked_at")),
                "reason": _text(item.get("reason"), "reason", limit=320),
            }
        )
    payload = {
        "schema": WORKLOAD_REVOCATIONS_SCHEMA,
        "generated_at": _stamp(),
        "entries": sorted(
            normalized,
            key=lambda item: (item["tenant_id"], item["workload_id"], item["subject"]),
        ),
    }
    try:
        envelope = sign_payload(
            payload,
            payload_type=WORKLOAD_REVOCATIONS_PAYLOAD_TYPE,
            private_key_path=private_key_path,
            keyid=keyid,
            identity=identity,
            issuer=issuer,
        )
    except EnterpriseReceiptError as exc:
        raise EnterpriseEnforcementError(exc.code, exc.message) from exc
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_bytes(canonical_json(envelope) + b"\n")
    return envelope


def _request(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT", "request must be an object"
        )
    required = {
        "tenant_id",
        "workload_id",
        "subject",
        "audience",
        "action_id",
        "action_class",
        "scope_paths",
        "oracle_contract_sha256",
    }
    missing = sorted(required - set(value))
    if missing:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT", f"missing request fields: {missing}"
        )
    action = _text(value["action_class"], "action_class", limit=80).lower()
    if action not in ACTION_CLASSES:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_INPUT", "action_class is unknown"
        )
    result: dict[str, Any] = {
        "tenant_id": _text(value["tenant_id"], "tenant_id"),
        "workload_id": _text(value["workload_id"], "workload_id"),
        "subject": _text(value["subject"], "subject"),
        "audience": _text(value["audience"], "audience", limit=320),
        "action_id": _text(value["action_id"], "action_id"),
        "action_class": action,
        "scope_paths": _paths(value["scope_paths"], "scope_paths"),
        "oracle_contract_sha256": _digest(
            value["oracle_contract_sha256"], "oracle_contract_sha256"
        ),
    }
    binding = value.get("semantic_authority")
    if binding is not None:
        if not isinstance(binding, dict):
            raise EnterpriseEnforcementError(
                "E_ENFORCEMENT_INPUT", "semantic_authority must be an object"
            )
        result["semantic_authority"] = binding
    return result


def _assert_identity_binding(identity: dict[str, Any], request: dict[str, Any]) -> None:
    for field in ("tenant_id", "workload_id", "subject", "audience"):
        if identity[field] != request[field]:
            raise EnterpriseEnforcementError(
                "E_WORKLOAD_BINDING",
                f"request {field} does not match signed workload identity",
            )


def _assert_policy_admission(
    identity: dict[str, Any], policy: dict[str, Any], request: dict[str, Any]
) -> None:
    if (
        policy["tenant_id"] != request["tenant_id"]
        or policy["audience"] != request["audience"]
    ):
        raise EnterpriseEnforcementError(
            "E_POLICY_BINDING", "signed policy does not match tenant or audience"
        )
    if request["action_class"] not in identity["allowed_action_classes"]:
        raise EnterpriseEnforcementError(
            "E_ACTION_UNGRANTED", "workload identity does not grant this action class"
        )
    if request["action_class"] not in policy["allowed_action_classes"]:
        raise EnterpriseEnforcementError(
            "E_POLICY_DENY", "policy does not permit this action class"
        )
    if not _within_scope(request["scope_paths"], policy["allowed_scope_paths"]):
        raise EnterpriseEnforcementError(
            "E_SCOPE_ESCAPE", "requested paths exceed the signed policy"
        )


def _semantic_status(
    root: Path,
    identity: dict[str, Any],
    policy: dict[str, Any],
    request: dict[str, Any],
) -> str:
    if not policy["require_semantic_lease"]:
        return "NOT_REQUIRED"
    binding = request.get("semantic_authority")
    if binding is None:
        raise EnterpriseEnforcementError(
            "E_SEMANTIC_LEASE_REQUIRED",
            "policy requires an active semantic authority lease",
        )
    try:
        bound = verify_semantic_binding(
            root, binding, identity["agent"], request["scope_paths"]
        )
    except Exception as exc:
        raise EnterpriseEnforcementError(
            "E_SEMANTIC_AUTHORIZATION", "semantic authority binding was rejected"
        ) from exc
    if bound.get("action") != request["action_class"]:
        raise EnterpriseEnforcementError(
            "E_SEMANTIC_AUTHORIZATION",
            "semantic action does not match requested action class",
        )
    return "VERIFIED"


def authorize_enterprise_action(
    root: Path,
    request: object,
    *,
    workload_identity_path: Path,
    policy_path: Path,
    trust_root_path: Path,
    revocations_path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return a fail-closed, non-executing admission decision for one action."""
    parsed = _request(request)
    checked_identity = verify_workload_identity(
        workload_identity_path,
        trust_root_path=trust_root_path,
        revocations_path=revocations_path,
        now=now,
    )
    checked_policy = verify_enforcement_policy(
        policy_path, trust_root_path=trust_root_path
    )
    identity = checked_identity["identity"]
    policy = checked_policy["policy"]
    _assert_identity_binding(identity, parsed)
    _assert_policy_admission(identity, policy, parsed)
    semantic_status = _semantic_status(Path(root), identity, policy, parsed)
    return {
        "schema": DECISION_SCHEMA,
        "marker": "ENTERPRISE_PEP_REFERENCE_ADMITTED",
        "admitted": True,
        "recorded_at": _stamp(now or _now()),
        "request": parsed,
        "workload_identity_sha256": checked_identity["identity_sha256"],
        "workload_identity": {
            "issued_at": identity["issued_at"],
            "expires_at": identity["expires_at"],
        },
        "policy_sha256": checked_policy["policy_sha256"],
        "semantic_authority_status": semantic_status,
        "revocation_status": checked_identity["revocation_status"],
        "authority": dict(AUTHORITY),
        "claim_boundary": "Offline PEP reference admission only. It did not execute a tool, prove workload federation, enforce a sidecar/eBPF/container boundary, approve a release, or establish enterprise production readiness.",
    }


def record_enterprise_decision(
    root: Path, request: object, output: Path, **kwargs: Any
) -> dict[str, Any]:
    """Record one immutable non-executing decision and reject a replayed action ID."""
    workspace = Path(root).resolve()
    decision = authorize_enterprise_action(workspace, request, **kwargs)
    directory = workspace / ".factory" / "enterprise-enforcement" / "decisions"
    action_id = decision["request"]["action_id"]
    target = _decision_target(workspace, output, directory)
    verification_inputs = {
        "workload_identity_path": _verification_input_path(
            workspace, kwargs.get("workload_identity_path"), "workload_identity_path"
        ),
        "policy_path": _verification_input_path(
            workspace, kwargs.get("policy_path"), "policy_path"
        ),
        "trust_root_path": _verification_input_path(
            workspace, kwargs.get("trust_root_path"), "trust_root_path"
        ),
        "revocations_path": _verification_input_path(
            workspace,
            kwargs.get("revocations_path"),
            "revocations_path",
            required=False,
        ),
    }
    # Preserve pre-claim legacy receipts; new receipts use the atomic claim
    # below and never rely on a bounded directory scan for replay prevention.
    for prior_path in sorted(directory.glob("*.json")) if directory.is_dir() else []:
        try:
            prior = _load_json(prior_path)
        except EnterpriseEnforcementError:
            continue
        if (
            prior.get("schema") == DECISION_SCHEMA
            and prior.get("decision_sha256")
            and prior.get("request", {}).get("action_id") == action_id
        ):
            raise EnterpriseEnforcementError(
                "E_ENFORCEMENT_REPLAY",
                "action_id already has an immutable enterprise decision",
            )
    core = dict(decision)
    core["verification_inputs"] = verification_inputs
    core["decision_sha256"] = hashlib.sha256(canonical_json(core)).hexdigest()
    claim = _claim_action_id(directory, action_id)
    try:
        target = _write_new(workspace, target, core)
    except Exception:
        claim.unlink(missing_ok=True)
        raise
    return {**core, "path": target.relative_to(workspace).as_posix()}


def _decision_candidate(workspace: Path, path: Path) -> Path:
    candidate = (
        (workspace / path).resolve()
        if not Path(path).is_absolute()
        else Path(path).resolve()
    )
    try:
        candidate.relative_to(workspace)
    except ValueError as exc:
        raise EnterpriseEnforcementError(
            "E_ENFORCEMENT_PATH", "decision must remain inside the workspace"
        ) from exc
    return candidate


def _verified_decision(candidate: Path) -> tuple[dict[str, Any], str]:
    value = _load_json(candidate)
    supplied = value.get("decision_sha256")
    unsigned = dict(value)
    unsigned.pop("decision_sha256", None)
    if (
        value.get("schema") != DECISION_SCHEMA
        or value.get("admitted") is not True
        or not isinstance(supplied, str)
    ):
        raise EnterpriseEnforcementError(
            "E_DECISION_INVALID",
            "decision is not an admitted enterprise reference receipt",
        )
    if hashlib.sha256(canonical_json(unsigned)).hexdigest() != supplied:
        raise EnterpriseEnforcementError(
            "E_DECISION_HASH_INVALID", "decision hash is invalid"
        )
    return value, supplied


def _decision_verification_inputs(value: dict[str, Any]) -> dict[str, Any]:
    inputs = value.get("verification_inputs")
    if not isinstance(inputs, dict) or set(inputs) != {
        "workload_identity_path",
        "policy_path",
        "trust_root_path",
        "revocations_path",
    }:
        raise EnterpriseEnforcementError(
            "E_DECISION_INPUT_BINDING",
            "decision must retain its signed verification inputs",
        )
    return inputs


def _reauthorize_decision(
    workspace: Path, value: dict[str, Any], inputs: dict[str, Any]
) -> dict[str, Any]:
    try:
        return authorize_enterprise_action(
            workspace,
            value.get("request"),
            workload_identity_path=workspace
            / Path(
                _text(
                    inputs["workload_identity_path"],
                    "verification_inputs.workload_identity_path",
                    limit=512,
                )
            ),
            policy_path=workspace
            / Path(
                _text(
                    inputs["policy_path"], "verification_inputs.policy_path", limit=512
                )
            ),
            trust_root_path=workspace
            / Path(
                _text(
                    inputs["trust_root_path"],
                    "verification_inputs.trust_root_path",
                    limit=512,
                )
            ),
            revocations_path=workspace
            / Path(
                _text(
                    inputs["revocations_path"],
                    "verification_inputs.revocations_path",
                    limit=512,
                )
            )
            if inputs["revocations_path"] is not None
            else None,
        )
    except EnterpriseEnforcementError:
        raise


def _verify_reauthorization(
    value: dict[str, Any], reauthorized: dict[str, Any]
) -> None:
    for field in (
        "workload_identity_sha256",
        "policy_sha256",
        "semantic_authority_status",
        "revocation_status",
    ):
        if value.get(field) != reauthorized.get(field):
            raise EnterpriseEnforcementError(
                "E_DECISION_REAUTHORIZATION_MISMATCH",
                f"{field} no longer matches the signed input reauthorization",
            )


def verify_enterprise_decision(root: Path, path: Path) -> dict[str, Any]:
    """Verify one immutable local decision receipt before a separate runner consumes it."""
    workspace = Path(root).resolve()
    candidate = _decision_candidate(workspace, path)
    value, supplied = _verified_decision(candidate)
    inputs = _decision_verification_inputs(value)
    reauthorized = _reauthorize_decision(workspace, value, inputs)
    _verify_reauthorization(value, reauthorized)
    return {
        "decision": value,
        "decision_sha256": supplied,
        "path": candidate.relative_to(workspace).as_posix(),
    }


def enterprise_enforcement_projection(root: Path) -> dict[str, Any]:
    """Read bounded local decision evidence for Graph Ops/MCP; never admits work."""
    workspace = Path(root).resolve()
    directory = workspace / ".factory" / "enterprise-enforcement" / "decisions"
    result: dict[str, Any] = {
        "schema": PROJECTION_SCHEMA,
        "marker": "ENTERPRISE_ENFORCEMENT_READ_ONLY",
        "decision_count": 0,
        "admitted_count": 0,
        "invalid_count": 0,
        "decisions": [],
        "authority": dict(AUTHORITY),
        "claim_boundary": "Read-only local projection of PEP reference decisions. It does not authenticate a cloud workload, execute a tool, enforce a network boundary, or grant authority.",
    }
    for path in sorted(directory.glob("*.json"))[:500] if directory.is_dir() else []:
        try:
            checked = verify_enterprise_decision(workspace, path)
            value, supplied = checked["decision"], checked["decision_sha256"]
            result["decision_count"] += 1
            if value.get("admitted") is True:
                result["admitted_count"] += 1
            result["decisions"].append(
                {
                    "path": path.relative_to(workspace).as_posix(),
                    "decision_sha256": supplied,
                    "admitted": value.get("admitted") is True,
                    "action_id": value.get("request", {}).get("action_id"),
                    "action_class": value.get("request", {}).get("action_class"),
                    "semantic_authority_status": value.get("semantic_authority_status"),
                    "revocation_status": value.get("revocation_status"),
                }
            )
        except EnterpriseEnforcementError:
            result["invalid_count"] += 1
    from .enterprise_runner_admission import runner_admission_projection

    result["runner_admission"] = runner_admission_projection(workspace)
    return result


"""factoryline.commercial_policy - approved commercial policy, parsed and applied.

This module records the commercial model approved by the project owner on
2026-11-21 and the Stripe launch decided on 2026-12-08, and turns it into
deterministic admission decisions:

- Basic (free): 15 complete proof workflows plus 15 full security scans per
  person per calendar month (UTC).
- Full suite (paid): 100 proof workflows and 100 full security scans per
  named human seat per month at USD 12.95 per seat, starting 2027-02-02.
  Everything before that date is PRELAUNCH_FREE.
- Each workflow includes 2 repair reruns for the same change within 7 days.
  Scans have no reruns: each scan run counts.
- One seat covers that person's agents and devices; the seat subject is the
  human owner supplied by the caller, never an AI agent's declared identity.
- Reading and exporting results is free. Rejected starts and internal tool
  errors never consume allowance. There are no overage charges: a person over
  allowance gets UPGRADE_REQUIRED, never a bill.
- Payment is Stripe. Paid access is a signed DSSE Ed25519 entitlement
  issued by the entitlement service from a Stripe subscription; the free
  tier is a local ledger and is soft enforcement.

The bundled DEFAULT_POLICY is the launch policy (activation=True), so the
gate enforces from the launch date. Before 2027-02-02 every run is
PRELAUNCH_FREE. The CLI entry point defaults FACTORY_COMMERCIAL_MODE to
enforce from the launch date (see factoryline.cli_bootstrap); library
callers that construct CommercialGate directly keep the old default (off
unless an explicit mode is given).

This module decides admission only. It never interrupts an admitted workflow,
never changes PASS/BLOCKED/INCOMPLETE, and is unrelated to agent_license.py,
which records agent-autonomy evidence, not paid access.
"""


COMMERCIAL_POLICY_SCHEMA = "factory.commercial.policy.v1"

PRELAUNCH_FREE = "PRELAUNCH_FREE"
ALLOW = "ALLOW"
ALLOW_INCLUDED_RERUN = "ALLOW_INCLUDED_RERUN"
UPGRADE_REQUIRED = "UPGRADE_REQUIRED"
ENTITLEMENT_INVALID = "ENTITLEMENT_INVALID"
DISABLED = "DISABLED"

DECISIONS = frozenset(
    {
        PRELAUNCH_FREE,
        ALLOW,
        ALLOW_INCLUDED_RERUN,
        UPGRADE_REQUIRED,
        ENTITLEMENT_INVALID,
        DISABLED,
    }
)


class CommercialPolicyError(PrefixedCodedError):
    pass


def _commercial_require(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise CommercialPolicyError(code, message)


def _parse_date(value: Any, field: str) -> date:
    _commercial_require(
        isinstance(value, str) and bool(value.strip()),
        "E_POLICY_FIELD",
        f"{field} is required",
    )
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise CommercialPolicyError(
            "E_POLICY_FIELD", f"{field} must be an ISO calendar date"
        ) from exc


def _require_int(value: Any, field: str, minimum: int) -> int:
    _commercial_require(
        isinstance(value, int) and not isinstance(value, bool) and value >= minimum,
        "E_POLICY_FIELD",
        f"{field} must be an integer >= {minimum}",
    )
    return value


@dataclass(frozen=True)
class Policy:
    """One immutable, versioned commercial policy revision."""

    revision: str
    activation: bool
    prelaunch_free_until: date
    currency: str
    seat_monthly_price: float
    price_effective_from: date
    free_monthly_workflows: int
    paid_monthly_workflows: int
    repair_reruns_per_workflow: int
    repair_rerun_window_days: int
    free_monthly_scans: int = 2
    paid_monthly_scans: int = 100
    seat_annual_price: float | None = None
    promotion_end: date | None = None

    solo_monthly_workflows: int = 25
    solo_monthly_scans: int = 25
    solo_monthly_price: float = 6.95
    solo_annual_price: float = 49.95

    def monthly_limit(self, paid: bool | Literal["solo"]) -> int:
        """Return the configured monthly limit for the selected tier."""
        if paid == "solo":
            return self.solo_monthly_workflows
        return (
            self.paid_monthly_workflows if paid is True else self.free_monthly_workflows
        )


def commercial_policy_revision(value: dict[str, Any]) -> str:
    """Bind all declared terms, including future fields, to a portable identifier."""
    try:
        body = canonical_json({k: v for k, v in value.items() if k != "revision"})
    except EnterpriseReceiptError as exc:
        raise CommercialPolicyError(
            "E_POLICY_FIELD", "policy must contain finite JSON values"
        ) from exc
    return "sha256:" + hashlib.sha256(body).hexdigest()


def _solo_price(pricing, key, default):
    amount = pricing.get(key, default)
    _commercial_require(
        type(amount) in (int, float) and 0 < amount < float("inf"),
        "E_POLICY_FIELD",
        f"pricing.{key} must be a positive finite price",
    )
    return float(amount)


def parse_policy(value: Any) -> Policy:
    """Validate one policy document or raise CommercialPolicyError fail closed."""
    _commercial_require(
        isinstance(value, dict), "E_POLICY_SCHEMA", "policy must be an object"
    )
    _commercial_require(
        value.get("schema") == COMMERCIAL_POLICY_SCHEMA,
        "E_POLICY_SCHEMA",
        f"policy schema must be {COMMERCIAL_POLICY_SCHEMA}",
    )
    _commercial_require(
        isinstance(value.get("revision"), str) and value["revision"].strip(),
        "E_POLICY_FIELD",
        "revision is required",
    )
    _commercial_require(
        isinstance(value.get("activation"), bool),
        "E_POLICY_FIELD",
        "activation must be an explicit boolean",
    )
    pricing = value.get("pricing")
    _commercial_require(
        isinstance(pricing, dict), "E_POLICY_FIELD", "pricing block is required"
    )
    _commercial_require(
        isinstance(pricing.get("currency"), str) and len(pricing["currency"]) == 3,
        "E_POLICY_FIELD",
        "pricing.currency must be a 3-letter code",
    )
    price = pricing.get("seat_monthly")
    _commercial_require(
        isinstance(price, (int, float)) and not isinstance(price, bool) and price >= 0,
        "E_POLICY_FIELD",
        "pricing.seat_monthly must be a non-negative number",
    )
    annual = pricing.get("seat_annual")
    _commercial_require(
        annual is None or (type(annual) in (int, float) and 0 < annual < float("inf")),
        "E_POLICY_FIELD",
        "pricing.seat_annual must be a positive finite price",
    )
    allowances = value.get("allowances")
    _commercial_require(
        isinstance(allowances, dict), "E_POLICY_FIELD", "allowances block is required"
    )
    revision = commercial_policy_revision(value)
    supplied = value["revision"].strip()
    # Legacy labels remain readable but cannot identify the effective terms.
    _commercial_require(
        not supplied.lower().startswith("sha256:") or supplied == revision,
        "E_POLICY_REVISION",
        "Policy terms changed. Review the terms and regenerate the revision digest.",
    )
    return Policy(
        revision=revision,
        activation=value["activation"],
        prelaunch_free_until=_parse_date(
            value.get("prelaunch_free_until"), "prelaunch_free_until"
        ),
        currency=pricing["currency"].upper(),
        seat_monthly_price=float(price),
        seat_annual_price=float(annual) if annual is not None else None,
        promotion_end=(
            _parse_date(pricing["promotion_end"], "pricing.promotion_end")
            if pricing.get("promotion_end") is not None
            else None
        ),
        price_effective_from=_parse_date(
            pricing.get("effective_from"), "pricing.effective_from"
        ),
        free_monthly_workflows=_require_int(
            allowances.get("free_monthly_workflows"), "free_monthly_workflows", 0
        ),
        paid_monthly_workflows=_require_int(
            allowances.get("paid_monthly_workflows"), "paid_monthly_workflows", 1
        ),
        repair_reruns_per_workflow=_require_int(
            allowances.get("repair_reruns_per_workflow"),
            "repair_reruns_per_workflow",
            0,
        ),
        repair_rerun_window_days=_require_int(
            allowances.get("repair_rerun_window_days"), "repair_rerun_window_days", 1
        ),
        free_monthly_scans=_require_int(
            allowances.get("free_monthly_scans", 2), "free_monthly_scans", 0
        ),
        solo_monthly_workflows=_require_int(
            allowances.get("solo_monthly_workflows", 25), "solo_monthly_workflows", 1
        ),
        solo_monthly_scans=_require_int(
            allowances.get("solo_monthly_scans", 25), "solo_monthly_scans", 1
        ),
        solo_monthly_price=_solo_price(pricing, "solo_monthly", 6.95),
        solo_annual_price=_solo_price(pricing, "solo_annual", 49.95),
        paid_monthly_scans=_require_int(
            allowances.get("paid_monthly_scans", 100), "paid_monthly_scans", 1
        ),
    )


def load_policy(path: str | Path) -> Policy:
    """Read and validate a local commercial policy document."""
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise CommercialPolicyError("E_POLICY_IO", str(exc)) from exc
    except json.JSONDecodeError as exc:
        raise CommercialPolicyError("E_POLICY_SCHEMA", f"invalid JSON: {exc}") from exc
    return parse_policy(raw)


DEFAULT_POLICY: dict[str, Any] = {
    "schema": COMMERCIAL_POLICY_SCHEMA,
    "revision": "sha256:93567f89deb4cb22863098a2cf180c47e898267697f5c4cda0e15f1193a48632",
    "activation": True,
    "prelaunch_free_until": "2027-02-02",
    "pricing": {
        "currency": "USD",
        "seat_monthly": 12.95,
        "seat_annual": 139.95,
        "solo_monthly": 6.95,
        "solo_annual": 49.95,
        "effective_from": "2027-02-02",
        "payment_provider": "stripe",
        "promotion_end": "2027-04-30",
    },
    "allowances": {
        "free_monthly_workflows": 15,
        "paid_monthly_workflows": 100,
        "free_monthly_scans": 15,
        "paid_monthly_scans": 100,
        "solo_monthly_workflows": 25,
        "solo_monthly_scans": 25,
        "repair_reruns_per_workflow": 2,
        "repair_rerun_window_days": 7,
    },
    "seat": {"subject": "named_human", "includes": ["agents", "devices"]},
    "never_charged": [
        "read_results",
        "export_receipts",
        "rejected_starts",
        "internal_tool_errors",
    ],
    "overage": "none_hard_stop",
    "notes": [
        "Code Factory core is free through February 1, 2027 UTC. Metering starts February 2, 2027 UTC. Full Suite subscriptions bill immediately. Full Suite costs USD 12.95 per seat per month through April 30, 2027. Monthly pricing may change afterward. USD 139.95 paid annually locks the price for the prepaid year.",
        "Basic stays free: 15 proof workflows plus 15 full security scans per person per UTC calendar month.",
        "Optional Solo seat: 25 workflows and 25 scans per month for one named user at USD 6.95 monthly or USD 49.95 annually. No billing before February 2, 2027 UTC. RED-TEAM is separate.",
        "Full Suite seat: 100 proof workflows and 100 full security scans per seat per month.",
        "Paid access is a signed DSSE Ed25519 entitlement issued by the entitlement service from a Stripe subscription; the free tier is a local ledger and is soft enforcement (factory commercial reset --yes clears it).",
        "first-proof is unmetered (top-of-funnel check, one mutation against one test). Reading and exporting results is free.",
        "No retroactive license change is made or implied.",
    ],
}


def default_policy() -> Policy:
    """Require the bundled terms to carry their exact revision, even on upgrades."""
    policy = parse_policy(DEFAULT_POLICY)
    _commercial_require(
        policy.revision == DEFAULT_POLICY["revision"],
        "E_POLICY_REVISION",
        "Bundled allowances require a matching policy digest.",
    )
    return policy


def allowance_reset(period: str) -> str:
    """Return UTC midnight at the start of the next billing month."""
    first = date.fromisoformat(period + "-01")
    return ((first + timedelta(days=32)).replace(day=1)).isoformat() + "T00:00:00Z"


def period_for(now: datetime) -> str:
    """Return the UTC calendar-month period key, e.g. '2026-11'."""
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m")


@dataclass(frozen=True)
class RerunView:
    """Pre-evaluated repair-rerun eligibility for one candidate admission."""

    requested: bool
    eligible: bool
    reason: str = ""


@dataclass(frozen=True)
class Decision:
    outcome: str
    period: str
    limit: int | None
    used: int
    remaining: int | None
    reason: str
    counts_against_allowance: bool

    def as_dict(self) -> dict[str, Any]:
        """Return the stable JSON-serializable public representation."""
        return {
            "outcome": self.outcome,
            "period": self.period,
            "limit": self.limit,
            "used": self.used,
            "remaining": self.remaining,
            "reason": self.reason,
            "counts_against_allowance": self.counts_against_allowance,
        }


def _commercial_rerun_reason_prefix(rerun: RerunView | None) -> str:
    """Explain why a requested repair is admitted as a new workflow."""
    if rerun is not None and rerun.requested and not rerun.eligible:
        return f"rerun not eligible ({rerun.reason}); admitted as a new workflow. "
    return ""


def decide(
    policy: Policy,
    *,
    now: datetime,
    used: int,
    entitlement_valid: bool | Literal["solo"],
    entitlement_invalid_reason: str | None = None,
    rerun: RerunView | None = None,
) -> Decision:
    """Pure admission decision. Quota state is supplied; nothing is mutated here.

    used is the count of allowance-consuming workflows already admitted for the
    subject in the current period. An invalid presented entitlement rejects the
    start without consuming allowance; an absent entitlement simply means the
    free tier applies.
    """
    period = period_for(now)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    if (
        not policy.activation
        or now.astimezone(timezone.utc).date() < policy.prelaunch_free_until
    ):
        return Decision(
            PRELAUNCH_FREE,
            period,
            None,
            used,
            None,
            f"commercial policy is not active before {policy.prelaunch_free_until.isoformat()}",
            False,
        )
    if entitlement_invalid_reason is not None:
        return Decision(
            ENTITLEMENT_INVALID,
            period,
            None,
            used,
            None,
            entitlement_invalid_reason,
            False,
        )
    if rerun is not None and rerun.requested and rerun.eligible:
        return Decision(
            ALLOW_INCLUDED_RERUN,
            period,
            None,
            used,
            None,
            "included repair rerun for the same change",
            False,
        )
    limit = policy.monthly_limit(entitlement_valid)
    reason_prefix = _commercial_rerun_reason_prefix(rerun)
    if used < limit:
        return Decision(
            ALLOW,
            period,
            limit,
            used,
            limit - used,
            reason_prefix + "within monthly allowance",
            True,
        )
    return Decision(
        UPGRADE_REQUIRED,
        period,
        limit,
        used,
        0,
        reason_prefix
        + f"monthly allowance of {limit} workflows used ({used}/{limit}); resets {allowance_reset(period)}; no overage charges apply",
        False,
    )


"""factoryline.enterprise_enforcement - admission orchestration for the commercial model.

The gate combines the versioned policy, the local usage ledger and any imported
signed entitlements into one admission call used by execution entry points.

Modes (FACTORY_COMMERCIAL_MODE):
- off: fully inert. No files are created, no decision is recorded,
  admission always returns DISABLED. This is the shipped default for
  library callers that construct CommercialGate directly.
- shadow: the decision and hypothetical counts are computed and returned to
  the caller for inspection, but nothing is persisted and nothing is refused.
- enforce: soft local enforcement. Over-allowance starts are refused with
  E_COMMERCIAL_UPGRADE_REQUIRED before dispatch; invalid presented entitlements
  with E_COMMERCIAL_ENTITLEMENT_INVALID. "Soft" is literal: the ledger is a
  local file a determined user can reset, and enforcement only covers entry
  points actually wired to this gate.

The `factory` CLI entry point derives the effective mode from the bundled
policy when FACTORY_COMMERCIAL_MODE is unset: enforce from the launch date
(2027-02-02), off before it (see factoryline.cli_bootstrap). An explicit
FACTORY_COMMERCIAL_MODE always wins.

Invariants enforced here and by the wiring in runtime_audit:
- Quota status never changes a proof finding, never skips a check or negative
  control, and never interrupts an admitted run.
- Admission happens after safety preflight and before dispatch; settlement
  happens once, at the terminal result.
- Internal tool errors and rejected starts release the reservation; only a
  workflow that actually ran to a terminal result consumes allowance.
- Payment status never replaces signed-plan verification or human approval.
"""


DEFAULT_ENTITLEMENT_SERVICE_URL = os.environ.get(
    "FACTORY_ENTITLEMENT_SERVICE_URL", "http://127.0.0.1:8765"
)


MODE_ENV = "FACTORY_COMMERCIAL_MODE"
POLICY_ENV = "FACTORY_COMMERCIAL_POLICY"
MODES = frozenset({"off", "shadow", "enforce"})


def activate_with_license_key(
    *, service_url: str, license_key: str, timeout: float = 10.0
) -> dict[str, Any]:
    """Fetch an envelope + trust root from the service (client side)."""
    import httpx

    url = service_url.rstrip("/") + "/activate"
    response = httpx.post(url, json={"license_key": license_key}, timeout=timeout)
    response.raise_for_status()
    payload = response.json()
    if (
        not isinstance(payload, dict)
        or "envelope" not in payload
        or "trust_root" not in payload
    ):
        raise ValueError(
            "entitlement service returned an unexpected activation payload"
        )
    return payload


def _import_service_activation_payload(
    payload: dict[str, Any],
    *,
    service_url: str,
    license_key: str,
    home: str | Path | None = None,
    save_binding: bool = True,
) -> tuple[Any, bool]:
    with tempfile.TemporaryDirectory() as tmp:
        envelope_path = Path(tmp) / "entitlement.json"
        trust_root_path = Path(tmp) / "trust-root.json"
        envelope_path.write_text(json.dumps(payload["envelope"]), encoding="utf-8")
        trust_root_path.write_text(json.dumps(payload["trust_root"]), encoding="utf-8")
        entitlement = import_entitlement(
            envelope_path, trust_root_path=trust_root_path, home=home
        )
    saved = False
    if save_binding:
        save_activation_binding(
            service_url=service_url,
            license_key=license_key,
            subject=entitlement.subject,
            entitlement_id=entitlement.entitlement_id,
            not_after=entitlement.not_after.isoformat(),
            home=home,
        )
        saved = True
    return entitlement, saved


def _latest_entitlement_not_after(home: str | Path | None = None) -> str | None:
    items = load_entitlements(home)
    if not items:
        return None
    return max(items, key=lambda item: item.not_after).not_after.isoformat()


def _resolve_refresh_credentials(
    service_url: str | None,
    license_key: str | None,
    home: str | Path | None,
) -> tuple[str, str]:
    """Resolve activation service URL and license key from args, env, or saved binding."""
    binding = load_activation_binding(home) or {}
    url_candidates = (
        (service_url or "").strip(),
        os.environ.get("FACTORY_ENTITLEMENT_SERVICE_URL", "").strip(),
        str(binding.get("service_url") or "").strip(),
        DEFAULT_ENTITLEMENT_SERVICE_URL,
    )
    key_candidates = (
        (license_key or "").strip(),
        os.environ.get("FACTORY_LICENSE_KEY", "").strip(),
        str(binding.get("license_key") or "").strip(),
    )
    resolved_url = next(
        (v for v in url_candidates if v), DEFAULT_ENTITLEMENT_SERVICE_URL
    )
    resolved_key = next((v for v in key_candidates if v), "")
    if not resolved_key:
        raise ValueError(
            "no license key configured for refresh; run `factory commercial "
            "activate --license-key <key> --service-url <url>` first"
        )
    return resolved_url, resolved_key


def refresh_entitlement_from_service(
    *,
    service_url: str | None = None,
    license_key: str | None = None,
    home: str | Path | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Redeem the saved or supplied license key to import any renewed entitlement."""
    resolved_url, resolved_key = _resolve_refresh_credentials(
        service_url, license_key, home
    )
    previous_not_after = _latest_entitlement_not_after(home)
    payload = activate_with_license_key(
        service_url=resolved_url, license_key=resolved_key, timeout=timeout
    )
    entitlement, _ = _import_service_activation_payload(
        payload,
        service_url=resolved_url,
        license_key=resolved_key,
        home=home,
        save_binding=True,
    )
    new_not_after = entitlement.not_after.isoformat()
    alignment = resolve_commercial_subject_info(home=home)
    return {
        "refreshed": True,
        "changed": previous_not_after != new_not_after,
        "previous_not_after": previous_not_after,
        "entitlement": entitlement.as_dict(),
        "subject_alignment": alignment,
    }


class CommercialAdmissionError(RuntimeError):
    def __init__(self, code: str, message: str, decision: Decision | None = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.decision = decision


@dataclass
class Admission:
    decision: Decision
    reservation: Reservation | None = None
    mode: str = "off"
    shadow: bool = False
    settlement_gate: Any | None = None

    @property
    def admitted(self) -> bool:
        """Report whether this admission permits workflow dispatch."""
        return (
            self.decision.outcome
            in {
                DISABLED,
                PRELAUNCH_FREE,
                ALLOW,
                ALLOW_INCLUDED_RERUN,
            }
            or self.shadow
        )


def commercial_mode(env: dict[str, str] | None = None) -> str:
    """Read the local opt-in mode, defaulting safely to off."""
    selected_env = os.environ if env is None else env
    mode = (selected_env.get(MODE_ENV) or "off").strip().lower()
    return mode if mode in MODES else "off"


def effective_commercial_mode(
    *,
    policy: Policy | None = None,
    now: datetime | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Resolve the commercial mode for this run.

    An explicitly set ``FACTORY_COMMERCIAL_MODE`` wins (normalized; an
    unknown value falls back to ``off``, matching ``commercial_mode``).
    Otherwise the mode follows the bundled policy: ``enforce`` once the
    policy is active and the launch date has passed, ``off`` before that.
    """
    selected = os.environ if env is None else env
    if (selected.get(MODE_ENV) or "").strip():
        return commercial_mode(selected)
    if policy is None:
        policy = load_configured_policy()
    moment = now if now is not None else datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    if (
        policy.activation
        and moment.astimezone(timezone.utc).date() >= policy.prelaunch_free_until
    ):
        return "enforce"
    return "off"


def load_configured_policy(env: dict[str, str] | None = None) -> Policy:
    """Load an explicit policy override or the bundled launch policy."""
    selected_env = os.environ if env is None else env
    override = selected_env.get(POLICY_ENV)
    if override:
        return load_policy(override)
    return default_policy()


def _commercial_gate_utc(now: datetime) -> datetime:
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


class CommercialGate:
    """One admission boundary per execution entry point."""

    def __init__(
        self,
        *,
        policy: Policy | None = None,
        ledger: UsageLedger | None = None,
        home: str | Path | None = None,
        mode: str | None = None,
    ):
        self.policy = policy if policy is not None else load_configured_policy()
        self.mode = commercial_mode() if mode is None else mode
        self.ledger = ledger if ledger is not None else UsageLedger(home)
        self.home = Path(home) if home is not None else default_home()

    def _rerun_view(
        self,
        *,
        subject: str,
        rerun_of: str | None,
        binding: dict[str, Any],
        now: datetime,
        state,
    ) -> RerunView:
        if rerun_of is None:
            return RerunView(requested=False, eligible=False)
        original = state.find_original(subject, rerun_of)
        if original is None:
            return RerunView(
                requested=True, eligible=False, reason="original workflow not found"
            )
        if original.closed_at is None:
            return RerunView(
                requested=True,
                eligible=False,
                reason="original workflow has no terminal result",
            )
        window = timedelta(days=self.policy.repair_rerun_window_days)
        closed = _commercial_gate_utc(datetime.fromisoformat(original.closed_at))
        if _commercial_gate_utc(now) > closed + window:
            return RerunView(
                requested=True, eligible=False, reason="repair window expired"
            )
        for field in RERUN_BINDING_FIELDS:
            if binding.get(field) != original.binding.get(field):
                return RerunView(
                    requested=True,
                    eligible=False,
                    reason=f"{field} differs from the original change",
                )
        used = state.reruns_used(subject, rerun_of)
        if used >= self.policy.repair_reruns_per_workflow:
            return RerunView(
                requested=True,
                eligible=False,
                reason="included repair reruns already used",
            )
        return RerunView(requested=True, eligible=True)

    def _try_auto_refresh_entitlement(self) -> bool:
        """Best-effort renewal refresh when a saved activation binding exists."""
        if os.environ.get("FACTORY_COMMERCIAL_OFFLINE") == "1":
            return False
        flag = os.environ.get("FACTORY_COMMERCIAL_AUTO_REFRESH", "1").strip().lower()
        if flag in {"0", "false", "off", "no"}:
            return False
        if load_activation_binding(self.home) is None:
            return False
        try:
            refresh_entitlement_from_service(home=self.home, timeout=3.0)
            return True
        except Exception:  # noqa: BLE001 - offline/network errors never crash gated runs
            return False

    def _expired_entitlement_message(self, expired_not_after: str) -> str:
        if load_activation_binding(self.home) is not None:
            return (
                "ENTITLEMENT_EXPIRED: the imported offline entitlement ended "
                f"{expired_not_after}; auto-refresh did not retrieve a newer "
                "period yet. Renew or sync your offline copy with: "
                "`factory commercial refresh`."
            )
        return (
            "ENTITLEMENT_EXPIRED: the imported offline entitlement ended "
            f"{expired_not_after}; renewals are re-issued by the entitlement "
            "service on each Stripe period. Refresh the offline copy with: "
            "`factory commercial activate --service-url <url> --license-key <key>` "
            "(the activation endpoint returns the current period entitlement)."
        )

    @staticmethod
    def _resolve_presented_entitlement(
        *,
        subject: str,
        version: str,
        presented_envelope: dict[str, Any],
        presented_trust_root: dict[str, Any] | None,
        effective_now: datetime,
    ) -> tuple[bool | Literal["solo"], str | None]:
        try:
            if presented_trust_root is None:
                raise CommercialEntitlementError(
                    "E_TRUST_ROOT_REQUIRED",
                    "a presented entitlement needs its commercial trust root",
                )
            require_commercial_issuer(presented_trust_root)
            presented = verify_entitlement_envelope(
                presented_envelope, trust_root=presented_trust_root
            )
            valid = presented.product in (PRODUCT, SOLO_PRODUCT) and presented.covers(
                subject=subject,
                product=presented.product,
                version=version,
                now=effective_now,
            )
            reason = (
                None
                if valid
                else "entitlement does not cover this subject, product, version or date"
            )
            return (
                "solo" if valid and presented.product == SOLO_PRODUCT else valid
            ), reason
        except CommercialEntitlementError as exc:
            return False, f"{exc.code}: {exc.message}"

    def _resolve_imported_entitlement(
        self,
        *,
        subject: str,
        version: str,
        effective_now: datetime,
        refresh: bool = True,
    ) -> tuple[bool | Literal["solo"], str | None]:
        def resolve(entries):
            for product in (PRODUCT, SOLO_PRODUCT):
                if covering_entitlement(
                    entries,
                    subject=subject,
                    product=product,
                    version=version,
                    now=effective_now,
                ):
                    return True if product == PRODUCT else "solo"
            return False

        entitlements = load_entitlements(self.home)
        tier = resolve(entitlements)
        if tier:
            return tier, None
        try:
            expired = expired_entitlement_for(
                entitlements, subject=subject, product=PRODUCT, version=version
            ) or expired_entitlement_for(
                entitlements, subject=subject, product=SOLO_PRODUCT, version=version
            )
        except CommercialEntitlementError:
            expired = None
        if expired is None:
            return False, None
        if refresh and self._try_auto_refresh_entitlement():
            tier = resolve(load_entitlements(self.home))
            if tier:
                return tier, None
        return False, self._expired_entitlement_message(expired.not_after.isoformat())

    def _entitlement_status(
        self,
        *,
        subject: str,
        version: str,
        presented_envelope: dict[str, Any] | None,
        presented_trust_root: dict[str, Any] | None,
        state,
        now: datetime,
    ) -> tuple[bool | Literal["solo"], str | None]:
        """Resolve offline entitlement coverage without changing admission state."""
        effective_now = state.effective_now(now)
        if presented_envelope is not None:
            return self._resolve_presented_entitlement(
                subject=subject,
                version=version,
                presented_envelope=presented_envelope,
                presented_trust_root=presented_trust_root,
                effective_now=effective_now,
            )
        return self._resolve_imported_entitlement(
            subject=subject, version=version, effective_now=effective_now
        )

    def _upgrade_required_reason(
        self,
        *,
        subject: str,
        version: str,
        limit: int,
        used: int,
        effective_now: datetime,
    ) -> str:
        reason = (
            f"monthly allowance of {limit} workflows used ({used}/{limit}); "
            f"resets {allowance_reset(period_for(effective_now))}; no overage charges apply"
        )
        mismatched = mismatched_entitlement_for(
            load_entitlements(self.home),
            subject=subject,
            product=PRODUCT,
            version=version,
            now=effective_now,
        )
        if mismatched is None:
            return reason
        return (
            f"{reason} (note: active entitlement imported for '{mismatched.subject}', "
            f"current subject is '{subject}'; set FACTORY_COMMERCIAL_SUBJECT="
            f"{mismatched.subject} if this is your seat)"
        )

    def admit(
        self,
        *,
        subject: str,
        workflow_id: str,
        idempotency_key: str,
        binding: dict[str, Any] | None = None,
        rerun_of: str | None = None,
        version: str = "0.0.0",
        presented_envelope: dict[str, Any] | None = None,
        presented_trust_root: dict[str, Any] | None = None,
        now: datetime,
    ) -> Admission:
        """Decide and (in enforce mode) atomically reserve one workflow start."""
        if not subject:
            raise CommercialAdmissionError(
                "E_COMMERCIAL_SUBJECT", "a human seat subject is required"
            )
        if self.mode == "off":
            return Admission(
                Decision(
                    DISABLED,
                    period_for(now),
                    None,
                    0,
                    None,
                    "commercial gate is disabled",
                    False,
                ),
                mode="off",
            )
        binding = binding or {}
        now = _commercial_gate_utc(now)
        state = self.ledger.load(now)
        period = period_for(state.effective_now(now))
        used = state.used(subject, period)

        entitlement_valid, entitlement_invalid_reason = self._entitlement_status(
            subject=subject,
            version=version,
            presented_envelope=presented_envelope,
            presented_trust_root=presented_trust_root,
            state=state,
            now=now,
        )

        rerun = self._rerun_view(
            subject=subject,
            rerun_of=rerun_of,
            binding=binding,
            now=state.effective_now(now),
            state=state,
        )
        decision = decide(
            self.policy,
            now=state.effective_now(now),
            used=used,
            entitlement_valid=entitlement_valid,
            entitlement_invalid_reason=entitlement_invalid_reason,
            rerun=rerun,
        )

        if self.mode == "shadow":
            return Admission(decision, mode="shadow", shadow=True)

        # enforce
        if decision.outcome == ENTITLEMENT_INVALID:
            raise CommercialAdmissionError(
                "E_COMMERCIAL_ENTITLEMENT_INVALID", decision.reason, decision
            )
        if decision.outcome in {PRELAUNCH_FREE, DISABLED}:
            return Admission(decision, mode="enforce")
        if decision.outcome == ALLOW_INCLUDED_RERUN:
            reservation = self.ledger.try_reserve(
                subject=subject,
                period=period,
                workflow_id=workflow_id,
                idempotency_key=idempotency_key,
                binding=binding,
                rerun_of=rerun_of,
                limit=None,
                now=now,
            )
            return Admission(decision, reservation=reservation, mode="enforce")
        # ALLOW or UPGRADE_REQUIRED: the ledger re-checks the limit atomically.
        limit = self.policy.monthly_limit(entitlement_valid)
        reservation = self.ledger.try_reserve(
            subject=subject,
            period=period,
            workflow_id=workflow_id,
            idempotency_key=idempotency_key,
            binding=binding,
            rerun_of=None,
            limit=limit,
            now=now,
        )
        if reservation is None:
            reason = self._upgrade_required_reason(
                subject=subject,
                version=version,
                limit=limit,
                used=max(used, limit),
                effective_now=state.effective_now(now),
            )
            refused = Decision(
                UPGRADE_REQUIRED,
                period,
                limit,
                max(used, limit),
                0,
                reason,
                False,
            )
            raise CommercialAdmissionError(
                "E_COMMERCIAL_UPGRADE_REQUIRED", refused.reason, refused
            )
        if decision.outcome != ALLOW:
            # The atomic ledger recheck won the race against a stale pre-check.
            decision = Decision(
                ALLOW,
                period,
                limit,
                decision.used,
                None,
                "within monthly allowance",
                True,
            )
        return Admission(decision, reservation=reservation, mode="enforce")

    def settle(self, admission: Admission, *, outcome: str, now: datetime) -> None:
        """Settle one admitted workflow at its terminal result.

        completed counts against the allowance; tool_error and rejected release
        the reservation. Never call this mid-run.
        """
        if admission.reservation is None:
            return
        try:
            self.ledger.settle(
                admission.reservation.reservation_id, outcome=outcome, now=now
            )
        except CommercialUsageError:
            # Settlement must never crash the workflow it meters.
            pass


SCAN_LEDGER_SUBDIR = "scans"


def scan_policy(policy: Policy | None = None) -> Policy:
    """The scan policy: bundled policy with scan allowances in place.

    The scan limits are policy fields (``free_monthly_scans`` /
    ``paid_monthly_scans``), read from the same policy document as the
    workflow limits (the bundled policy, or ``FACTORY_COMMERCIAL_POLICY``
    when set). The derived policy reuses the workflow allowance
    slots because the gate and ledger are single-unit counters; the scan
    ledger is separate, so the two units never mix.
    """
    base = policy if policy is not None else load_configured_policy()
    return replace(
        base,
        free_monthly_workflows=base.free_monthly_scans,
        paid_monthly_workflows=base.paid_monthly_scans,
        solo_monthly_workflows=base.solo_monthly_scans,
        repair_reruns_per_workflow=0,
    )


def scan_home(home: str | Path | None = None) -> Path:
    """The scan ledger home (a subdir of the commercial home)."""
    base = Path(home) if home is not None else default_home()
    return base / SCAN_LEDGER_SUBDIR


def _scan_gate(*, mode: str) -> CommercialGate:
    return CommercialGate(
        policy=scan_policy(),
        ledger=UsageLedger(scan_home()),
        home=default_home(),
        mode=mode,
    )


def commercial_status(*, now: datetime, version: str) -> dict:
    """Show only current-subject seat and counters; never refresh or reserve."""
    policy = load_configured_policy()
    subject = resolve_commercial_subject()
    gate = CommercialGate(policy=policy)
    mode = effective_commercial_mode(now=now, policy=policy)
    view = {"mode": mode, "usage": {}}
    for lane, ledger, limits in (
        ("workflows", gate.ledger, policy),
        ("scans", UsageLedger(scan_home()), scan_policy(policy)),
    ):
        state = ledger.snapshot(now)
        moment = state.effective_now(now)
        tier, invalid = gate._resolve_imported_entitlement(
            subject=subject, version=version, effective_now=moment, refresh=False
        )
        period = period_for(moment)
        used = state.used(subject, period)
        decision = decide(
            limits,
            now=moment,
            used=used,
            entitlement_valid=tier,
            entitlement_invalid_reason=invalid,
        )
        view["usage"][lane] = {
            "used": used,
            "limit": None if mode == "off" else decision.limit,
            "remaining": None if mode == "off" else decision.remaining,
            "reset_at": allowance_reset(period),
            "outcome": DISABLED if mode == "off" else decision.outcome,
        }
        if lane == "workflows":
            view["seat"] = (
                "expired"
                if invalid
                else ("solo" if tier == "solo" else "full_suite" if tier else "basic")
            )
    return view


def _scan_message(reason: str) -> str:
    """Render a workflow-worded refusal reason for a scan refusal."""
    return reason.replace("workflows", "full security scans").replace(
        "workflow", "full security scan"
    )


def scan_workflow_id(*, root: Path, staged: bool, deep: bool, period: str) -> str:
    """Stable ledger grouping for one workspace scan shape and billing period."""
    raw = f"{period}|{root}|staged={staged}|deep={deep}".encode("utf-8")
    return f"scan:{hashlib.sha256(raw).hexdigest()[:16]}"


def admit_scan(
    *,
    subject: str,
    root: Path,
    staged: bool,
    deep: bool,
    version: str,
    now: datetime | None = None,
) -> Any | None:
    """Admit one full security scan, or return None when metering is off.

    Returns the admission (with a reservation in enforce mode) or None when
    the commercial gate is disabled or scanning staged blobs. Raises ``CommercialAdmissionError`` on
    ``UPGRADE_REQUIRED`` / ``ENTITLEMENT_INVALID``; the refusal message is
    worded for scans. Callers refuse the start before any analysis runs.
    """

    if staged:
        return None
    moment = now if now is not None else datetime.now(timezone.utc)
    mode = effective_commercial_mode(now=moment)
    if mode == "off":
        return None
    period = period_for(moment)
    gate = _scan_gate(mode=mode)
    try:
        admission = gate.admit(
            subject=subject,
            workflow_id=scan_workflow_id(
                root=root, staged=staged, deep=deep, period=period
            ),
            idempotency_key=uuid4().hex,
            binding={
                "scan_root": str(root),
                "staged": staged,
                "deep": deep,
            },
            version=version,
            now=moment,
        )
        admission.settlement_gate = gate
        return admission
    except CommercialAdmissionError as exc:
        decision = exc.decision
        if decision is not None:
            decision = replace(decision, reason=_scan_message(decision.reason))
        raise CommercialAdmissionError(
            exc.code, _scan_message(exc.message), decision
        ) from exc


def settle_scan(admission: Any | None, *, outcome: str) -> None:
    """Settle a scan admission at its terminal result; never raises.

    ``completed`` counts against the allowance; ``tool_error`` and
    ``rejected`` release the reservation. Never call this mid-scan.
    """
    if admission is None:
        return
    try:
        gate = getattr(admission, "settlement_gate", None)
        if gate is None:
            gate = _scan_gate(mode="enforce")
        gate.settle(admission, outcome=outcome, now=datetime.now(timezone.utc))
    except Exception:  # noqa: BLE001 - settlement must never crash the scan
        import logging

        logging.getLogger(__name__).warning(
            "commercial settlement failed for outcome %s; reservation may "
            "expire with the period (investigate ledger health)",
            outcome,
            exc_info=True,
        )


def _founding_body(policy, claimed, identifier):
    try:
        expiry = claimed.replace(year=claimed.year + 1)
    except ValueError:  # February 29
        expiry = claimed.replace(year=claimed.year + 1, day=28)
    body = {
        "schema": "factory.founding-seat.v1",
        "seat_id": identifier,
        "claimed_at": claimed.isoformat(),
        "claim_deadline": policy.prelaunch_free_until.isoformat(),
        "expires_at": expiry.isoformat(),
        "policy_revision": commercial_policy_revision(DEFAULT_POLICY),
        "authority": "none",
    }
    body["claim_sha256"] = hashlib.sha256(canonical_json(body)).hexdigest()
    return body


def _publish_founding(path, body):
    # Publish a complete record only if no other writer won the same path.
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        source = Path(directory) / "record.json"
        source.write_bytes(canonical_json(body))
        try:
            publish = os.rename if os.name == "nt" else os.link
            publish(source, path)
        except FileExistsError:
            return False
    return True


def _read_founding(path, policy, moment):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular registration file")
    with path.open("rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError("Oversized registration")
    record = json.loads(raw)
    identifier = record["seat_id"]
    claimed = datetime.fromisoformat(record["claimed_at"])
    if (
        not isinstance(identifier, str)
        or len(identifier) != 36
        or not identifier.startswith("fnd-")
    ):
        raise ValueError("Invalid registration identifier")
    if bytes.fromhex(identifier[4:]).hex() != identifier[4:]:
        raise ValueError("Invalid registration identifier")
    if (
        claimed.tzinfo != timezone.utc
        or claimed > moment
        or claimed.date() >= policy.prelaunch_free_until
    ):
        raise ValueError("Invalid registration date")
    expected = _founding_body(policy, claimed, identifier)
    if canonical_json(expected) != raw:
        raise ValueError("Changed or incompatible registration")
    return expected


def _founding_result(command, path, moment):
    policy = parse_policy(DEFAULT_POLICY)
    created = False
    if command == "claim" and moment.date() < policy.prelaunch_free_until:
        created = _publish_founding(
            path, _founding_body(policy, moment, "fnd-" + secrets.token_hex(16))
        )
    try:
        path.lstat()
    except FileNotFoundError:
        return ("CLOSED" if command == "claim" else "MISSING"), None
    record = _read_founding(path, policy, moment)
    if moment >= datetime.fromisoformat(record["expires_at"]):
        return "EXPIRED", record
    return ("RECORDED" if created else "CURRENT"), record


def founding_record(command, filename, now):
    """Inspect local registration only. No commercial gate consumes this file."""
    try:
        override = filename or os.environ.get("FACTORY_FOUNDING_SEAT")
        path = (
            Path(override).expanduser()
            if override
            else Path.home() / ".factoryline" / "founding-seat.json"
        )
        state, record = _founding_result(command, path, _commercial_gate_utc(now))
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        OverflowError,
        RecursionError,
        RuntimeError,
    ):
        state, record = "INVALID", None
    ok = state in ("RECORDED", "CURRENT") or (
        command == "status" and state in ("EXPIRED", "MISSING")
    )
    detail = f" Expires {record['expires_at']}." if record else ""
    message = f"Local founding registration {state}.{detail} No paid access granted."
    return {
        "state": state,
        "receipt": record,
        "authority": "none",
        "message": message,
    }, 0 if ok else 2
