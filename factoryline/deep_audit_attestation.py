"""Offline signer, binding, and freshness checks for deep-audit evidence."""

from __future__ import annotations

from . import deep_audit_io as audit_io
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import math
from pathlib import Path
from typing import Any

from .deep_audit import _read_receipt
from .deep_audit_contract import (
    verify_local_tool_manifest as verify_local_tool_manifest,
)
from .deep_audit_io import (
    local_file,
    read_bounded,
    digest,
    strict_json,
    LIMIT,
    read_run_json,
    run_directory,
    inventory_candidate,
)
import base64
from .enterprise_receipts import EnterpriseReceiptError, verify_signed_document
from .runtime_audit_common import (
    RuntimeAuditError,
    canonical_bytes,
    sha256_bytes,
    require_bool,
    require_digest,
    require_int,
    require_str,
)
from . import PrefixedCodedError
from .deep_audit import apply_retained_native_completion
from .deep_audit_contract import _semgrep_inventory_ids
from .deep_audit_sarif import (
    _local_absolute_path,
    _local_execution_context,
    _osv_challenge_rows,
    _semgrep_challenge_command,
    _osv_source_accounting,
    _osv_lookup_binding_gaps,
    _challenge_execution_gap,
    _challenge_gap,
    _local_semgrep_report,
    _local_source_path,
)
from .runtime_audit_common import _validate_runner_facts
from pathlib import PurePosixPath
import io
import json
import re
import zipfile
import zlib

SCHEMA = "factory.deep-audit-attestation.v1"
PAYLOAD_TYPE = "application/vnd.factory.deep-audit-attestation.v1+json"
RESULT_SCHEMA = "factory.deep-audit-attestation-verification.v1"
DEFAULT_MAX_AGE_SECONDS = 3600
MAX_VALIDITY_SECONDS = 86400
_KEYLESS_TRUST = "factory.deep-audit-sigstore-trust.v1"
_KEYLESS_ENVELOPE = "factory.deep-audit-sigstore-envelope.v1"
_GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
_EXECUTION_ROLES = {
    "implementer": "implementer_id",
    "reviewer": "reviewer_identity",
    "coordinator": "coordinator_identity",
}


def _execution_bytes(path: Path) -> bytes:
    path = Path(path)
    source = local_file(path.parent, path.name)
    with source.open("rb") as stream:
        raw = read_bounded(stream, LIMIT)
    if len(raw) > LIMIT:
        raise RuntimeAuditError(
            "E_REVIEW_SIZE", "review document exceeds the byte bound"
        )
    return raw


def _execution_document(
    path: Path,
    trust_root: Path,
    trust_pin: str,
    identity: str,
    keyid: str,
    schema: str,
    *,
    return_envelope_sha256: bool = False,
) -> dict | tuple[dict, str]:
    raw, trust = _execution_bytes(path), _execution_bytes(trust_root)
    if sha256_bytes(trust) != trust_pin:
        raise RuntimeAuditError("E_TRUST_ROOT_PIN", "trust root changed")
    envelope, trust_value = strict_json(raw), strict_json(trust)
    if trust_value.get("schema") == _KEYLESS_TRUST:
        parsed = _keyless_execution_payload(
            envelope, trust_value, identity, keyid, schema
        )
    else:
        parsed = _dsse_execution_payload(
            path, trust_root, envelope, trust_value, identity, keyid, schema
        )
    if _execution_bytes(path) != raw or _execution_bytes(trust_root) != trust:
        raise RuntimeAuditError(
            "E_REVIEW_DRIFT", "signed inputs changed during verification"
        )
    _execution_freshness(parsed)
    if return_envelope_sha256:
        return parsed, digest(
            {key: value for key, value in envelope.items() if key != "sha256"}
        )
    return parsed


def _dsse_execution_payload(
    path, trust_root, envelope, trust_value, identity, keyid, schema
):
    try:
        encoded = envelope["payload"]
        parsed = strict_json(
            base64.b64decode(
                encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True
            )
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeAuditError("E_REVIEW_PAYLOAD", "invalid signed payload") from exc
    verified = verify_signed_document(
        path,
        payload_type=f"application/vnd.{schema}+json",
        schema=schema,
        trust_root_path=trust_root,
    )
    _execution_signer(verified["signature"], trust_value, identity, keyid)
    if verified["payload"] != parsed:
        raise RuntimeAuditError(
            "E_REVIEW_DRIFT", "signed payload changed during verification"
        )
    return parsed


def _keyless_roles(trust):
    roles = trust.get("roles")
    if (
        set(trust) != {"schema", "roles"}
        or not isinstance(roles, dict)
        or roles.keys() != _EXECUTION_ROLES.keys()
    ):
        raise RuntimeAuditError(
            "E_REVIEW_TRUST", "exactly three keyless roles are required"
        )
    workflow_paths = set()
    for row in roles.values():
        if not isinstance(row, dict) or set(row) != {
            "keyid",
            "identity",
            "workflow_digest",
        }:
            raise RuntimeAuditError(
                "E_REVIEW_TRUST", "keyless roles require exact workload pins"
            )
        require_str(row["keyid"], "keyless workload id", maximum=256)
        identity = require_str(row["identity"], "certificate identity", maximum=512)
        workflow, separator, ref = identity.rpartition("@")
        if not (
            workflow.startswith("https://github.com/")
            and "/.github/workflows/" in workflow
            and separator
            and ref.startswith(("refs/heads/", "refs/tags/"))
        ):
            raise RuntimeAuditError(
                "E_REVIEW_IDENTITY", "GitHub workflow identity is required"
            )
        workflow_paths.add(workflow.casefold())
        sha = row["workflow_digest"]
        if (
            not isinstance(sha, str)
            or len(sha) != 40
            or set(sha) - set("0123456789abcdef")
        ):
            raise RuntimeAuditError(
                "E_REVIEW_TRUST", "exact workflow commit SHA is required"
            )
    if len(workflow_paths) != len(_EXECUTION_ROLES) or len(
        {row["keyid"] for row in roles.values()}
    ) != len(_EXECUTION_ROLES):
        raise RuntimeAuditError(
            "E_REVIEW_IDENTITY", "keyless roles require distinct workflow paths and ids"
        )
    return roles


def _keyless_execution_payload(envelope, trust, identity, keyid, schema):
    fields = set(envelope) - {"sha256"}
    if (
        fields != {"schema", "payload", "bundle"}
        or envelope["schema"] != _KEYLESS_ENVELOPE
    ):
        raise RuntimeAuditError("E_REVIEW_PAYLOAD", "invalid keyless envelope")
    payload = envelope["payload"]
    if (
        not isinstance(payload, dict)
        or payload.get("schema") != schema
        or not isinstance(envelope["bundle"], dict)
    ):
        raise RuntimeAuditError("E_REVIEW_PAYLOAD", "invalid keyless signed document")
    role = next(
        (
            row
            for row in _keyless_roles(trust).values()
            if (row["identity"], row["keyid"]) == (identity, keyid)
        ),
        None,
    )
    if role is None:
        raise RuntimeAuditError(
            "E_REVIEW_IDENTITY", "keyless signer is outside the pinned role"
        )
    _verify_keyless_artifact(canonical_bytes(payload), envelope["bundle"], role)
    return payload


def _verify_keyless_artifact(payload, bundle, role):
    try:
        from sigstore.errors import Error
        from sigstore.models import Bundle
        from sigstore.verify import Verifier, policy
    except ImportError as error:
        raise RuntimeAuditError(
            "E_SIGSTORE_UNAVAILABLE",
            "the Sigstore extra is required for keyless audit trust",
        ) from error
    pins = policy.AllOf(
        [
            policy.Identity(identity=role["identity"], issuer=_GITHUB_OIDC_ISSUER),
            policy.OIDCBuildSignerURI(role["identity"]),
            policy.OIDCBuildSignerDigest(role["workflow_digest"]),
            policy.OIDCRunnerEnvironment("github-hosted"),
        ]
    )
    try:
        Verifier.production(offline=True).verify_artifact(
            payload, Bundle.from_json(canonical_bytes(bundle)), pins
        )
    except (Error, ValueError, TypeError) as error:
        raise RuntimeAuditError(
            "E_REVIEW_KEYLESS_SIGNATURE", "keyless artifact verification failed"
        ) from error


def _execution_signer(signature, trust_value, identity, keyid):
    if signature["identity"] != identity or signature["keyid"] != keyid:
        raise RuntimeAuditError(
            "E_REVIEW_IDENTITY", "signature is not from the pinned identity and key"
        )
    keys = [item for item in trust_value.get("keys", []) if item.get("keyid") == keyid]
    if len(keys) != 1 or keys[0].get("revoked") or keys[0].get("revoked_at"):
        raise RuntimeAuditError(
            "E_REVIEW_REVOKED", "signer is missing, ambiguous, or revoked"
        )


# The signing runner's clock may be slightly ahead; expiry stays strict.
_ISSUED_CLOCK_SKEW = timedelta(minutes=2)


def _execution_freshness(parsed):
    now = datetime.now(timezone.utc)
    issued, expires = (
        _instant(parsed.get("issued_at"), "issued_at"),
        _instant(parsed.get("expires_at"), "expires_at"),
    )
    if (
        not issued - _ISSUED_CLOCK_SKEW <= now < expires
        or not 0 < (expires - issued).total_seconds() <= 3600
    ):
        raise RuntimeAuditError(
            "E_REVIEW_FRESHNESS",
            "signed execution documents must be current and valid for at most one hour",
        )
    if parsed.get("authority") != "none":
        raise RuntimeAuditError(
            "E_REVIEW_AUTHORITY", "audit evidence cannot grant release authority"
        )


def _execution_keys(plan: dict, trust_root: Path) -> None:
    trust = strict_json(_execution_bytes(trust_root))
    if trust.get("schema") == _KEYLESS_TRUST:
        roles = _keyless_roles(trust)
        if any(
            (roles[role]["identity"], roles[role]["keyid"])
            != (plan[identity], plan[f"{role}_keyid"])
            for role, identity in _EXECUTION_ROLES.items()
        ):
            raise RuntimeAuditError(
                "E_REVIEW_TRUST", "manifest role differs from the keyless trust pin"
            )
        return
    keys = []
    for role, identity in _EXECUTION_ROLES.items():
        found = [
            key
            for key in trust.get("keys", [])
            if key.get("keyid") == plan[f"{role}_keyid"]
            and key.get("identity") == plan[identity]
        ]
        if (
            len(found) != 1
            or found[0].get("revoked")
            or found[0].get("revoked_at")
            or role not in found[0].get("roles", [])
        ):
            raise RuntimeAuditError(
                "E_REVIEW_TRUST",
                "all three role keys must be distinct, active, and explicitly trusted",
            )
        keys.append(found[0].get("public_key"))
    if any(not isinstance(key, str) or not key for key in keys) or len(set(keys)) != 3:
        raise RuntimeAuditError(
            "E_SHARED_REVIEW_KEY", "role aliases cannot reuse the same signing material"
        )


def verify_execution_authorization(
    plan: dict,
    manifest_sha256: str,
    authorization: Path,
    trust_root: Path,
    trust_root_sha256: str,
    *,
    return_envelope_sha256: bool = False,
) -> dict | tuple[dict, str]:
    """Verify the pinned execution contract."""
    if plan["trust_root_sha256"] != trust_root_sha256:
        raise RuntimeAuditError(
            "E_TRUST_ROOT_PIN", "operator trust pin differs from the manifest"
        )
    verified = _execution_document(
        authorization,
        trust_root,
        trust_root_sha256,
        plan["coordinator_identity"],
        plan["coordinator_keyid"],
        "factory.deep-execution-authorization.v1",
        return_envelope_sha256=return_envelope_sha256,
    )
    payload, envelope_sha256 = verified if return_envelope_sha256 else (verified, None)
    _execution_keys(plan, trust_root)
    expected = {
        "manifest_sha256": manifest_sha256,
        "candidate_sha256": plan["candidate_sha256"],
        "manifest_content_sha256": digest(plan),
    }
    if any(payload.get(key) != value for key, value in expected.items()):
        raise RuntimeAuditError(
            "E_EXECUTION_AUTHORIZATION",
            "execution authorization does not bind this manifest and candidate",
        )
    if payload.get("adapter_images") != {
        lane["id"]: lane["image"] for lane in plan["lanes"] if "image" in lane
    }:
        raise RuntimeAuditError(
            "E_ADAPTER_AUTHORIZATION",
            "coordinator must approve every exact adapter image",
        )
    local = {
        lane["id"]: digest(lane["runner_binding"])
        for lane in plan["lanes"]
        if "runner_binding" in lane
    }
    if (local and payload.get("local_runner_bindings") != local) or (
        not local and "local_runner_bindings" in payload
    ):
        raise RuntimeAuditError(
            "E_ADAPTER_AUTHORIZATION", "exact local runner authorization required"
        )
    return (payload, envelope_sha256) if return_envelope_sha256 else payload


def _review_dispositions(review, coordinator, inventory):
    common = {
        "schema",
        "run_id",
        "candidate_sha256",
        "manifest_sha256",
        "evidence_sha256",
        "read_set_sha256",
        "issued_at",
        "expires_at",
        "authority",
        "provider",
        "model",
        "invocation_id",
        "specialty",
        "prompt_sha256",
        "response_sha256",
    }
    if set(review) != common | {"decision", "findings", "coverage_gaps"}:
        raise RuntimeAuditError(
            "E_SPECIALTY_SCHEMA",
            "review must include exact findings and coverage dispositions",
        )
    if set(coordinator) != common | {"review_payload_sha256", "read_only"}:
        raise RuntimeAuditError("E_INVOCATION_SCHEMA", "unexpected invocation fields")
    if review["decision"] not in {"ACCEPT", "FINDINGS", "INCOMPLETE"}:
        raise RuntimeAuditError("E_SPECIALTY_SCHEMA", "unknown review decision")
    if not isinstance(review["findings"], list) or len(review["findings"]) > 4096:
        raise RuntimeAuditError(
            "E_SPECIALTY_SCHEMA", "review findings must be a bounded list"
        )
    if (
        not isinstance(review["coverage_gaps"], list)
        or len(review["coverage_gaps"]) > 4096
    ):
        raise RuntimeAuditError(
            "E_SPECIALTY_SCHEMA", "review coverage gaps must be a bounded list"
        )
    for gap in review["coverage_gaps"]:
        require_str(gap, "coverage_gap", maximum=2048)
    for finding in review["findings"]:
        _review_finding(finding, inventory)


def _review_finding(finding, inventory):
    if not isinstance(finding, dict) or set(finding) != {
        "id",
        "severity",
        "path",
        "evidence",
        "remediation",
    }:
        raise RuntimeAuditError("E_SPECIALTY_FINDING", "invalid specialty finding")
    for field in ("id", "evidence", "remediation"):
        require_str(finding[field], field, maximum=2048)
    if finding["path"] not in {item["path"] for item in inventory["files"]} or finding[
        "severity"
    ] not in {"critical", "high", "medium", "low"}:
        raise RuntimeAuditError(
            "E_SPECIALTY_FINDING", "unbound specialty finding or severity"
        )


def _review_provenance(review, coordinator, binding):
    for payload in (review, coordinator):
        if any(payload.get(key) != value for key, value in binding.items()):
            raise RuntimeAuditError(
                "E_REVIEW_BINDING",
                "review belongs to different inputs or run; replay rejected",
            )
        for key in ("provider", "model", "invocation_id", "specialty"):
            require_str(payload.get(key), key)
        for key in ("prompt_sha256", "response_sha256"):
            require_digest(payload.get(key), key)
    for key in (
        "provider",
        "model",
        "invocation_id",
        "specialty",
        "prompt_sha256",
        "response_sha256",
    ):
        if review[key] != coordinator[key]:
            raise RuntimeAuditError(
                "E_REVIEW_INVOCATION", "review and independent invocation record differ"
            )
    if (
        coordinator.get("review_payload_sha256") != digest(review)
        or coordinator.get("read_only") is not True
    ):
        raise RuntimeAuditError(
            "E_REVIEW_PROVENANCE",
            "trusted coordinator must bind a read-only specialty worker response",
        )


def _review_native_lanes(plan, evidence, inventory, run_id, directory):
    from .deep_audit_sarif import matches_recorded_findings, normalize_execution_bundle

    lanes = {lane["id"]: lane for lane in plan["lanes"]}
    if (
        len(evidence["lanes"]) != len(lanes)
        or {lane["lane_id"] for lane in evidence["lanes"]} != lanes.keys()
    ):
        raise RuntimeAuditError("E_REVIEW_LANES", "required lanes are missing")
    for observation in evidence["lanes"]:
        lane = lanes[observation["lane_id"]]
        bundle = read_run_json(directory, f"bundle-{lane['id']}.json")
        normalized = normalize_execution_bundle(
            bundle, lane, inventory, run_id, plan["obligations"]
        )
        if digest(bundle) != observation["bundle_sha256"]:
            raise RuntimeAuditError("E_REVIEW_BUNDLE", "native evidence changed")
        apply_retained_native_completion(
            normalized,
            observation,
            lane,
            bundle,
            inventory,
            plan["obligations"],
            run_id,
        )
        if normalized["state"] != "OBSERVED" or not matches_recorded_findings(
            normalized["findings"], observation["findings"]
        ):
            raise RuntimeAuditError(
                "E_REVIEW_NORMALIZATION",
                "native evidence is incomplete or normalized findings changed",
            )
        facts = observation.get("execution", {})
        if (
            facts.get("exit_code") != 0
            or facts.get("cleanup_confirmed") is not True
            or any(
                facts.get(key) is not False
                for key in (
                    "timed_out",
                    "output_limit_exceeded",
                    "launch_error",
                    "cancelled",
                )
            )
        ):
            raise RuntimeAuditError(
                "E_REVIEW_EXECUTION",
                "execution facts do not establish successful bounded completion",
            )


def _review_candidate(
    root, plan, evidence, inventory, trust_root, trust_root_sha256, directory
):
    if (
        plan["trust_root_sha256"] != trust_root_sha256
        or digest(plan) != evidence["manifest_content_sha256"]
    ):
        raise RuntimeAuditError(
            "E_REVIEW_PLAN", "manifest or operator trust binding changed"
        )
    _execution_keys(plan, trust_root)
    from .deep_audit import _scope_gaps

    _authorized, authorization_sha256 = verify_execution_authorization(
        plan,
        evidence["manifest_sha256"],
        directory / "authorization.json",
        trust_root,
        trust_root_sha256,
        return_envelope_sha256=True,
    )
    persisted_authorization = read_run_json(directory, "authorization.json")
    if digest(persisted_authorization) != authorization_sha256:
        raise RuntimeAuditError(
            "E_REVIEW_AUTHORIZATION",
            "persisted authorization envelope differs from the verified envelope",
        )
    if authorization_sha256 != evidence["authorization_sha256"]:
        raise RuntimeAuditError(
            "E_REVIEW_AUTHORIZATION",
            "execution authorization differs from the reviewed run",
        )
    if _scope_gaps(plan, inventory):
        raise RuntimeAuditError(
            "E_REVIEW_COVERAGE", "source obligations are incomplete"
        )
    current = inventory_candidate(root)
    if current["candidate_sha256"] != evidence["candidate_sha256"] or current["gaps"]:
        raise RuntimeAuditError(
            "E_REVIEW_CANDIDATE",
            "current worktree differs from the complete reviewed candidate",
        )
    if (
        inventory["candidate_sha256"] != evidence["candidate_sha256"]
        or inventory["gaps"]
    ):
        raise RuntimeAuditError(
            "E_REVIEW_INVENTORY", "stored inventory is incomplete or different"
        )


def _review_actions(directory, evidence, run_id):
    """Reconcile the signed worker record with each action and its terminal event."""
    from .deep_audit import _status_action_coverage, _verified_event_chain

    if (
        evidence.get("run_id") != run_id
        or evidence.get("schema") != "factory.deep-run.v1"
    ):
        raise RuntimeAuditError("E_RUN_INTEGRITY", "review run identity mismatch")
    events = _verified_event_chain(directory, evidence)
    # Status projection can downgrade completion. Never mutate the signed input.
    checked = evidence.copy()
    coverage = _status_action_coverage(directory, checked, events)
    return (
        checked["analysis_complete"] is True
        and evidence.get("gaps") == []
        and coverage["state"] == "VERIFIED"
        and digest(coverage) == digest(evidence.get("action_coverage"))
    )


def verify_execution_review(
    root: Path,
    run_id: str,
    attestation: Path,
    invocation: Path,
    trust_root: Path,
    trust_root_sha256: str,
) -> dict:
    """Verify separate review and coordinator signatures."""
    directory = run_directory(root, run_id)
    evidence = read_run_json(directory, "evidence.json")
    plan = read_run_json(directory, "manifest.json")
    inventory = read_run_json(directory, "inventory.json")
    _review_candidate(
        root, plan, evidence, inventory, trust_root, trust_root_sha256, directory
    )
    _review_native_lanes(plan, evidence, inventory, run_id, directory)
    review = _execution_document(
        attestation,
        trust_root,
        trust_root_sha256,
        plan["reviewer_identity"],
        plan["reviewer_keyid"],
        "factory.deep-specialty-review.v1",
    )
    coordinator = _execution_document(
        invocation,
        trust_root,
        trust_root_sha256,
        plan["coordinator_identity"],
        plan["coordinator_keyid"],
        "factory.deep-review-invocation.v1",
    )
    _review_dispositions(review, coordinator, inventory)
    binding = {
        "run_id": run_id,
        "candidate_sha256": evidence["candidate_sha256"],
        "manifest_sha256": evidence["manifest_sha256"],
        "evidence_sha256": digest(evidence),
        "read_set_sha256": digest(inventory["files"]),
    }
    _review_provenance(review, coordinator, binding)
    complete = (
        _review_actions(directory, evidence, run_id) and not review["coverage_gaps"]
    )
    lead_lanes = {
        lane["id"] for lane in plan["lanes"] if lane["mode"] == "sink-coverage"
    }
    findings = [
        finding
        for lane in evidence["lanes"]
        if lane["lane_id"] not in lead_lanes
        for finding in lane["findings"]
    ]
    review_leads = rank_review_leads(evidence, lead_lanes)
    blocked = any(
        finding["severity"] in {"critical", "high"}
        for finding in findings + review["findings"]
    )
    decision = (
        "BLOCKED"
        if blocked
        else "READY_FOR_HUMAN_REVIEW"
        if complete and review["decision"] == "ACCEPT"
        else "INCOMPLETE"
    )
    return {
        "schema": "factory.deep-reviewed-run.v1",
        **binding,
        "state": decision,
        "specialty_ai_review": "COORDINATOR_ATTESTED",
        "review_sha256": digest(review),
        "invocation_sha256": digest(coordinator),
        "findings": findings,
        **({"review_leads": review_leads} if lead_lanes else {}),
        "reviewer_findings": review["findings"],
        "reviewer_coverage_gaps": review["coverage_gaps"],
        "provenance_limit": "Coordinator-attested invocation; no independent model-provider signature is claimed.",
        "authority": "none",
        "release_approval": False,
    }


class DeepAuditAttestationError(PrefixedCodedError):
    """Stable, review-safe error for an invalid external deep-audit attestation."""


def _fail(code: str, message: str) -> None:
    raise DeepAuditAttestationError(code, message)


def _relative(root: Path, value: Path | str, field: str) -> str:
    try:
        candidate = Path(value)
    except (TypeError, ValueError) as exc:
        _fail("E_DEEP_ATTESTATION_PATH", f"{field} must be a workspace path")
        raise AssertionError from exc
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        relative = candidate.relative_to(root)
    except ValueError:
        _fail("E_DEEP_ATTESTATION_PATH", f"{field} must be inside the workspace")
    return relative.as_posix()


def _file(root: Path, value: Path | str, field: str) -> Path:
    relative = _relative(root, value, field)
    try:
        return local_file(root, relative)
    except (RuntimeAuditError, OSError) as exc:
        _fail("E_DEEP_ATTESTATION_PATH", f"{field} is not a regular workspace file")
        raise AssertionError from exc


def _digest(value: object, field: str) -> str:
    try:
        return require_digest(value, field)
    except RuntimeAuditError as exc:
        _fail(
            "E_DEEP_ATTESTATION_BINDING", f"{field} is not a lowercase SHA-256 digest"
        )
        raise AssertionError from exc


def _text(value: object, field: str, maximum: int = 256) -> str:
    try:
        return require_str(value, field, maximum=maximum)
    except RuntimeAuditError as exc:
        _fail("E_DEEP_ATTESTATION_SCHEMA", f"{field} is invalid")
        raise AssertionError from exc


def _exact(value: object, required: set[str], field: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != required:
        _fail("E_DEEP_ATTESTATION_SCHEMA", f"{field} has missing or unknown fields")
    return value


def _instant(value: object, field: str) -> datetime:
    text = _text(value, field, 40)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        _fail("E_DEEP_ATTESTATION_FRESHNESS", f"{field} is not an ISO-8601 instant")
        raise AssertionError from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        _fail("E_DEEP_ATTESTATION_FRESHNESS", f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _verified_document(path: Path, trust_root: Path) -> dict[str, Any]:
    try:
        return verify_signed_document(
            path, payload_type=PAYLOAD_TYPE, schema=SCHEMA, trust_root_path=trust_root
        )
    except EnterpriseReceiptError as exc:
        _fail(
            "E_DEEP_ATTESTATION_SIGNATURE",
            f"offline DSSE verification failed ({exc.code})",
        )
        raise AssertionError from exc


def _validate_payload(
    payload: dict[str, Any], receipt: dict[str, Any], claimed_receipt: str
) -> tuple[dict, dict, datetime, datetime]:
    _validate_payload_header(payload, receipt, claimed_receipt)
    verifier = _validate_verifier(payload["verifier"], receipt)
    observations = _validate_observations(payload["observations"], receipt)
    return (
        verifier,
        observations,
        _instant(payload["issued_at"], "issued_at"),
        _instant(payload["expires_at"], "expires_at"),
    )


def _validate_payload_header(
    payload: dict[str, Any], receipt: dict[str, Any], claimed_receipt: str
) -> None:
    required = {
        "schema",
        "attestation_id",
        "receipt_sha256",
        "plan_sha256",
        "candidate_sha256",
        "ruleset_sha256",
        "canary_set_sha256",
        "issued_at",
        "expires_at",
        "verifier",
        "observations",
        "authority",
    }
    _exact(payload, required, "payload")
    if payload["schema"] != SCHEMA:
        _fail("E_DEEP_ATTESTATION_SCHEMA", "unexpected schema")
    _text(payload["attestation_id"], "attestation_id")
    if payload["authority"] != "none":
        _fail("E_DEEP_ATTESTATION_BINDING", "authority must remain none")
    for field, expected in (
        ("receipt_sha256", claimed_receipt),
        ("plan_sha256", receipt["plan_sha256"]),
        ("candidate_sha256", receipt["candidate_sha256"]),
        ("ruleset_sha256", receipt["ruleset_sha256"]),
        ("canary_set_sha256", receipt["canary_set_sha256"]),
    ):
        if _digest(payload[field], field) != _digest(expected, f"receipt.{field}"):
            _fail(
                "E_DEEP_ATTESTATION_BINDING", f"{field} differs from the signed receipt"
            )


def _validate_verifier(value: object, receipt: dict[str, Any]) -> dict[str, Any]:
    verifier = _exact(value, {"id", "version", "independent"}, "verifier")
    verifier_id = _text(verifier["id"], "verifier.id")
    _text(verifier["version"], "verifier.version")
    try:
        independent = require_bool(verifier["independent"], "verifier.independent")
    except RuntimeAuditError as exc:
        _fail("E_DEEP_ATTESTATION_INDEPENDENCE", "verifier.independent must be true")
        raise AssertionError from exc
    if not independent or verifier_id in set(receipt["report_hashes"]):
        _fail(
            "E_DEEP_ATTESTATION_INDEPENDENCE",
            "verifier must be independent of every analyzer",
        )
    return verifier


def _validate_observations(value: object, receipt: dict[str, Any]) -> dict[str, Any]:
    observations = _exact(value, {"report_hashes", "canary_hashes"}, "observations")
    for field in ("report_hashes", "canary_hashes"):
        observed = observations[field]
        expected = receipt[field]
        if not isinstance(observed, dict) or not 1 <= len(observed) <= 8:
            _fail("E_DEEP_ATTESTATION_BINDING", f"{field} coverage is incomplete")
        if set(observed) != set(expected):
            _fail(
                "E_DEEP_ATTESTATION_BINDING",
                f"{field} coverage differs from the receipt",
            )
        _validate_observation_hashes(field, observed, expected)
    return observations


def _validate_observation_hashes(
    field: str, observed: dict[str, Any], expected: dict[str, Any]
) -> None:
    for key, value in observed.items():
        _text(key, f"{field} analyzer id")
        if _digest(value, f"{field}.{key}") != _digest(
            expected[key], f"receipt.{field}.{key}"
        ):
            _fail(
                "E_DEEP_ATTESTATION_BINDING",
                f"{field}.{key} differs from the receipt",
            )


def _freshness(
    issued: datetime, expires: datetime, now: datetime | None, max_age_seconds: int
) -> dict[str, Any]:
    max_age = _max_attestation_age(max_age_seconds)
    _validate_attestation_window(issued, expires)
    current = _freshness_current_time(now)
    if issued > current or current >= expires:
        _fail("E_DEEP_ATTESTATION_FRESHNESS", "attestation is future-dated or expired")
    age = (current - issued).total_seconds()
    if age > max_age:
        _fail(
            "E_DEEP_ATTESTATION_FRESHNESS",
            "attestation is older than the allowed observation age",
        )
    return {
        "issued_at": issued.isoformat(),
        "expires_at": expires.isoformat(),
        "age_seconds": int(age),
        "max_age_seconds": max_age,
    }


def _max_attestation_age(max_age_seconds: int) -> int:
    try:
        return require_int(
            max_age_seconds, "max_age_seconds", minimum=1, maximum=MAX_VALIDITY_SECONDS
        )
    except RuntimeAuditError as exc:
        _fail(
            "E_DEEP_ATTESTATION_FRESHNESS",
            "max_age_seconds is outside the bounded window",
        )
        raise AssertionError from exc


def _validate_attestation_window(issued: datetime, expires: datetime) -> None:
    if expires <= issued or (expires - issued).total_seconds() > MAX_VALIDITY_SECONDS:
        _fail(
            "E_DEEP_ATTESTATION_FRESHNESS",
            "attestation validity exceeds the 24-hour bound",
        )


def _freshness_current_time(now: datetime | None) -> datetime:
    actual = datetime.now(timezone.utc)
    supplied = actual if now is None else now
    if not isinstance(supplied, datetime):
        _fail("E_DEEP_ATTESTATION_FRESHNESS", "now must be a datetime")
    if supplied.tzinfo is None or supplied.utcoffset() is None:
        _fail("E_DEEP_ATTESTATION_FRESHNESS", "now must include a timezone")
    return max(actual, supplied.astimezone(timezone.utc))


def verify_deep_audit_attestation(
    root: Path,
    attestation_path: Path,
    trust_root_path: Path,
    receipt_path: Path,
    *,
    now: datetime | None = None,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
) -> dict[str, Any]:
    """Verify one fresh independent DSSE attestation."""
    root = Path(root).resolve()
    attestation = _file(root, attestation_path, "attestation")
    trust_root = _file(root, trust_root_path, "trust_root")
    receipt_file = _file(root, receipt_path, "receipt")
    try:
        receipt, claimed_receipt, _ = _read_receipt(root, receipt_file)
    except (RuntimeAuditError, OSError, ValueError, KeyError, TypeError) as exc:
        _fail(
            "E_DEEP_ATTESTATION_BINDING",
            "receipt is not a valid self-hash deep-audit receipt",
        )
        raise AssertionError from exc
    verified = _verified_document(attestation, trust_root)
    verifier, _, issued, expires = _validate_payload(
        verified["payload"], receipt, claimed_receipt
    )
    freshness = _freshness(issued, expires, now, max_age_seconds)
    return {
        "schema": RESULT_SCHEMA,
        "state": "VERIFIED",
        "marker": "DEEP_AUDIT_ATTESTATION_VERIFIED",
        "receipt_sha256": claimed_receipt,
        "attestation_sha256": verified["payload_sha256"],
        "plan_sha256": receipt["plan_sha256"],
        "candidate_sha256": receipt["candidate_sha256"],
        "keyid": verified["signature"]["keyid"],
        "identity": verified["signature"]["identity"],
        "issuer": verified["signature"]["issuer"],
        "verifier": verifier,
        "freshness": freshness,
        "authority": "none",
        "release_approval": False,
        "claim_boundary": "Offline DSSE signer, receipt binding, and freshness verification only; semantic correctness and release approval remain unproven.",
    }


def _gitleaks_stderr_path(directory, lane):
    if lane.get("engine") == "gitleaks" and lane.get("tool_version") == "8.28.0":
        return directory / "stderr.log"
    return None


def _attach_gitleaks_ledger(invocation, command, directory):
    if "{factory_ledger}" not in " ".join(command["argv"]):
        return
    try:
        ledger, ledger_sha256, ledger_json = audit_io._read_gitleaks_ledger(
            directory / "rule-ledger.json"
        )
        invocation["native_rule_ledger"] = ledger
        invocation["native_rule_ledger_sha256"] = ledger_sha256
        invocation["native_rule_ledger_json"] = ledger_json
    except RuntimeAuditError as exc:
        invocation["native_rule_ledger"] = None
        invocation["native_rule_ledger_error"] = exc.code


def _read_gitleaks_ledger(path: Path) -> tuple[dict, str, str]:
    if path.is_symlink() or not path.is_file():
        raise RuntimeAuditError("E_GITLEAKS_LEDGER_MISSING", "native ledger missing")
    try:
        descriptor = audit_io.os.open(
            path,
            audit_io.os.O_RDONLY | getattr(audit_io.os, "O_NOFOLLOW", 0),
        )
        with audit_io.os.fdopen(descriptor, "rb") as stream:
            opened = audit_io.os.fstat(stream.fileno())
            if (
                not audit_io.stat.S_ISREG(opened.st_mode)
                or opened.st_size > audit_io.NATIVE_LEDGER_LIMIT
            ):
                raise RuntimeAuditError(
                    "E_GITLEAKS_LEDGER_SIZE", "native ledger over budget"
                )
            raw = read_bounded(stream, audit_io.NATIVE_LEDGER_LIMIT)
            after = audit_io.os.fstat(stream.fileno())
        current = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise RuntimeAuditError(
            "E_GITLEAKS_LEDGER_READ", "native ledger could not be read safely"
        ) from exc
    if not audit_io._stable_ledger_read(opened, after, current, raw):
        raise RuntimeAuditError(
            "E_GITLEAKS_LEDGER_SIZE", "native ledger changed while read"
        )
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise RuntimeAuditError(
            "E_GITLEAKS_LEDGER_READ", "native ledger encoding invalid"
        ) from exc
    return audit_io.strict_json(raw), sha256_bytes(raw), text


def _stable_ledger_read(opened, after, current, raw):
    if len(raw) > audit_io.NATIVE_LEDGER_LIMIT or not audit_io.stat.S_ISREG(
        current.st_mode
    ):
        return False
    if (opened.st_dev, opened.st_ino) != (after.st_dev, after.st_ino):
        return False
    if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
        return False
    return audit_io._ledger_metadata_matches(opened, after, raw)


def _ledger_metadata_matches(opened, after, raw):
    # Times come from the open handle only. On Windows a path stat can return a
    # just-written file's directory entry with stale times; the path is
    # checked for identity instead.
    return (
        opened.st_size == after.st_size
        and opened.st_mtime_ns == after.st_mtime_ns
        and opened.st_ctime_ns == after.st_ctime_ns
        and len(raw) == opened.st_size
    )


def _gitleaks_ledger_matrix(
    ledger, ledger_sha, lane, inventory, inventory_sha, invocations, raw_report
):
    required = {
        item["path"]: item["sha256"]
        for item in inventory["files"]
        if item["language"] in lane["languages"]
    }
    if not audit_io._gitleaks_ledger_shape(ledger):
        raise RuntimeAuditError(
            "E_GITLEAKS_LEDGER_SHAPE", "native ledger schema differs"
        )
    if not audit_io._gitleaks_ledger_binding(ledger, lane, inventory):
        raise RuntimeAuditError(
            "E_GITLEAKS_LEDGER_BINDING", "native ledger binding incomplete"
        )
    source_map = audit_io._gitleaks_source_map(inventory["files"])
    source_map_sha = inventory["candidate_sha256"]
    counts = audit_io._gitleaks_ledger_rows(
        ledger["rows"], lane["rule_ids"], source_map
    )
    accounting = audit_io._gitleaks_accounting(
        ledger_sha,
        lane,
        required,
        counts,
        inventory_sha,
        source_map_sha,
        invocations,
        raw_report,
    )
    return accounting, source_map, source_map_sha


def _gitleaks_ledger_shape(ledger):
    expected = {
        "schema",
        "root_sha256",
        "source_identity_kind",
        "source_sha256",
        "config_sha256",
        "prefilter_bypassed",
        "complete",
        "overflow",
        "invalid_paths",
        "rows",
    }
    return (
        isinstance(ledger, dict)
        and set(ledger) == expected
        and isinstance(ledger.get("rows"), list)
        and len(ledger["rows"]) <= 200_000
    )


def _gitleaks_ledger_binding(ledger, lane, inventory):
    return audit_io._gitleaks_ledger_identity(
        ledger, lane, inventory
    ) and audit_io._gitleaks_ledger_status(ledger)


def _gitleaks_ledger_identity(ledger, lane, inventory):
    return (
        ledger["schema"] == "gitleaks.factory-rule-ledger.v1"
        and ledger["source_identity_kind"] == "adapter_candidate_sha256"
        and ledger["source_sha256"] == inventory["candidate_sha256"]
        and ledger["config_sha256"] == lane["ruleset_sha256"]
        and ledger["root_sha256"] == sha256_bytes(b"/src")
    )


def _gitleaks_ledger_status(ledger):
    return (
        ledger["prefilter_bypassed"] is True
        and ledger["complete"] is True
        and ledger["overflow"] is False
        and type(ledger["invalid_paths"]) is int
        and ledger["invalid_paths"] == 0
    )


def _gitleaks_source_map(files):
    estimate = sum(
        len(canonical_bytes(item["path"]))
        + len(canonical_bytes(item["language"]))
        + 112
        for item in files
    )
    if estimate > audit_io.NATIVE_SOURCE_MAP_LIMIT:
        raise RuntimeAuditError(
            "E_GITLEAKS_LEDGER_SIZE", "native source map over budget"
        )
    sources = {item["path"]: item["sha256"] for item in files}
    if audit_io._json_size_upper_bound(files) > audit_io.NATIVE_SOURCE_MAP_LIMIT:
        raise RuntimeAuditError(
            "E_GITLEAKS_LEDGER_SIZE", "native source map over budget"
        )
    if len(canonical_bytes(files)) > audit_io.NATIVE_SOURCE_MAP_LIMIT:
        raise RuntimeAuditError(
            "E_GITLEAKS_LEDGER_SIZE", "native source map over budget"
        )
    return sources


def _gitleaks_ledger_rows(rows, rule_ids, required):
    observed = {}
    allowed = {
        "attempted",
        "suppressed_skip_report",
        "suppressed_rule_allowlist",
        "suppressed_global_allowlist",
        "path_evaluated",
        "not_applicable_path_mismatch",
        "not_applicable_no_regex",
        "not_run_size_limit",
        "regex_executed",
        "regex_match",
        "finding",
    }
    for row in rows:
        path, rule_id, counts = audit_io._gitleaks_row_values(row, allowed)
        if (
            path not in required
            or rule_id not in rule_ids
            or (path, rule_id) in observed
        ):
            raise RuntimeAuditError(
                "E_GITLEAKS_LEDGER_ROW", "native ledger row unbound"
            )
        observed[path, rule_id] = counts
    return observed


def _gitleaks_row_values(row, allowed):
    if not isinstance(row, dict) or set(row) != {"path", "rule_id", "counts"}:
        raise RuntimeAuditError("E_GITLEAKS_LEDGER_ROW", "native ledger row malformed")
    path, rule_id, counts = row["path"], row["rule_id"], row["counts"]
    if not isinstance(path, str) or not isinstance(rule_id, str):
        raise RuntimeAuditError("E_GITLEAKS_LEDGER_ROW", "native ledger row malformed")
    if not isinstance(counts, dict) or not counts or not set(counts) <= allowed:
        raise RuntimeAuditError("E_GITLEAKS_LEDGER_ROW", "native counters malformed")
    audit_io._gitleaks_counter_values(counts)
    return path, rule_id, counts


def _gitleaks_counter_values(counts):
    if any(
        type(value) is not int or not 1 <= value <= 2**63 - 1
        for value in counts.values()
    ):
        raise RuntimeAuditError("E_GITLEAKS_LEDGER_ROW", "native counter invalid")
    attempted = counts.get("attempted", 0)
    evaluated = max(counts.get("regex_executed", 0), counts.get("path_evaluated", 0))
    if attempted < evaluated or counts.get("finding", 0) > counts.get("regex_match", 0):
        raise RuntimeAuditError(
            "E_GITLEAKS_LEDGER_ROW", "native counters are inconsistent"
        )


def _gitleaks_accounting(
    ledger_sha,
    lane,
    required,
    counts,
    inventory_sha,
    source_map_sha,
    invocations,
    raw_report,
):
    pairs = len(lane["rule_ids"]) * len(required)
    estimate = 512 + pairs * 512
    estimate += len(lane["rule_ids"]) * sum(
        len(canonical_bytes(path)) for path in required
    )
    estimate += len(required) * sum(
        len(canonical_bytes(rule_id)) for rule_id in lane["rule_ids"]
    )
    if pairs > 200_000 or estimate > audit_io.NATIVE_ACCOUNTING_LIMIT:
        audit_io._native_budget_error(
            "E_GITLEAKS_LEDGER_SIZE",
            len(required),
            len(lane["rule_ids"]),
            estimate,
            audit_io.NATIVE_ACCOUNTING_LIMIT,
        )
    rules = []
    for rule_id in sorted(lane["rule_ids"]):
        sources = []
        for path, source_sha in sorted(required.items()):
            native_counts = counts.get((path, rule_id), {})
            disposition = audit_io._gitleaks_disposition(native_counts)
            evidence = {
                "ledger_sha256": ledger_sha,
                "source_sha256": source_sha,
                "path": path,
                "rule_id": rule_id,
                "counts": native_counts,
            }
            sources.append(
                {
                    "path": path,
                    "source_sha256": source_sha,
                    "disposition": disposition,
                    "native_counts": native_counts,
                    "evidence_sha256": audit_io.digest(evidence),
                }
            )
        rules.append({"rule_id": rule_id, "sources": sources})
    body = {
        "schema": "factory.deep-rule-accounting.v1",
        "ruleset_sha256": lane["ruleset_sha256"],
        "rule_inventory_sha256": inventory_sha,
        "native_ledger_sha256": ledger_sha,
        "native_source_inventory_sha256": source_map_sha,
        "invocation_sha256": audit_io.digest(invocations),
        "native_report_sha256": audit_io.digest(raw_report),
        "rules": rules,
    }
    accounting = {**body, "accounting_sha256": audit_io.digest(body)}
    if len(canonical_bytes(accounting)) > audit_io.NATIVE_ACCOUNTING_LIMIT:
        raise RuntimeAuditError(
            "E_GITLEAKS_LEDGER_SIZE", "native accounting over budget"
        )
    return accounting


def _gitleaks_disposition(counts):
    if any(key.startswith("suppressed_") for key in counts):
        return "suppressed"
    if counts.get("not_run_size_limit", 0) > 0:
        return "not_run"
    if counts.get("regex_executed", 0) > 0 or counts.get("path_evaluated", 0) > 0:
        return "executed"
    if (
        counts.get("not_applicable_path_mismatch", 0) > 0
        or counts.get("not_applicable_no_regex", 0) > 0
    ):
        return "not_applicable"
    return "not_run"


def _gitleaks_scanned_bytes(stderr: bytes, tool_version: str) -> int:
    """Read v8.28.0's integer detector counter; the parenthesized size is display-only."""

    if tool_version != "8.28.0":
        raise RuntimeAuditError(
            "E_GITLEAKS_COUNTER_VERSION", "counter format is unpinned"
        )
    plain = re.sub(rb"\x1b\[[0-9;]*m", b"", stderr)
    lines = [line for line in plain.splitlines() if b"scanned ~" in line]
    if len(lines) != 1:
        raise RuntimeAuditError(
            "E_GITLEAKS_COUNTER", "one consistent native byte counter required"
        )
    match = re.fullmatch(
        rb"[0-9]{1,2}:[0-9]{2}(?:AM|PM) INF scanned ~([0-9]+) bytes "
        rb"\(([0-9]+(?:\.[0-9]+)?) (bytes|KB|MB|GB)\) in [0-9.]+(?:ms|s)",
        lines[0],
    )
    if match is None:
        raise RuntimeAuditError("E_GITLEAKS_COUNTER", "malformed native byte counter")
    counter, _displayed, _unit = match.groups()
    value = int(counter)
    if value > audit_io.SOURCE_LIMIT:
        raise RuntimeAuditError("E_GITLEAKS_COUNTER", "native byte count is invalid")
    return value


def _native_runtime_accounting(report: dict, inventory: dict, lane: dict) -> dict:
    """Report observed source accounting."""
    required = {
        item["path"]: item["sha256"]
        for item in inventory["files"]
        if item["language"] in lane["languages"]
    }
    measured = report.get("source_coverage")
    if not isinstance(measured, dict):
        return {
            "state": "UNAVAILABLE",
            "required_paths": sorted(required),
            "measured_paths": [],
            "missing_paths": sorted(required),
        }
    if set(measured) - set(required):
        raise RuntimeAuditError(
            "E_RUNTIME_COVERAGE", "measured source is outside declared lane"
        )
    if any(
        not isinstance(item, dict) or item.get("sha256") != required[path]
        for path, item in measured.items()
    ):
        raise RuntimeAuditError("E_RUNTIME_COVERAGE", "measured source hash differs")
    missing = sorted(set(required) - set(measured))
    return {
        "state": "PARTIAL" if missing else "COMPLETE",
        "required_paths": sorted(required),
        "measured_paths": sorted(measured),
        "missing_paths": missing,
    }


def _retained_fuzz_corpus(report, sources):
    try:
        raw = audit_io._codeql_blob_bytes(report.get("fuzz_corpus"), maximum=4_194_304)
        return audit_io._validate_fuzz_corpus(raw, report, sources)
    except RuntimeAuditError as error:
        raise RuntimeAuditError(
            "E_FUZZ_CORPUS", "retained fuzz evidence rejected"
        ) from error


def _fuzz_replay_control_evidence(request):
    if "obligations" not in request:
        return None
    inventory = request["inventory"]
    return audit_io.verify_fuzz_retained_evidence(
        request["challenges"],
        request["obligations"],
        request["lane"],
        {item["path"]: item["sha256"] for item in inventory["files"]},
        inventory["candidate_sha256"],
        request["coverage"],
    )


def _challenge_retained_budget(
    observations,
    evidence_key: str,
    keys: tuple[str, ...],
    label: str,
    code: str,
    message: str,
):
    total = sum(
        require_int(
            obs.get(evidence_key, {}).get(key, {}).get("bytes"),
            label,
            minimum=0,
            maximum=audit_io.LIMIT,
        )
        for obs in observations
        for key in keys
    )
    if total > audit_io.NATIVE_COVERAGE_LIMIT:
        raise RuntimeAuditError(code, message)


def _atheris_challenge_retained_budget(observations):
    _challenge_retained_budget(
        observations,
        "atheris_native_evidence",
        ("raw_report", "corpus_manifest", "effective_config"),
        "Atheris retained bytes",
        "E_FUZZ_ARTIFACT",
        "retained controls exceed budget",
    )


def verify_fuzz_retained_evidence(
    challenges, obligations, lane, sources, candidate_sha256, coverage
):
    """Verify signed Atheris controls."""
    try:
        audit_io._fuzz_retained_bundle_shape(challenges)
        candidate_sha256 = audit_io.require_digest(candidate_sha256, "candidate_sha256")
        expected = audit_io._fuzz_retained_expected(obligations, lane, sources)
        observed = audit_io._fuzz_retained_observations(
            challenges, expected, lane, sources, candidate_sha256, coverage
        )
        audit_io._fuzz_retained_gaps(challenges["gaps"], expected)
        audit_io._atheris_challenge_retained_budget(challenges["observations"])
        controls = [observed[key] for key in sorted(expected)]
    except RuntimeAuditError:
        raise
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
        raise RuntimeAuditError(
            "E_FUZZ_ARTIFACT", "retained Atheris controls invalid"
        ) from exc
    control_bindings = [
        {
            "obligation_id": item["obligation_id"],
            "kind": item["kind"],
            "evidence": item["native_evidence"],
        }
        for item in controls
    ]
    return (
        {
            "challenge_sha256": audit_io.digest(challenges),
            "obligations_sha256": audit_io.digest(obligations),
            "covered_obligations": sorted({key[0] for key in expected}),
            "controls_sha256": audit_io.digest(control_bindings),
            "control_count": len(controls),
        },
        controls,
    )


def _fuzz_retained_bundle_shape(challenges):
    audit_io.exact_keys(challenges, {"schema", "observations", "gaps"})
    if (
        challenges["schema"] != "factory.deep-challenges.v1"
        or not isinstance(challenges["observations"], list)
        or not isinstance(challenges["gaps"], list)
    ):
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "challenge bundle shape differs")


def _fuzz_retained_expected(obligations, lane, sources):
    if (
        lane.get("engine") != "atheris"
        or lane.get("family") != "fuzz"
        or not isinstance(obligations, list)
        or not isinstance(sources, dict)
    ):
        raise RuntimeAuditError(
            "E_FUZZ_ARTIFACT", "signed Atheris obligations required"
        )
    obligations = [
        item
        for item in obligations
        if isinstance(item, dict)
        and item.get("engine") == "atheris"
        and item.get("family") == "fuzz"
        and isinstance(item.get("paths"), list)
        and set(item["paths"]) <= set(sources)
    ]
    if not obligations or len(obligations) > 64:
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "applicable obligations required")
    expected = {}
    for obligation in obligations:
        audit_io._fuzz_retained_obligation_valid(obligation, sources)
        identity = require_str(obligation.get("id"), "obligation id", maximum=128)
        if identity in {key[0] for key in expected}:
            raise RuntimeAuditError("E_FUZZ_ARTIFACT", "duplicate obligation")
        by_kind = audit_io._fuzz_retained_control_kinds(obligation)
        for kind, challenge in by_kind.items():
            key = (identity, kind)
            if key in expected:
                raise RuntimeAuditError("E_FUZZ_ARTIFACT", "duplicate signed control")
            expected[key] = (challenge, obligation)
    if len(expected) > 192:
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "control count exceeds budget")
    return expected


def _fuzz_retained_obligation_valid(obligation, sources):
    if not isinstance(obligation, dict):
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "obligation object required")
    valid = (
        obligation.get("engine") == "atheris"
        and obligation.get("family") == "fuzz"
        and obligation.get("detector_rule_id") == "FUZZ_EXCEPTION"
        and isinstance(obligation.get("paths"), list)
        and set(obligation["paths"]) <= set(sources)
    )
    if not valid:
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "obligation binding differs")


def _fuzz_retained_control_kinds(obligation):
    controls = obligation.get("challenges")
    if not isinstance(controls, list) or len(controls) != 3:
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "three signed controls required")
    by_kind = {item.get("kind"): item for item in controls if isinstance(item, dict)}
    if set(by_kind) != {"positive", "negative", "mutation"} or len(by_kind) != 3:
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "signed control triplet differs")
    return by_kind


def _fuzz_retained_observations(
    challenges, expected, lane, sources, candidate_sha256, coverage
):
    approved = {key: value for key, value in expected.items()}
    observed = {}
    for observation in challenges["observations"]:
        if not isinstance(observation, dict):
            raise RuntimeAuditError("E_FUZZ_ARTIFACT", "challenge observation required")
        key = (observation.get("obligation_id"), observation.get("kind"))
        if key not in expected or key in observed:
            raise RuntimeAuditError("E_FUZZ_ARTIFACT", "unknown or duplicate control")
        challenge, obligation = expected[key]
        challenge_gap = _challenge_gap(observation, key, approved, lane, sources)
        execution_gap = _challenge_execution_gap(
            observation,
            challenge,
            obligation,
            key,
            lane,
            coverage,
            candidate_sha256,
        )
        if challenge_gap or execution_gap:
            raise RuntimeAuditError(
                "E_FUZZ_ARTIFACT", "signed challenge validation failed"
            )
        observed[key] = audit_io._fuzz_retained_control_evidence(
            observation, challenge, obligation, lane, sources
        )
    if set(observed) != set(expected):
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "signed control triplet incomplete")
    return observed


def _fuzz_retained_control_evidence(observation, challenge, obligation, lane, sources):
    evidence = observation.get("atheris_native_evidence")
    audit_io.exact_keys(
        evidence,
        {
            "schema",
            "source_manifest",
            "source_manifest_sha256",
            "raw_report",
            "corpus_manifest",
            "effective_config",
        },
    )
    manifest = evidence["source_manifest"]
    if (
        evidence["schema"] != "factory.atheris-retained-challenge.v1"
        or manifest != challenge.get("fixture_manifest")
        or evidence["source_manifest_sha256"] != audit_io.digest(manifest)
    ):
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "retained source manifest differs")
    audit_io._fuzz_fixture_manifest_binding(
        manifest, obligation, sources, challenge["fixture_path"]
    )
    raw_report = audit_io._codeql_blob_bytes(evidence["raw_report"], audit_io.LIMIT)
    corpus_raw = audit_io._codeql_blob_bytes(
        evidence["corpus_manifest"], audit_io.LIMIT
    )
    config = audit_io._codeql_blob_bytes(evidence["effective_config"], 4096)
    audit_io._fuzz_retained_execution_artifacts(
        observation, raw_report, corpus_raw, config
    )
    raw = audit_io.strict_json(raw_report)
    normalized = audit_io._atheris_challenge_report(
        raw_report, corpus_raw, config, challenge, lane, manifest
    )
    report = observation.get("report")
    if not isinstance(report, dict) or normalized != report.get("native_report"):
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "retained report differs")
    corpus = audit_io._validate_fuzz_corpus(corpus_raw, raw, manifest)
    return {
        "obligation_id": obligation["id"],
        "kind": challenge["kind"],
        "harness": {
            "path": challenge["fixture_path"],
            "sha256": manifest[challenge["fixture_path"]],
        },
        "report": raw,
        "corpus": corpus,
        "config": config,
        "native_evidence": evidence,
        "detector_enabled": audit_io._fuzz_control_ids(config) == ["FUZZ_EXCEPTION"],
        "corpus_hashes": {item["sha256"] for item in corpus["inputs"]},
        "retained_failure_inputs": sorted(
            {item["input_sha256"] for item in raw["findings"]}
        ),
    }


def _fuzz_retained_execution_artifacts(observation, raw_report, corpus_raw, config):
    execution = observation["execution"]
    expected = sorted(
        [
            {
                "kind": "fuzz_result",
                "bytes": len(raw_report),
                "sha256": sha256_bytes(raw_report),
            },
            {
                "kind": "corpus_manifest",
                "bytes": len(corpus_raw),
                "sha256": sha256_bytes(corpus_raw),
            },
        ],
        key=lambda item: item["kind"],
    )
    if (
        execution.get("native_artifacts") != expected
        or execution.get("raw_report_sha256") != sha256_bytes(raw_report)
        or execution.get("effective_config_sha256") != sha256_bytes(config)
    ):
        raise RuntimeAuditError(
            "E_FUZZ_ARTIFACT", "retained control execution artifacts differ"
        )


def _fuzz_retained_gaps(gaps, expected):
    if not isinstance(gaps, list) or len(gaps) != len(expected):
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "unexpected challenge gaps")
    actual = set()
    for gap in gaps:
        if (
            not isinstance(gap, dict)
            or set(gap) != {"obligation_id", "kind", "reason"}
            or gap.get("reason") != "FUZZ_CHALLENGE_REPLAY_REQUIRED"
        ):
            raise RuntimeAuditError(
                "E_FUZZ_ARTIFACT", "challenge gap is not replay-only"
            )
        key = (gap["obligation_id"], gap["kind"])
        if key not in expected or key in actual:
            raise RuntimeAuditError("E_FUZZ_ARTIFACT", "challenge gap identity differs")
        actual.add(key)
    if actual != set(expected):
        raise RuntimeAuditError("E_FUZZ_ARTIFACT", "replay gaps are incomplete")


def _osv_database_identity(lane, deadline=None):
    audit_io._osv_check_deadline(deadline)
    policy = lane.get("native_policy")
    path_text = "/opt/factory/osv-db/osv-scanner/PyPI/all.zip"
    if not isinstance(policy, dict) or policy.get("database_path") != path_text:
        raise RuntimeAuditError("E_OSV_POLICY", "pinned database path required")
    path = audit_io.local_file(Path("/"), path_text.lstrip("/"))
    before = path.stat()
    if not path.is_file() or before.st_size > 128 * 1024 * 1024:
        raise RuntimeAuditError("E_OSV_DATABASE", "bounded database file required")
    hasher = audit_io.hashlib.sha256()
    total = 0
    try:
        descriptor = audit_io.os.open(
            path,
            audit_io.os.O_RDONLY | getattr(audit_io.os, "O_NOFOLLOW", 0),
        )
        with audit_io.os.fdopen(descriptor, "rb") as stream:
            opened = audit_io.os.fstat(stream.fileno())
            while chunk := stream.read(1024 * 1024):
                audit_io._osv_check_deadline(deadline)
                total += len(chunk)
                if total > 128 * 1024 * 1024:
                    raise RuntimeAuditError(
                        "E_OSV_DATABASE", "database exceeds identity byte budget"
                    )
                hasher.update(chunk)
            after = audit_io.os.fstat(stream.fileno())
    except OSError as exc:
        raise RuntimeAuditError(
            "E_OSV_DATABASE", "database identity unavailable"
        ) from exc
    current = path.stat()
    identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    if (
        any(
            (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns) != identity
            for item in (opened, after, current)
        )
        or total != before.st_size
    ):
        raise RuntimeAuditError("E_OSV_DATABASE", "database changed while hashing")
    actual = hasher.hexdigest()
    if actual != audit_io.require_digest(
        policy.get("database_sha256"), "database_sha256"
    ):
        raise RuntimeAuditError("E_OSV_DATABASE", "pinned database hash differs")
    audit_io._osv_check_deadline(deadline)
    return {"path": path_text, "sha256": actual, "bytes": total}


def _osv_challenge_retained_budget(observations):
    _challenge_retained_budget(
        observations,
        "osv_native_evidence",
        ("raw_report", "effective_config", "database_identity"),
        "OSV retained bytes",
        "E_OSV_ARTIFACT",
        "retained OSV artifacts exceed aggregate budget",
    )


def _osv_native_blob(raw):
    try:
        return audit_io._codeql_native_blob(raw, audit_io.LIMIT)
    except RuntimeAuditError as exc:
        raise RuntimeAuditError(
            "E_OSV_ARTIFACT", "OSV artifact exceeds bounds"
        ) from exc


def _osv_native_bytes(blob):
    try:
        return audit_io._codeql_blob_bytes(blob, audit_io.LIMIT)
    except RuntimeAuditError as exc:
        raise RuntimeAuditError(
            "E_OSV_ARTIFACT", "invalid retained OSV artifact"
        ) from exc


def _osv_primary_evidence(execution, required):
    raw = execution.get("raw_report_bytes")
    database = execution.get("osv_database_identity")
    if not isinstance(raw, bytes) or not isinstance(database, bytes):
        raise RuntimeAuditError("E_OSV_ARTIFACT", "primary native artifacts missing")
    return {
        "schema": "factory.osv-native-evidence.v1",
        "source_bindings": dict(sorted(required.items())),
        "primary": {
            "raw_report": audit_io._osv_native_blob(raw),
            "database_identity": audit_io._osv_native_blob(database),
        },
    }


def _osv_database_artifact(blob, lane):
    raw = audit_io._osv_native_bytes(blob)
    identity = audit_io.strict_json(raw)
    if (
        not isinstance(identity, dict)
        or set(identity) != {"path", "sha256", "bytes"}
        or identity.get("path") != lane["native_policy"].get("database_path")
        or identity.get("sha256") != lane["native_policy"].get("database_sha256")
        or type(identity.get("bytes")) is not int
        or not 0 < identity["bytes"] <= 128 * 1024 * 1024
        or canonical_bytes(identity) != raw
    ):
        raise RuntimeAuditError("E_OSV_ARTIFACT", "database identity binding differs")
    return identity


def _osv_normalize_retained_paths(report, source_root, manifest):
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise RuntimeAuditError("E_OSV_ARTIFACT", "native OSV results required")
    root = audit_io._osv_source_root_prefix(source_root)
    for item in report["results"]:
        audit_io._osv_normalize_result_source(item, root, manifest)
    audit_io._osv_lookup_paths(
        report,
        lambda path: audit_io._osv_normalize_lookup_path(path, root, manifest),
    )
    return report


def _osv_source_root_prefix(source_root):
    if not isinstance(source_root, str) or not source_root.startswith("/"):
        raise RuntimeAuditError("E_OSV_ARTIFACT", "absolute fixture root required")
    parts = source_root.split("/")
    if "\\" in source_root or any(part in {"", ".", ".."} for part in parts[1:]):
        raise RuntimeAuditError("E_OSV_ARTIFACT", "absolute fixture root required")
    return source_root + "/"


def verify_osv_retained_challenge(observation, lane, bound, obligation, kind):
    """Verify pinned OSV control artifacts."""

    try:
        evidence = observation["osv_native_evidence"]
        manifest = audit_io._osv_challenge_manifest(evidence, bound, kind)
        audit_io._osv_challenge_execution(observation, lane, manifest)
        raw = audit_io._osv_challenge_report_bytes(
            evidence, lane, observation, obligation, kind
        )
        report = audit_io._osv_normalize_retained_paths(
            audit_io.strict_json(raw), evidence["source_root"], manifest
        )
        if canonical_bytes(report) != canonical_bytes(
            observation["report"]["native_report"]
        ):
            raise ValueError("normalized challenge report differs")
        summary = _osv_challenge_rows(report, lane, manifest, obligation, kind)
        if summary != observation.get("osv_control_evidence"):
            raise ValueError("challenge semantics differ")
        return summary
    except (
        RuntimeAuditError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
    ) as exc:
        raise RuntimeAuditError(
            "E_OSV_ARTIFACT", "retained OSV challenge invalid"
        ) from exc


def verify_osv_retained_evidence(
    coverage, lane, required, report, challenges, obligations
):
    """Verify primary and control artifacts."""
    try:
        accounting = audit_io._osv_primary_retained(coverage, lane, required, report)
        observed = audit_io._osv_retained_observations(
            challenges, obligations, lane, required
        )
        return {
            "state": "REPLAY_REQUIRED",
            "source_accounting": accounting,
            "controls": len(observed),
        }
    except (
        RuntimeAuditError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
    ) as exc:
        raise RuntimeAuditError(
            "E_OSV_ARTIFACT", "retained OSV evidence invalid"
        ) from exc


def _osv_primary_retained(coverage, lane, required, report):
    evidence = coverage["osv_native_evidence"]
    audit_io.exact_keys(evidence, {"schema", "source_bindings", "primary"})
    if (
        evidence["schema"] != "factory.osv-native-evidence.v1"
        or evidence["source_bindings"] != dict(sorted(required.items()))
        or set(evidence["primary"])
        != {
            "raw_report",
            "database_identity",
        }
    ):
        raise ValueError("primary evidence binding differs")
    raw = audit_io._osv_native_bytes(evidence["primary"]["raw_report"])
    audit_io._osv_database_artifact(evidence["primary"]["database_identity"], lane)
    native = audit_io.strict_json(raw)
    if audit_io.digest(native) != coverage["native_report_sha256"]:
        raise ValueError("retained primary native report hash differs")
    audit_io._native_dependency_paths(native, "osv-json", required)
    if canonical_bytes(native) != canonical_bytes(report):
        raise ValueError("primary normalized report differs")
    if audit_io.digest(report) != coverage["report_sha256"]:
        raise ValueError("primary report hash differs")
    accounting = _osv_source_accounting(report, required, lane["mode"])
    if accounting["state"] != "COMPLETE" or accounting != coverage["source_accounting"]:
        raise ValueError("source accounting incomplete or differs")
    return accounting


def _osv_retained_observations(challenges, obligations, lane, required):
    audit_io.exact_keys(challenges, {"schema", "observations", "gaps"})
    if challenges["schema"] != "factory.deep-challenges.v1":
        raise ValueError("challenge schema differs")
    expected = audit_io._osv_retained_expected(obligations, lane, required)
    observed = audit_io._osv_retained_observed(challenges, expected, lane)
    audit_io._osv_challenge_retained_budget(challenges["observations"])
    if set(observed) != set(expected) or challenges.get("gaps"):
        raise ValueError("retained controls incomplete")
    audit_io._osv_retained_controls_match(observed, obligations)
    return observed


def _osv_retained_expected(obligations, lane, required):
    expected = {
        (item["id"], control["kind"]): (item, control)
        for item in obligations
        if item["engine"] == "osv"
        and item["family"] == lane["family"]
        and set(item["paths"]) <= set(required)
        for control in item["challenges"]
    }
    if not expected or len(expected) > 192:
        raise ValueError("complete bounded control set required")
    return expected


def _osv_retained_observed(challenges, expected, lane):
    observed = {}
    for observation in challenges.get("observations", []):
        key = (observation.get("obligation_id"), observation.get("kind"))
        if key not in expected or key in observed:
            raise ValueError("unexpected or duplicate control")
        item, control = expected[key]
        observed[key] = audit_io.verify_osv_retained_challenge(
            observation, lane, control, item, control["kind"]
        )
    return observed


def _osv_retained_controls_match(observed, obligations):
    for item in obligations:
        if (item["id"], "positive") not in observed:
            continue
        rows = {
            kind: observed[(item["id"], kind)]
            for kind in ("positive", "negative", "mutation")
        }
        if not audit_io._osv_challenge_controls_match(rows):
            raise ValueError("OSV challenge controls do not match")


def verify_trivy_rule_execution(
    evidence, lane, sources, report, *, disabled_rule_id=None
):
    """Replay Trivy applicability and outcomes from JSON and SARIF."""

    config, ignore, observations = audit_io._trivy_evidence_inputs(
        evidence, lane, sources, disabled_rule_id
    )
    expected_ids = audit_io._trivy_expected_ids(lane, disabled_rule_id)
    decoded = [audit_io._trivy_observation_bytes(item) for item in observations]
    audit_io._trivy_pair_identity(observations[0]["argv"], observations[1]["argv"])
    for item in observations:
        facts = item["execution"]
        _validate_runner_facts(facts, facts.get("timeout_seconds"))
        budget = require_int(
            facts["timeout_seconds"],
            "Trivy timeout",
            minimum=1,
            maximum=lane["timeout_seconds"],
        )
        require_int(
            facts["duration_ms"], "Trivy duration", minimum=0, maximum=budget * 1000
        )
        if audit_io._adapter_command_failed(facts, [0], float("inf")):
            raise RuntimeAuditError(
                "E_TRIVY_EXECUTION", "paired Trivy command did not complete"
            )
    native_report = audit_io.strict_json(decoded[1])
    source_bytes = audit_io._trivy_decode_source_bytes(evidence, sources)
    bindings = audit_io._trivy_target_bindings(native_report, sources, source_bytes)
    if evidence.get("target_bindings") != bindings:
        raise RuntimeAuditError("E_TRIVY_APPLICABILITY", "Trivy target bindings differ")
    matrix = audit_io._trivy_native_checks(native_report, sources, bindings)
    audit_io._trivy_matrix_ids(matrix, expected_ids)
    sarif = audit_io.strict_json(decoded[0])
    fail_rows = audit_io._trivy_expected_failures(
        native_report, bindings, sarif, sources, observations[0]["argv"][-1]
    )
    if (
        audit_io._trivy_sarif_failures(sarif, sources, observations[0]["argv"][-1])
        != fail_rows
    ):
        raise RuntimeAuditError(
            "E_TRIVY_EXECUTION", "native JSON and SARIF findings differ"
        )
    if audit_io._trivy_expected_failures(
        native_report, bindings, report, sources
    ) != audit_io._trivy_sarif_failures(report, sources):
        raise RuntimeAuditError(
            "E_TRIVY_EXECUTION", "normalized report differs from native status"
        )
    return {"state": "VERIFIED", "checks": matrix, "findings": len(fail_rows)}


def _trivy_evidence_inputs(evidence, lane, sources, disabled_rule_id):
    if (
        not isinstance(evidence, dict)
        or set(evidence)
        != {
            "schema",
            "config_base64",
            "ignore_base64",
            "sources",
            "observations",
            "target_bindings",
            "source_bytes_base64",
        }
        or evidence["schema"] != "factory.trivy-rule-execution.v1"
        or evidence["sources"] != sources
        or not isinstance(lane.get("native_policy"), dict)
    ):
        raise RuntimeAuditError("E_TRIVY_EXECUTION", "signed Trivy evidence is missing")
    try:
        config = base64.b64decode(evidence["config_base64"], validate=True)
        ignore = base64.b64decode(evidence["ignore_base64"], validate=True)
    except (ValueError, TypeError) as exc:
        raise RuntimeAuditError(
            "E_TRIVY_EXECUTION", "Trivy policy bytes are malformed"
        ) from exc
    if sha256_bytes(config) != lane["native_policy"]["config_sha256"]:
        raise RuntimeAuditError("E_TRIVY_POLICY", "Trivy config identity differs")
    observations = evidence["observations"]
    if (
        not isinstance(observations, list)
        or len(observations) != 2
        or any(not isinstance(item, dict) for item in observations)
        or [item.get("format") for item in observations] != ["sarif", "json"]
    ):
        raise RuntimeAuditError(
            "E_TRIVY_EXECUTION", "paired Trivy observations are missing"
        )
    expected_ignore = lane["native_policy"]["baseline_ignore_sha256"]
    if disabled_rule_id is not None:
        expected_ignore = lane.get("mutation_config_sha256", {}).get(disabled_rule_id)
    if not expected_ignore or sha256_bytes(ignore) != expected_ignore:
        raise RuntimeAuditError("E_TRIVY_POLICY", "Trivy ignorefile identity differs")
    if disabled_rule_id is not None and not audit_io._trivy_mutation_valid(
        b"", ignore, disabled_rule_id
    ):
        raise RuntimeAuditError("E_TRIVY_MUTATION", "Trivy target ignore differs")
    return config, ignore, observations


def _line_key(lead):
    path, line = lead.get("path"), lead.get("line")
    valid = isinstance(path, str) and path and type(line) is int and line > 0
    return (path, line) if valid else None


def _lead_lines(leads):
    lines = defaultdict(set)
    for lead in leads:
        key, rule = _line_key(lead), lead.get("rule_id")
        if key and rule and isinstance(rule, str):
            lines[key].add(rule)
    return lines


def score_lines(leads):
    """triageLeads of scripts/sink_coverage.mjs without priors, focus or diff."""
    lines, by_path = _lead_lines(leads), defaultdict(list)
    for path, line in sorted(lines):
        by_path[path].append(line)
    rows = []
    for (path, line), rules in lines.items():
        nums = by_path[path]
        low, high = bisect_left(nums, line - 3), bisect_right(nums, line + 3)
        near = len(set().union(*(lines[path, other] for other in nums[low:high])))
        # Rules named lead.* are the text tier; every other rule is an AST sink.
        sink = any(r.split(".")[-2:-1] != ["lead"] for r in rules)
        parts = [(2, "ast-sink")] if sink else []
        if near > 1:
            parts.append((min(near - 1, 4), f"{near}-rule-agreement"))
        if len(nums) > 1:
            parts.append((-0.5 * math.log2(len(nums)), "busy-file"))
        score = math.floor(sum(value for value, _ in parts) * 1000 + 0.5) / 1000
        row = dict(path=path, line=line, rules=sorted(rules), score=score)
        rows.append(row | {"reasons": [reason for _, reason in parts]})
    return sorted(rows, key=lambda row: (-row["score"], row["path"], row["line"]))


def rank_review_leads(evidence, lead_lanes):
    """Leads in reading order, each with its line's triage; none dropped."""
    leads = [
        {**finding, "report_tier": "lead"}
        for lane in evidence["lanes"]
        if lane["lane_id"] in lead_lanes
        for finding in lane["findings"]
    ]
    rows = enumerate(score_lines(leads), start=1)
    order = {(row["path"], row["line"]): (rank, row) for rank, row in rows}
    unranked = (len(order) + 1, {"score": None, "reasons": ["unranked"]})
    for lead in leads:
        rank, row = order.get(_line_key(lead), unranked)
        lead["triage"] = dict(rank=rank, score=row["score"], reasons=row["reasons"])
    return sorted(leads, key=lambda x: (x["triage"]["rank"], str(x.get("rule_id"))))


def _semgrep_rules_path(mode):
    name = "sink-coverage" if mode == "sink-coverage" else "pattern-limited"
    return f"/opt/factory/rules/semgrep-{name}.yml"


def _semgrep_rule_inventory(config, lane):
    import yaml

    if sha256_bytes(config) != lane["ruleset_sha256"]:
        raise RuntimeAuditError("E_SEMGREP_RULESET", "pinned Semgrep ruleset differs")
    try:
        rules = yaml.safe_load(config)["rules"]
    except (yaml.YAMLError, KeyError, TypeError) as exc:
        raise RuntimeAuditError("E_SEMGREP_RULESET", "invalid Semgrep rules") from exc
    ids = _semgrep_inventory_ids(rules, mode=lane.get("mode"))
    if lane.get("mode") == "sink-coverage" and any(
        not isinstance(rule.get("metadata"), dict)
        or rule["metadata"].get("confidence") != "LOW"
        for rule in rules
    ):
        raise RuntimeAuditError(
            "E_SEMGREP_RULESET", "sink coverage requires LOW confidence"
        )
    if ids != lane.get("rule_ids"):
        raise RuntimeAuditError("E_SEMGREP_RULESET", "signed rule inventory differs")
    inventory = {"ruleset_sha256": lane["ruleset_sha256"], "rule_ids": ids}
    return sorted(rules, key=lambda rule: rule["id"]), {
        "state": "VERIFIED",
        "rule_ids": ids,
        "sha256": audit_io.digest(inventory),
    }


def _build_php_interfile_rules(baseline, profile_path, output):
    import yaml

    from .audit_taxonomy import _NATIVE_WORKERS

    profile = strict_json(Path(profile_path).read_bytes())
    rule_ids = set(_NATIVE_WORKERS["semgrep"]["php_rule_ids"])
    if profile["mode"] == "pattern-php-interfile-wide":
        rule_ids = {"php.archive-path-traversal", "php.parameter-shell-command"}
    rules = [
        rule
        for rule in yaml.safe_load(Path(baseline).read_bytes())["rules"]
        if rule["id"] in rule_ids
    ]
    compiled = []
    inclusion = "php.request-file-inclusion"
    labels = ("REQUEST", "PARAMETER")
    split = profile["mode"] == "pattern-php-interfile-extended"
    for rule in rules:
        if rule["languages"] != ["php"] or rule.get("mode") != "taint":
            raise RuntimeAuditError("E_SEMGREP_RULESET", "expected PHP taint rule")
        if rule["id"] == "php.parameter-shell-command":
            rule["paths"]["exclude"].remove("**/migrations/**")
        # These local structure checks depend on lexical class context, not interfile taint.
        local_label = {
            "php.request-path-traversal": "PHP_DEFERRED_FILE",
            "php.request-unsafe-deserialization": "PHP_UNGUARDED_RESOURCE_OWNER",
        }.get(rule["id"])
        if local_label:
            for key, slot in (
                ("pattern-sources", "label"),
                ("pattern-sinks", "requires"),
            ):
                rule[key] = [
                    pattern for pattern in rule[key] if pattern.get(slot) != local_label
                ]
        rule.setdefault("options", {})["taint_interfile"] = True
        if not split or rule["id"] != inclusion:
            compiled.append(rule)
            continue
        sources, sinks = rule["pattern-sources"], rule["pattern-sinks"]
        if (
            {item.get("label") for item in sources} != set(labels)
            or {item.get("requires") for item in sinks} != set(labels)
            or any("requires" in item for item in sources)
            or rule.get("pattern-propagators")
        ):
            raise RuntimeAuditError("E_SEMGREP_RULESET", "PHP inclusion labels differ")
        compiled.extend(
            {
                **rule,
                "id": f"{inclusion}-{label.lower()}",
                "pattern-sources": [item for item in sources if item["label"] == label],
                "pattern-sinks": [item for item in sinks if item["requires"] == label],
            }
            for label in labels
        )
    if split:
        rule_ids.remove(inclusion)
        rule_ids.update(f"{inclusion}-{label.lower()}" for label in labels)
    raw = canonical_bytes({"rules": compiled})
    _semgrep_rule_inventory(raw, {**profile, "rule_ids": sorted(rule_ids)})
    Path(output).write_bytes(raw)


_OPENGREP_VERSIONS = frozenset({"1.15.0", "2.0.0", "2.1.0"})


def _php_interfile_flags(mode):
    depth, timeout, memory = {
        "pattern-php-interfile-extended": (8, 55, 1280),
        "pattern-php-interfile-wide": (8, 55, 1280),
    }.get(mode, (3, 30, 512))
    return (
        "--enable-interfile",
        f"--interfile-depth={depth}",
        f"--interfile-timeout={timeout}",
        f"--max-memory={memory}",
        "--jobs=1",
        "--exclude=*.blade.php",
    )


def _semgrep_rule_prefix(tool_version, *, mode=None):
    argv = [
        "/usr/bin/semgrep",
        "scan",
        "--json",
        "--strict",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--disable-nosem",
        "--no-rewrite-rule-ids",
        "--config",
    ]
    if tool_version in _OPENGREP_VERSIONS:
        argv[0] = "/usr/bin/opengrep"
        argv.remove("--metrics=off")
    if mode == "pattern-inventory":
        argv.insert(argv.index("--config"), "--x-ignore-semgrepignore-files")
    if tool_version == "2.0.0":
        argv[-1:-1] = _php_interfile_flags(mode)
    return argv


class _NativeRuleJsonPairs(list):
    pass


def _semgrep_rule_json(raw, tool_version):
    try:
        return audit_io.strict_json(raw)
    except RuntimeAuditError as exc:
        if tool_version != "2.1.0" or exc.code != "E_DUPLICATE_FIELD":
            raise

    def restore(value, path=()):
        if isinstance(value, _NativeRuleJsonPairs):
            items = [(key, restore(item, (*path, key))) for key, item in value]
            if (
                len(path) == 4
                and path[0] == "results"
                and isinstance(path[1], int)
                and path[2:] == ("extra", "metavars")
                and all(
                    key.startswith("$") and isinstance(item, dict)
                    for key, item in items
                )
            ):
                # OpenGrep 2.1 can emit multiple ordered bindings for one name.
                # Preserve every binding. Conflicting proof fields still fail closed.
                grouped = {}
                for key, binding in items:
                    grouped.setdefault(key, []).append(binding)
                return {
                    key: group[0] if len(group) == 1 else group
                    for key, group in grouped.items()
                }
            return audit_io._object(items)
        if isinstance(value, list):
            return [restore(item, (*path, index)) for index, item in enumerate(value)]
        return value

    try:
        decoded = restore(json.loads(raw, object_pairs_hook=_NativeRuleJsonPairs))
        return audit_io.strict_json(canonical_bytes(decoded))
    except (UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, RuntimeAuditError):
            raise
        raise RuntimeAuditError("E_REPORT_JSON", "invalid native rule JSON") from exc


def _semgrep_rule_groups(rules, lane, sources=None):
    groups = {index: [rule] for index, rule in enumerate(rules)}
    grouped_profile = (
        lane.get("mode") in {"pattern-inventory", "sink-coverage"}
        and lane["tool_version"] == "2.1.0"
    ) or (
        "runner_binding" in lane
        and lane.get("mode") == "pattern-limited"
        and lane["tool_version"] == "1.15.0"
    )
    if sources is None or not grouped_profile:
        return list(groups.items())

    empty = [
        index
        for index, rule in enumerate(rules)
        if not audit_io._semgrep_rule_sources(rule, sources)
    ]
    if len(empty) > 1:
        first, *rest = empty
        groups[first] = [rules[index] for index in empty]
        for index in rest:
            del groups[index]
    return list(groups.items())


_WINDOWS_RULE_OPTIONS = ("--jobs", "2", "--timeout", "30")
_WINDOWS_TIMED = ("--jobs", "6", "--timeout", "30", "--x-ignore-semgrepignore-files")


def _timed_rule_groups(rules, sources):
    """Only share a parse when every rule targets exactly the same files."""
    groups = {}
    for i, rule in enumerate(rules):
        paths = frozenset(audit_io._semgrep_rule_sources(rule, sources))
        groups.setdefault(paths, (i, []))[1].append(rule)
    return list(groups.values())


def _rule_times(row, count):
    for key in ("match_times", "parse_times"):
        values = row.get(key)
        if not isinstance(values, list) or len(values) != count:
            return False
        if not all(type(v) in (int, float) and 0 <= v < math.inf for v in values):
            return False
    return True


def _verify_rule_times(native, group, scanned, context):
    """Bind the native per-target timing matrix to every selected rule and path."""
    if native.get("skipped_rules", []) != []:
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "native engine skipped rules")
    timing = native.get("time")
    if not isinstance(timing, dict) or timing.get("rules") != [r["id"] for r in group]:
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "rule timing order differs")
    rows = timing.get("targets")
    if not isinstance(rows, list) or len(rows) != len(scanned):
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "rule timing coverage differs")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or not _rule_times(row, len(group)):
            raise RuntimeAuditError("E_SEMGREP_EXECUTION", "invalid rule timing vector")
        seen.add(_local_source_path(row.get("path"), scanned, context))
    if seen != scanned:
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "rule timing paths differ")


def _windows_rule_options(context):
    """Read scheduling options only from the profile bound to this executor."""
    if not context or context["path_flavor"] != "windows":
        return ()
    root = Path(context["tool_context"]["bundle_root"])
    if not (root / "profile.json").is_file():
        return ()
    profile = strict_json(
        audit_io.bound_bytes(
            root, {"path": "profile.json", "sha256": context["profile_sha256"]}
        )
    )
    argv = profile["commands"][0]["argv"]
    if profile["tool_version"] != "1.15.0" or "--jobs" not in argv:
        return ()

    _semgrep_challenge_command(profile, execution_context=context)
    if "--x-ignore-semgrepignore-files" in argv:
        return (*_WINDOWS_TIMED, "--time")
    return _WINDOWS_RULE_OPTIONS


def _native_batch_width(options, root):
    """Bound concurrent local commands without rewriting their signed arguments."""
    if not options:
        return 1
    from .worker_budget import machine_guidance

    guide = machine_guidance(root)
    jobs = int(options[options.index("--jobs") + 1])
    return max(1, min(3, guide["subprocess"], guide["effective_cpus"] // jobs))


def _ordered_rule_runs(groups, execute, parallel, cancelled, *, width=3):
    """Bound in-flight native calls and keep signed order even on fast completions."""
    if not parallel or len(groups) < 2:
        return [execute(item, None) for item in groups]
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    def guarded(item):
        try:
            return execute(item, barrier)
        except BaseException:
            barrier.abort()
            raise

    # Batches cap resource usage and prevent new work after a failed batch.
    results = []
    width = max(1, min(3, width))
    with ThreadPoolExecutor(max_workers=width, thread_name_prefix="cf-rule") as pool:
        for offset in range(0, len(groups), width):
            if cancelled is not None and cancelled.is_set():
                raise RuntimeAuditError("E_LOCAL_CANCELLED", "local lane cancelled")
            batch = groups[offset : offset + width]
            barrier = Barrier(len(batch))
            results.extend(pool.map(guarded, batch))
    return results


def _semgrep_rule_runs(
    profile,
    lane,
    source,
    scratch,
    rules,
    started,
    *,
    sources=None,
    execution_context=None,
    cancelled=None,
):
    from .runtime_audit_process import run_bounded_command

    execution_context = _local_execution_context(execution_context, lane)
    if execution_context:
        flavor = execution_context["path_flavor"]
        if _local_absolute_path(str(source), flavor) != _local_absolute_path(
            execution_context["source_root"], flavor
        ) or _local_absolute_path(str(scratch), flavor) != _local_absolute_path(
            execution_context["scratch_root"], flavor
        ):
            raise RuntimeAuditError(
                "E_LOCAL_CONTEXT", "actual source or scratch role differs"
            )
    deadline = started + lane["timeout_seconds"]
    scheduling = _windows_rule_options(execution_context)
    timed = "--time" in scheduling
    groups = (
        _timed_rule_groups(rules, sources)
        if timed
        else _semgrep_rule_groups(rules, lane, sources)
    )

    def execute(item, barrier):
        index, group = item
        rule = group[0]
        remaining = int(deadline - audit_io.time.monotonic())
        if remaining < 1:
            raise RuntimeAuditError(
                "E_ADAPTER_TIMEOUT", "Semgrep rule budget exhausted"
            )
        directory = scratch / f"semgrep-rule-{index}"
        directory.mkdir()
        config = canonical_bytes({"rules": group})
        config_path, report_path = directory / "rule.json", directory / "report.json"
        config_path.write_bytes(config)
        prefix = _semgrep_rule_prefix(
            profile.get("tool_version"), mode=lane.get("mode")
        )
        prefix[-1:-1] = scheduling
        argv = prefix + [
            str(config_path),
            "--json-output",
            str(report_path),
            str(source),
        ]
        argv[0] = profile["commands"][0]["argv"][0]
        options = (
            {"tool_context": execution_context["tool_context"]}
            if execution_context
            else {}
        )
        cwd = (
            Path(execution_context["tool_context"]["bundle_root"])
            if execution_context
            else source
        )
        if cancelled is not None:
            options["cancelled"] = cancelled
        if barrier is not None:
            options["native_barrier"] = barrier
        facts = run_bounded_command(argv, cwd, remaining, directory, **options)
        if audit_io._adapter_command_failed(facts, [0], deadline):
            error = RuntimeAuditError(
                "E_SEMGREP_EXECUTION", "native rule execution failed"
            )
            error.native_diagnostic = {
                "stage": "semgrep_rule_command",
                "rule_index": index,
                "rule_id": rule["id"],
                "argv_sha256": audit_io.digest(argv),
                "deadline_exhausted": audit_io.time.monotonic() > deadline,
                "process": facts,
            }
            raise error
        with audit_io.local_file(directory, "report.json").open("rb") as stream:
            raw = stream.read(audit_io.LIMIT + 1)
        report = _semgrep_rule_json(raw, profile["tool_version"])
        return {
            "rule_id": rule["id"],
            "rule_config_sha256": sha256_bytes(config),
            "rule_config_base64": base64.b64encode(config).decode("ascii"),
            "argv_sha256": audit_io.digest(argv),
            "argv": argv,
            "execution": facts,
            "native_report": report,
            "native_report_sha256": audit_io.digest(report),
            "raw_report_sha256": sha256_bytes(raw),
            "raw_report_base64": base64.b64encode(raw).decode("ascii"),
        }

    observations = _ordered_rule_runs(
        groups,
        execute,
        bool(scheduling),
        cancelled,
        width=_native_batch_width(scheduling, scratch),
    )
    version = 3 if timed else 2 if len(groups) < len(rules) else 1
    return {
        "schema": f"factory.semgrep-rule-execution.v{version}",
        "observations": observations,
    }


def _verify_semgrep_execution_facts(facts, timeout_seconds):
    _validate_runner_facts(facts, facts.get("timeout_seconds"))
    if facts["timeout_seconds"] > timeout_seconds:
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "rule exceeds signed budget")
    if audit_io._adapter_command_failed(facts, [0], float("inf")):
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "native rule did not complete")


def _semgrep_rule_exclusions(rule, eligible, lane):
    mode = lane.get("mode")
    sink_coverage = mode == "sink-coverage" and lane["tool_version"] == "2.1.0"
    php_interfile = (
        lane["tool_version"] == "2.0.0"
        and rule["languages"] == ["php"]
        and mode
        in {
            "pattern-limited",
            "pattern-php-interfile-extended",
            "pattern-php-interfile-wide",
        }
    )
    if not (sink_coverage or php_interfile):
        return set()
    paths = rule.get("paths")
    if not isinstance(paths, dict) or set(paths) != {"exclude"}:
        return set()
    globs = paths["exclude"]
    if not isinstance(globs, list) or not 0 < len(globs) <= 128:
        return set()
    patterns = []
    for glob in globs:
        if not isinstance(glob, str) or not glob.startswith("**/") or len(glob) > 256:
            return set()
        body = glob[3:].removesuffix("/**")
        if "**" in body or not re.fullmatch(
            r"[A-Za-z0-9.*_-]+(?:/[A-Za-z0-9.*_-]+)*", body
        ):
            return set()
        token = re.escape(body).replace(r"\*", "[^/]*")
        end = "/" if glob.endswith("/**") else "$"
        patterns.append(rf"(?:^|/){token}{end}")
    excluded = re.compile("|".join(patterns))
    return {path for path in eligible if excluded.search(path)}


def _verify_group_sources(native, group, lane, sources, timed, execution_context):
    """Bind coverage and per-rule timing to the exact selected source set."""
    expected = audit_io._semgrep_rule_sources(group[0], sources)
    excluded = _semgrep_rule_exclusions(group[0], expected, lane)
    scanned = audit_io._semgrep_scanned_sources(native, sources, lane)
    if scanned != expected - excluded or (not scanned and native.get("results") != []):
        raise RuntimeAuditError(
            "E_SEMGREP_EXECUTION", "native source execution differs"
        )
    if timed and scanned:
        _verify_rule_times(native, group, scanned, execution_context)
    return scanned, excluded


def verify_semgrep_rule_execution(
    evidence, lane, sources, report, *, execution_context=None
):
    """Replay findings from pinned rules and per-rule JSON."""

    execution_context = _local_execution_context(execution_context, lane)
    timed = "--time" in _windows_rule_options(execution_context)
    groups, observations = audit_io._semgrep_evidence_inputs(
        evidence, lane, sources, timed=timed
    )
    findings, dispositions = [], []
    for (index, group), observation in zip(groups, observations):
        audit_io._semgrep_observation_identity(
            group,
            observation,
            index,
            lane["tool_version"],
            mode=lane.get("mode"),
            execution_context=execution_context,
        )
        _verify_semgrep_execution_facts(
            observation["execution"], lane["timeout_seconds"]
        )
        native = observation["native_report"]
        if execution_context:
            native = _local_semgrep_report(native, sources, execution_context)
        scanned, excluded = _verify_group_sources(
            native, group, lane, sources, timed, execution_context
        )
        allowed = frozenset(rule["id"] for rule in group)
        findings.extend(audit_io._semgrep_json_findings(native, allowed, scanned))
        not_applicable_sources = sorted(set(sources) - scanned)
        dispositions.extend(
            {
                "rule_id": rule["id"],
                "executed_sources": sorted(scanned),
                "not_applicable_sources": not_applicable_sources,
                **({"policy_excluded_sources": sorted(excluded)} if excluded else {}),
                "native_report_sha256": observation["native_report_sha256"],
            }
            for rule in group
        )
    if execution_context:
        report = _local_semgrep_report(report, sources, execution_context)
    baseline = audit_io._semgrep_sarif_findings(report, lane["rule_ids"], sources)
    if sorted(findings) != sorted(baseline):
        raise RuntimeAuditError(
            "E_SEMGREP_EXECUTION", "per-rule findings contradict baseline"
        )
    dispositions.sort(key=lambda row: row["rule_id"])
    return {"state": "VERIFIED", "rules": dispositions, "findings": len(findings)}


def _semgrep_evidence_inputs(evidence, lane, sources, *, timed=False):
    if (
        not isinstance(evidence, dict)
        or set(evidence) != {"schema", "ruleset_base64", "observations"}
        or evidence["schema"]
        not in (
            "factory.semgrep-rule-execution.v1",
            "factory.semgrep-rule-execution.v2",
            "factory.semgrep-rule-execution.v3",
        )
    ):
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "native rule evidence missing")
    try:
        config = base64.b64decode(evidence["ruleset_base64"], validate=True)
    except (ValueError, TypeError) as exc:
        raise RuntimeAuditError("E_SEMGREP_RULESET", "invalid native ruleset") from exc
    rules, _inventory = audit_io._semgrep_rule_inventory(config, lane)
    if len(sources) > audit_io.INVENTORY_LIMIT:
        raise RuntimeAuditError(
            "E_SEMGREP_EXECUTION", "bounded source inventory required"
        )
    if timed != (evidence["schema"] == "factory.semgrep-rule-execution.v3"):
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "timed profile differs")
    grouped = evidence["schema"] == "factory.semgrep-rule-execution.v2"
    groups = (
        _timed_rule_groups(rules, sources)
        if timed
        else _semgrep_rule_groups(rules, lane, sources if grouped else None)
    )
    observations = evidence["observations"]
    if (
        not isinstance(observations, list)
        or len(observations) != len(groups)
        or (grouped and len(groups) == len(rules))
    ):
        raise RuntimeAuditError(
            "E_SEMGREP_EXECUTION", "rule observation inventory differs"
        )
    return groups, observations


def _semgrep_observation_identity(
    group, observation, index, tool_version, *, mode=None, execution_context=None
):
    fields = {
        "rule_id",
        "rule_config_sha256",
        "rule_config_base64",
        "argv_sha256",
        "argv",
        "execution",
        "native_report",
        "native_report_sha256",
        "raw_report_sha256",
        "raw_report_base64",
    }
    if not isinstance(observation, dict) or set(observation) != fields:
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "invalid native rule record")
    config = canonical_bytes({"rules": group})
    if observation["rule_id"] != group[0]["id"] or observation[
        "rule_config_sha256"
    ] != sha256_bytes(config):
        raise RuntimeAuditError("E_SEMGREP_RULESET", "isolated native rule differs")
    if observation["rule_config_base64"] != base64.b64encode(config).decode("ascii"):
        raise RuntimeAuditError("E_SEMGREP_RULESET", "native config bytes differ")
    for key in ("argv_sha256", "raw_report_sha256"):
        audit_io.require_digest(observation[key], key)
    if (
        audit_io.digest(observation["native_report"])
        != observation["native_report_sha256"]
    ):
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "native report digest differs")
    audit_io._semgrep_raw_bindings(
        observation, index, tool_version, mode=mode, execution_context=execution_context
    )


def _semgrep_raw_bindings(
    observation, index, tool_version, *, mode=None, execution_context=None
):
    argv = observation["argv"]
    prefix = _semgrep_rule_prefix(
        observation["native_report"].get("version"), mode=mode
    )
    if execution_context:
        _local_semgrep_raw_argv(observation, index, execution_context, prefix)
    else:
        size = len(prefix)
        if not isinstance(argv, list) or len(argv) != size + 4 or argv[:size] != prefix:
            raise RuntimeAuditError("E_SEMGREP_EXECUTION", "isolated command differs")
        config, report = PurePosixPath(argv[size]), PurePosixPath(argv[size + 2])
        if (
            argv[size + 1] != "--json-output"
            or argv[size + 3] != "/src"
            or config.name != "rule.json"
            or report.name != "report.json"
            or config.parent != report.parent
            or config.parent.name != f"semgrep-rule-{index}"
            or not config.is_absolute()
            or ".." in config.parts
            or not str(config).startswith("/tmp/factory-native-")
            or audit_io.digest(argv) != observation["argv_sha256"]
        ):
            raise RuntimeAuditError(
                "E_SEMGREP_EXECUTION", "native command binding differs"
            )
    encoded = observation["raw_report_base64"]
    if not isinstance(encoded, str) or len(encoded) > (audit_io.LIMIT + 2) // 3 * 4:
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "bounded raw report required")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as exc:
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "invalid raw report") from exc
    if (
        len(raw) > audit_io.LIMIT
        or sha256_bytes(raw) != observation["raw_report_sha256"]
        or _semgrep_rule_json(raw, tool_version) != observation["native_report"]
    ):
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "raw report binding differs")


def _local_semgrep_raw_argv(observation, index, context, prefix):
    prefix = list(prefix)
    prefix[0] = context["executable"]
    prefix[-1:-1] = _windows_rule_options(context)
    argv = observation["argv"]
    size = len(prefix)
    if not isinstance(argv, list) or len(argv) != size + 4 or argv[:size] != prefix:
        raise RuntimeAuditError("E_SEMGREP_EXECUTION", "local isolated command differs")
    flavor = context["path_flavor"]
    scratch = _local_absolute_path(context["scratch_root"], flavor)
    expected = scratch / f"semgrep-rule-{index}"
    if (
        argv[size + 1] != "--json-output"
        or argv[size + 3] != context["source_root"]
        or _local_absolute_path(argv[size], flavor) != expected / "rule.json"
        or _local_absolute_path(argv[size + 2], flavor) != expected / "report.json"
        or digest(argv) != observation["argv_sha256"]
    ):
        raise RuntimeAuditError(
            "E_SEMGREP_EXECUTION", "local execution role binding differs"
        )


def _local_provider_coverage_identity(lane):
    if "runner_binding" in lane:
        return {"runner_binding_sha256": digest(lane["runner_binding"])}
    return {
        "image_binding_sha256": sha256_bytes(str(lane.get("image", "")).encode("utf-8"))
    }


def _native_profile_coverage(
    execution,
    report,
    inventory,
    lane,
    profile,
    challenges,
    covered_obligations,
    *,
    execution_context=None,
):
    ledger = execution["ledger"]
    ledger_sha256 = execution["ledger_sha256"]
    rule_accounting = None
    native_source_inventory = None
    native_source_inventory_sha256 = None
    source_accounting = None
    if lane["engine"] == "gitleaks" and ledger is not None and ledger_sha256:
        audit_io._gitleaks_coverage_preflight(
            execution, report, inventory, lane, challenges, covered_obligations
        )
        (
            rule_accounting,
            native_source_inventory,
            native_source_inventory_sha256,
        ) = audit_io._gitleaks_ledger_matrix(
            ledger,
            ledger_sha256,
            lane,
            inventory,
            execution["rule_inventory"]["sha256"],
            execution["invocations"],
            execution["raw_report"],
        )
    errors = (
        []
        if lane["engine"] == "syft"
        and lane.get("native_artifact_roles") == ["sbom_json"]
        and not (
            covered_obligations or challenges["observations"] or challenges.get("gaps")
        )
        else ["NATIVE_SOURCE_ACCOUNTING_REQUIRED", "NATIVE_CHALLENGES_REQUIRED"]
    )
    if lane["engine"] == "gitleaks":
        errors = audit_io._gitleaks_coverage_errors(
            rule_accounting, challenges, covered_obligations
        )
    elif lane["engine"] == "trivy":
        errors = audit_io._trivy_coverage_errors(
            execution, report, inventory, lane, challenges, covered_obligations
        )
    elif lane["engine"] == "runtime" and profile["report_format"] == "runtime-junit":
        errors = audit_io._runtime_coverage_errors(
            report, inventory, lane, challenges, covered_obligations
        )
    elif execution.get("semgrep_rule_execution") is not None:
        source_accounting = audit_io._semgrep_source_accounting(
            execution, inventory, lane, execution_context=execution_context
        )
        required = {
            "NATIVE_CHALLENGES_REQUIRED": audit_io._gitleaks_challenges_complete(
                challenges, covered_obligations
            ),
            "NATIVE_SOURCE_ACCOUNTING_REQUIRED": source_accounting["state"]
            == "COMPLETE",
        }
        errors = [error for error, satisfied in required.items() if not satisfied]
    elif lane["engine"] == "osv":
        errors = _osv_lookup_binding_gaps(report, lane)
        if (
            audit_io._native_source_accounting(execution, report, inventory, lane)[
                "state"
            ]
            != "COMPLETE"
        ):
            errors.append("NATIVE_SOURCE_ACCOUNTING_REQUIRED")
        if not audit_io._osv_challenges_complete(challenges, covered_obligations):
            errors.append("NATIVE_CHALLENGES_REQUIRED")
    coverage = {
        "profile_sha256": (
            execution_context["profile_sha256"]
            if execution_context
            else audit_io.digest(profile)
        ),
        **_local_provider_coverage_identity(lane),
        "schema": "factory.deep-coverage.v1",
        "complete": not errors,
        "sources": {
            item["path"]: item["sha256"]
            for item in inventory["files"]
            if _lane_source_applies(item, lane)
        },
        "mode": lane["mode"],
        "fallback": False,
        "tool_version": profile["tool_version"],
        "ruleset_sha256": profile["ruleset_sha256"],
        "report_sha256": audit_io.digest(report),
        "native_report_sha256": audit_io.digest(execution["raw_report"]),
        "source_accounting": source_accounting
        or audit_io._native_source_accounting(
            execution,
            report,
            inventory,
            lane,
            **({"execution_context": execution_context} if execution_context else {}),
        ),
        "native_invocations": execution["invocations"],
        "invocation_sha256": audit_io.digest(execution["invocations"]),
        "version_probe": execution["version_probe"],
        "errors": errors,
        "obligations": covered_obligations,
        **(
            {"codeql_query_inventory": execution["codeql_query_inventory"]}
            if execution.get("codeql_query_inventory") is not None
            else {}
        ),
        **(
            {"codeql_query_execution": execution["codeql_query_execution"]}
            if execution.get("codeql_query_execution") is not None
            else {}
        ),
        **(
            {"codeql_source_execution": execution["codeql_source_execution"]}
            if execution.get("codeql_source_execution") is not None
            else {}
        ),
        **(
            {"semgrep_rule_execution": execution["semgrep_rule_execution"]}
            if execution.get("semgrep_rule_execution") is not None
            else {}
        ),
        **(
            {"trivy_rule_execution": execution["trivy_rule_execution"]}
            if execution.get("trivy_rule_execution") is not None
            else {}
        ),
        **(
            {"rule_inventory": execution["rule_inventory"]}
            if execution["rule_inventory"] is not None
            else {}
        ),
        **(
            {
                "candidate_sha256": inventory["candidate_sha256"],
                "native_rule_ledger_json": execution["ledger_json"],
                "native_rule_ledger_sha256": ledger_sha256,
                "native_source_inventory": inventory["files"]
                if ledger is not None
                else None,
                "native_source_inventory_sha256": native_source_inventory_sha256,
            }
            if ledger is not None
            else {}
        ),
        **({"rule_accounting": rule_accounting} if rule_accounting is not None else {}),
    }
    if lane["engine"] == "gitleaks":
        source_count = len(coverage["sources"])
        rule_count = len(lane["rule_ids"])
        audit_io._bounded_json_bytes(
            coverage,
            audit_io.NATIVE_COVERAGE_LIMIT,
            "E_GITLEAKS_LEDGER_SIZE",
            source_count,
            rule_count,
        )
    return coverage


def _codeql_native_blob(raw, maximum=67_108_864):
    if not isinstance(raw, bytes) or len(raw) > maximum:
        raise RuntimeAuditError("E_CODEQL_ARTIFACT", "native artifact budget exceeded")
    compressed = zlib.compress(raw)
    if len(compressed) > audit_io.NATIVE_COVERAGE_LIMIT:
        raise RuntimeAuditError(
            "E_CODEQL_ARTIFACT", "compressed artifact budget exceeded"
        )
    return {
        "encoding": "zlib-base64",
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "data": base64.b64encode(compressed).decode("ascii"),
    }


def _codeql_blob_bytes(blob, maximum=67_108_864):
    try:
        if not isinstance(blob, dict) or set(blob) != {
            "encoding",
            "bytes",
            "sha256",
            "data",
        }:
            raise ValueError("exact artifact fields required")
        size = require_int(blob["bytes"], "artifact bytes", minimum=0, maximum=maximum)
        seal = audit_io.require_digest(blob["sha256"], "artifact hash")
        if (
            blob["encoding"] != "zlib-base64"
            or not isinstance(blob["data"], str)
            or len(blob["data"]) > 4 * ((audit_io.NATIVE_COVERAGE_LIMIT + 2) // 3)
        ):
            raise ValueError("bounded compressed artifact required")
        compressed = base64.b64decode(blob["data"], validate=True)
        if len(compressed) > audit_io.NATIVE_COVERAGE_LIMIT:
            raise ValueError("compressed artifact budget exceeded")
        decoder = zlib.decompressobj()
        raw = decoder.decompress(compressed, size + 1)
        if (
            len(raw) != size
            or not decoder.eof
            or decoder.unconsumed_tail
            or decoder.unused_data
            or sha256_bytes(raw) != seal
        ):
            raise ValueError("native artifact bytes differ")
        return raw
    except (
        RuntimeAuditError,
        ValueError,
        TypeError,
        KeyError,
        zlib.error,
    ) as error:
        raise RuntimeAuditError(
            "E_CODEQL_ARTIFACT", "invalid retained native artifact"
        ) from error


_CODEQL_QUERY_EXECUTION_V1 = "factory.codeql-query-execution.v1"
_CODEQL_QUERY_EXECUTION_V2 = "factory.codeql-query-execution.v2"
_CODEQL_INFO_LIMIT = 65_536
# A full batch of maximum-size NUL-framed responses fits the process output budget.
_CODEQL_INFO_BATCH_SIZE = 125
_CODEQL_CSHARP_ARCHIVE_NORMALIZATION = "csharp-utf8-bom-v1"


def verify_codeql_retained_evidence(coverage, lane, required):
    """Verify native bytes. Replay opaque BQRS independently."""
    try:
        inventory, records = audit_io._codeql_retained_inventory(coverage, lane)
        execution = coverage["codeql_query_execution"]
        batched = execution["schema"] == _CODEQL_QUERY_EXECUTION_V2
        seen, total, metadata = set(), 0, []
        for record in records:
            rule_id = record["rule_id"]
            if (
                rule_id in seen
                or inventory["query_ids"].get(rule_id) != record["query_path"]
            ):
                raise ValueError("duplicate or unexpected query record")
            seen.add(rule_id)
            size, info = audit_io._codeql_verify_retained_query(
                record, inventory, batched=batched
            )
            total += size
            if batched:
                metadata.append(info)
            if total > 536_870_912:
                raise ValueError("aggregate native artifact budget exceeded")
        if batched:
            _codeql_verify_retained_sessions(execution, records, metadata)
        source = audit_io._codeql_verify_retained_source(
            coverage["codeql_source_execution"], required, lane=lane
        )
        return {
            "state": "REPLAY_REQUIRED",
            "queries": len(seen),
            "source_accounting": source,
        }
    except (
        RuntimeAuditError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
    ) as error:
        raise RuntimeAuditError(
            "E_CODEQL_ARTIFACT", "retained CodeQL evidence is unverified"
        ) from error


def _codeql_retained_inventory(coverage, lane):
    inventory = coverage["codeql_query_inventory"]
    audit_io.verify_codeql_query_selection(inventory)
    execution = coverage["codeql_query_execution"]
    if (
        execution["schema"]
        not in {_CODEQL_QUERY_EXECUTION_V1, _CODEQL_QUERY_EXECUTION_V2}
        or execution["query_inventory_sha256"] != inventory["query_inventory_sha256"]
        or execution["ruleset_sha256"] != lane["ruleset_sha256"]
        or execution["suite_sha256"] != inventory["suite_sha256"]
    ):
        raise ValueError("query execution inventory differs")
    records = execution["rules"]
    if (
        not isinstance(records, list)
        or len(records) != len(inventory["query_ids"])
        or lane["rule_ids"] != sorted(inventory["query_ids"])
    ):
        raise ValueError("complete native query records required")
    return inventory, records


def _codeql_verify_retained_query(record, inventory, *, batched=False):
    blobs = record["native_artifacts"]
    if set(blobs) != {"result", "info"}:
        raise ValueError("native query artifact roles differ")
    raw = audit_io._codeql_blob_bytes(blobs["result"])
    info = audit_io._codeql_blob_bytes(blobs["info"], _CODEQL_INFO_LIMIT)
    if (
        not raw
        or len(raw) != record["result_bytes"]
        or sha256_bytes(raw) != record["result_sha256"]
        or record["query_sha256"] != inventory["queries"][record["query_path"]]
        or record["result_path"] != audit_io._codeql_result_path(record["query_path"])
    ):
        raise ValueError("native result binding differs")
    if audit_io._codeql_result_sets(info) != record["result_sets"]:
        raise ValueError("native result metadata differs")
    if not batched:
        invocation = record["invocation"]
        audit_io._codeql_retained_invocation(invocation)
        if not _codeql_matching_stdout(info, invocation["execution"]):
            raise ValueError("native metadata stream differs")
    return len(raw), info


def _codeql_matching_stdout(raw, facts):
    return (
        len(raw) == facts["stdout_bytes"]
        and sha256_bytes(raw) == facts["stdout_sha256"]
    )


def _codeql_info_requests(database, paths):
    return b"".join(
        canonical_bytes(["bqrs", "info", f"{database}/{path}", "--format=json"]) + b"\0"
        for path in paths
    )


def _codeql_verify_retained_sessions(execution, records, metadata):
    database = require_str(execution["database"], "CodeQL database", maximum=4096)
    if not database.endswith("/codeql-db"):
        raise ValueError("invalid CodeQL batch database")
    if [row["rule_id"] for row in records] != sorted(row["rule_id"] for row in records):
        raise ValueError("CodeQL batch result order differs")
    starts = range(0, len(records), _CODEQL_INFO_BATCH_SIZE)
    sessions = execution["sessions"]
    if not isinstance(sessions, list) or len(sessions) != len(starts):
        raise ValueError("incomplete CodeQL batch sessions")
    for start, session in zip(starts, sessions, strict=True):
        end = start + _CODEQL_INFO_BATCH_SIZE
        invocation = session["invocation"]
        audit_io._codeql_retained_invocation(invocation)
        requests = _codeql_info_requests(
            database, (row["result_path"] for row in records[start:end])
        )
        responses = b"\0".join([*metadata[start:end], b""])
        if (
            invocation["argv"][1:] != ["execute", "cli-server"]
            or session["requests_sha256"] != sha256_bytes(requests)
            or not _codeql_matching_stdout(responses, invocation["execution"])
        ):
            raise ValueError("CodeQL batch request or response stream differs")


def _codeql_retained_invocation(invocation):
    facts = invocation["execution"]
    _validate_runner_facts(facts, facts["timeout_seconds"])
    if (
        invocation["argv_sha256"] != audit_io.digest(invocation["argv"])
        or facts["exit_code"] != 0
        or facts["timed_out"]
        or facts["launch_error"]
        or facts["output_limit_exceeded"]
        or facts["cleanup_confirmed"] is not True
        or facts.get("cancelled")
    ):
        raise ValueError("native invocation incomplete")


def _codeql_verify_retained_source(measurement, required, *, lane=None):
    blobs = measurement["native_artifacts"]
    if set(blobs) != {"query", "package", "result", "decoded", "archive", "info"}:
        raise ValueError("native source artifact roles differ")
    raw = {key: audit_io._codeql_blob_bytes(blob) for key, blob in blobs.items()}
    invocations = measurement["native_invocations"]
    if not isinstance(invocations, list) or len(invocations) != 3:
        raise ValueError("all source measurement steps required")
    for invocation in invocations:
        audit_io._codeql_retained_invocation(invocation)
    if invocations[-1]["execution"]["stdout_sha256"] != sha256_bytes(
        raw["info"]
    ) or invocations[-1]["execution"]["stdout_bytes"] != len(raw["info"]):
        raise ValueError("source metadata stream differs")
    audit_io.require_digest(measurement["archive_sha256"], "native archive hash")
    archive_field = (
        "archive_projection_sha256"
        if "archive_projection_sha256" in measurement
        else "archive_sha256"
    )
    for role, field in {
        "query": "query_sha256",
        "package": "package_sha256",
        "result": "result_sha256",
        "decoded": "decoded_sha256",
        "archive": archive_field,
    }.items():
        if sha256_bytes(raw[role]) != measurement[field]:
            raise ValueError("source artifact binding differs")
    rows = audit_io._codeql_parse_rows(raw["decoded"])
    if rows != measurement["rows"] or audit_io._codeql_result_sets(raw["info"]) != [
        {"name": "#select", "rows": len(rows), "columns": 3}
    ]:
        raise ValueError("native source rows differ")
    normalization = measurement.get("archive_normalization")
    if normalization is not None and (
        normalization != _CODEQL_CSHARP_ARCHIVE_NORMALIZATION
        or lane is None
        or lane.get("tool_version") != "2.27.1"
        or lane.get("languages") != ["csharp"]
    ):
        raise ValueError("unsupported source archive normalization")
    archived = audit_io._codeql_retained_archive(
        raw["archive"],
        measurement["archive_prefix"],
        required,
        allow_csharp_bom=normalization is not None,
    )
    if archived != measurement["archived_sources"]:
        raise ValueError("archived source bindings differ")
    inventory = {
        "files": [
            {"path": path, "sha256": seal, "language": "required"}
            for path, seal in required.items()
        ]
    }
    return audit_io._codeql_source_accounting(
        measurement, inventory, {"languages": ["required"]}
    )


def _codeql_archive_member_sha256(path, captured, seal, *, allow_csharp_bom):
    digest = sha256_bytes(captured)
    if allow_csharp_bom and digest != seal and path.lower().endswith(".cs"):
        # The pinned C# extractor archives decoded UTF-8 without its encoding marker.
        # Reconstruct only that exact prefix and prove it against the raw candidate.
        if sha256_bytes(b"\xef\xbb\xbf" + captured) == seal:
            return seal
    return digest


def _codeql_retained_archive(
    raw, prefix, required, *, copy_to=None, allow_csharp_bom=False
):
    if (
        not isinstance(prefix, str)
        or not prefix.endswith("/")
        or prefix.startswith("/")
        or "\\" in prefix
        or ".." in prefix.split("/")
    ):
        raise ValueError("canonical archive prefix required")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zipped:
            entries = zipped.infolist()
            if (
                len(entries) > 100_000
                or sum(item.file_size for item in entries) > 536_870_912
            ):
                raise ValueError("source archive budget exceeded")
            names = audit_io.Counter(item.filename for item in entries)
            archived = {}
            for path in sorted(required):
                name = prefix + audit_io.relative_path(path)
                if names[name] != 1:
                    continue
                with zipped.open(name) as member:
                    captured = member.read(audit_io.LIMIT + 1)
                if len(captured) > audit_io.LIMIT:
                    raise ValueError("source member budget exceeded")
                archived[path] = _codeql_archive_member_sha256(
                    path, captured, required[path], allow_csharp_bom=allow_csharp_bom
                )
                if copy_to is not None:
                    copy_to.writestr(
                        zipfile.ZipInfo(name),
                        captured,
                        compress_type=zipfile.ZIP_DEFLATED,
                    )
            return archived
    except (zipfile.BadZipFile, OSError, RuntimeError) as error:
        raise ValueError("invalid retained source archive") from error


def _codeql_source_measurement(profile, source, scratch, inventory, lane, deadline):
    remaining = int(deadline - audit_io.time.monotonic())
    if remaining < 1:
        raise RuntimeAuditError(
            "E_ADAPTER_TIMEOUT", "source evidence deadline exhausted"
        )
    library, query = audit_io._codeql_source_query(profile)
    directory = scratch / "source-evidence"
    directory.mkdir()
    pack = directory / "pack"
    pack.mkdir()
    package = (
        f"name: factory/{library}-source-accounting\nversion: 0.0.1\n"
        f"dependencies:\n  codeql/{library}-all: '*'\n"
    ).encode("utf-8")
    (pack / "sources.ql").write_bytes(query)
    (pack / "qlpack.yml").write_bytes(package)
    executable = profile["version_argv"][0]
    result, decoded = directory / "sources.bqrs", directory / "sources.json"
    argv = [
        [
            executable,
            "query",
            "run",
            str(pack / "sources.ql"),
            f"--database={scratch / 'codeql-db'}",
            f"--output={result}",
            "--search-path=/opt/codeql/codeql/qlpacks",
            "--threads=2",
            f"--ram={audit_io._codeql_ram_mib(lane)}",
        ],
        [
            executable,
            "bqrs",
            "decode",
            str(result),
            "--format=json",
            f"--output={decoded}",
        ],
        [executable, "bqrs", "info", str(result), "--format=json"],
    ]
    _, invocations = audit_io._codeql_steps_runner(
        [{"argv": command, "accepted_exit_codes": [0]} for command in argv],
        source,
        remaining,
        directory,
    )
    with audit_io.local_file(directory, decoded.name).open("rb") as stream:
        raw = read_bounded(stream, audit_io.NATIVE_COVERAGE_LIMIT)
    rows = audit_io._codeql_parse_rows(raw)
    with audit_io.local_file(directory / "step-2", "stdout.log").open("rb") as stream:
        info = stream.read(65_537)
    if audit_io._codeql_result_sets(info) != [
        {"name": "#select", "rows": len(rows), "columns": 3}
    ]:
        raise RuntimeAuditError("E_CODEQL_SOURCE", "source result metadata differs")
    with audit_io.local_file(directory, result.name).open("rb") as stream:
        binary = read_bounded(stream, 67_108_864)
    if not binary or len(binary) > 67_108_864:
        raise RuntimeAuditError("E_CODEQL_SOURCE", "source result budget exceeded")
    required = {
        item["path"]: item["sha256"]
        for item in inventory["files"]
        if _lane_source_applies(item, lane)
    }
    allow_csharp_bom = (
        library == "csharp"
        and lane["languages"] == ["csharp"]
        and profile.get("tool_version") == "2.27.1"
    )
    archived, archive_sha = audit_io._codeql_archived_sources(
        source, scratch, required, allow_csharp_bom=allow_csharp_bom
    )
    with audit_io.local_file(scratch / "codeql-db", "src.zip").open("rb") as stream:
        archive = read_bounded(stream, 67_108_864)
    if sha256_bytes(archive) != archive_sha:
        raise RuntimeAuditError("E_CODEQL_SOURCE", "source archive changed")
    prefix = source.resolve().as_posix().lstrip("/") + "/"
    projection = (
        {"archive_normalization": _CODEQL_CSHARP_ARCHIVE_NORMALIZATION}
        if allow_csharp_bom
        else {}
    )
    if len(archive) > audit_io.NATIVE_COVERAGE_LIMIT:
        import io
        import zipfile

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as retained:
            bindings = _codeql_retained_archive(
                archive,
                prefix,
                required,
                copy_to=retained,
                allow_csharp_bom=allow_csharp_bom,
            )
        if bindings != archived:
            raise RuntimeAuditError(
                "E_CODEQL_SOURCE", "projected source archive differs"
            )
        archive = buffer.getvalue()
        projection["archive_projection_sha256"] = sha256_bytes(archive)
    return {
        "schema": "factory.codeql-source-execution.v1",
        "rows": rows,
        "archived_sources": archived,
        "archive_sha256": archive_sha,
        "query_sha256": sha256_bytes(query),
        "package_sha256": sha256_bytes(package),
        "decoded_sha256": sha256_bytes(raw),
        "result_sha256": sha256_bytes(binary),
        "native_invocations": invocations,
        "archive_prefix": prefix,
        **projection,
        "native_artifacts": {
            "query": audit_io._codeql_native_blob(query),
            "package": audit_io._codeql_native_blob(package),
            "result": audit_io._codeql_native_blob(binary),
            "decoded": audit_io._codeql_native_blob(raw),
            "archive": audit_io._codeql_native_blob(archive),
            "info": audit_io._codeql_native_blob(info),
        },
    }


def _lane_source_applies(item: dict, lane: dict) -> bool:
    language = item["language"]
    if language not in lane["languages"]:
        return False
    if lane.get("engine") != "codeql" or language != "configuration":
        return True
    # In CodeQL, configuration denotes GitHub Actions workflows and metadata.
    parent, _, name = item["path"].rpartition("/")
    return name in {"action.yml", "action.yaml"} or (
        parent == ".github/workflows" and name.endswith((".yml", ".yaml"))
    )


def _codeql_source_accounting(measurement, inventory, lane):
    try:
        rows, archived = measurement["rows"], measurement["archived_sources"]
        if not isinstance(rows, dict) or not isinstance(archived, dict):
            raise ValueError("source evidence maps required")
        checks = {}
        for item in inventory["files"]:
            if _lane_source_applies(item, lane):
                path = audit_io.relative_path(item["path"])
                if path in checks:
                    raise ValueError("duplicate source inventory")
                seal = audit_io.require_digest(item["sha256"], "source hash")
                checks[path] = {
                    "state": audit_io._codeql_source_state(
                        rows.get(path), archived.get(path), seal
                    ),
                    "sha256": seal,
                }
        measured = sorted(
            path for path, item in checks.items() if item["state"] == "EXTRACTED"
        )
        missing = sorted(
            path for path, item in checks.items() if item["state"] == "NOT_EXTRACTED"
        )
        degraded = sorted(set(checks) - set(measured) - set(missing))
        unexpected = sorted(set(rows) - {item["path"] for item in inventory["files"]})
        return {
            "state": "COMPLETE"
            if checks and len(measured) == len(checks) and not unexpected
            else "INCOMPLETE",
            "checks": checks,
            "required_paths": sorted(checks),
            "measured_paths": measured,
            "missing_paths": missing,
            "degraded_paths": degraded,
            "unexpected_paths": unexpected,
            "claim_boundary": "Syntax model and parser diagnostics for candidate-bound archived source bytes; not runtime behavior or per-query source reachability.",
        }
    except (RuntimeAuditError, ValueError, TypeError, KeyError) as error:
        raise RuntimeAuditError(
            "E_CODEQL_SOURCE", "invalid source accounting evidence"
        ) from error


def _codeql_source_state(row, archived, seal):
    if row is None:
        return "NOT_EXTRACTED"
    nodes = require_int(
        row["syntax_nodes"], "syntax nodes", minimum=0, maximum=2**31 - 1
    )
    errors = require_int(
        row["parse_errors"], "parse errors", minimum=0, maximum=2**31 - 1
    )
    if errors:
        return "PARSE_ERROR"
    if not nodes:
        return "NO_SYNTAX_MODEL"
    if archived != seal:
        return "SOURCE_MISMATCH"
    return "EXTRACTED"


def _codeql_archived_sources(source, scratch, required, *, allow_csharp_bom=False):
    archive = audit_io.local_file(scratch / "codeql-db", "src.zip")
    with archive.open("rb") as stream:
        raw = read_bounded(stream, 67_108_864)
    if len(raw) > 67_108_864:
        raise RuntimeAuditError("E_CODEQL_SOURCE", "source archive budget exceeded")
    prefix = source.resolve().as_posix().lstrip("/") + "/"
    measured = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zipped:
            names = zipped.namelist()
            if len(names) > 100_000:
                raise RuntimeAuditError(
                    "E_CODEQL_SOURCE", "source archive entry budget exceeded"
                )
            member_counts = audit_io.Counter(names)
            for path, seal in required.items():
                name = prefix + audit_io.relative_path(path)
                if member_counts[name] != 1:
                    continue
                candidate = audit_io.bound_bytes(source, {"path": path, "sha256": seal})
                with zipped.open(name) as member:
                    captured = member.read(len(candidate) + 1)
                measured[path] = _codeql_archive_member_sha256(
                    path, captured, seal, allow_csharp_bom=allow_csharp_bom
                )
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError) as error:
        raise RuntimeAuditError(
            "E_CODEQL_SOURCE", "invalid native source archive"
        ) from error
    return measured, sha256_bytes(raw)


def _codeql_query_execution(profile, inventory, source, scratch, deadline):
    audit_io.verify_codeql_query_selection(inventory)
    database = scratch / "codeql-db"
    execution = {
        "schema": _CODEQL_QUERY_EXECUTION_V1,
        "ruleset_sha256": profile["ruleset_sha256"],
        "query_inventory_sha256": inventory["query_inventory_sha256"],
        "suite_sha256": inventory["suite_sha256"],
        "claim_boundary": "Native BQRS artifacts from the fresh database, including zero-row results; not per-source query coverage or detection accuracy.",
    }
    if profile.get("tool_version") == "2.27.1":
        records, sessions = _codeql_query_batches(
            profile, inventory, source, database, deadline
        )
        return {
            **execution,
            "schema": _CODEQL_QUERY_EXECUTION_V2,
            "rules": records,
            "sessions": sessions,
            "database": database.as_posix(),
        }
    return {
        **execution,
        "rules": _codeql_query_individual(
            profile, inventory, source, database, deadline
        ),
    }


def _codeql_query_individual(profile, inventory, source, database, deadline):
    from concurrent.futures import ThreadPoolExecutor

    records, total_bytes = [], 0
    ordered = sorted(inventory["query_ids"].items())
    with ThreadPoolExecutor(max_workers=2) as pool:
        for start in range(0, len(ordered), 2):
            batch = []
            for rule_id, query_path in ordered[start : start + 2]:
                result_path = audit_io._codeql_result_path(query_path)
                artifact = audit_io.local_file(database, result_path)
                with artifact.open("rb") as stream:
                    raw = read_bounded(stream, 67_108_864)
                total_bytes += len(raw)
                if not raw or len(raw) > 67_108_864 or total_bytes > 536_870_912:
                    raise RuntimeAuditError(
                        "E_CODEQL_EXECUTION", "result artifact budget exceeded"
                    )
                batch.append(
                    pool.submit(
                        audit_io._codeql_query_result_record,
                        profile,
                        source,
                        database.parent,
                        deadline,
                        rule_id,
                        query_path,
                        inventory["queries"][query_path],
                        result_path,
                        artifact,
                        raw,
                    )
                )
            records.extend(result.result() for result in batch)
    return records


def _codeql_query_batches(profile, inventory, source, database, deadline):
    records, sessions, budget = [], [], 536_870_912
    ordered = sorted(inventory["query_ids"].items())
    for start in range(0, len(ordered), _CODEQL_INFO_BATCH_SIZE):
        batch = []
        for rule, query in ordered[start : start + _CODEQL_INFO_BATCH_SIZE]:
            result = audit_io._codeql_result_path(query)
            with local_file(database, result).open("rb") as stream:
                raw = read_bounded(stream, min(budget, 67_108_864))
            if not raw or len(raw) > min(budget, 67_108_864):
                raise RuntimeAuditError(
                    "E_CODEQL_EXECUTION", "result artifact budget exceeded"
                )
            budget -= len(raw)
            batch.append((rule, query, result, len(raw), sha256_bytes(raw)))
        requests = _codeql_info_requests(database.as_posix(), (row[2] for row in batch))
        metadata, session = _codeql_run_info_batch(
            profile, source, database.parent, deadline, requests, len(batch), start
        )
        sessions.append(session)
        for (rule, query, result, size, seal), info in zip(
            batch, metadata, strict=True
        ):
            with local_file(database, result).open("rb") as stream:
                raw = stream.read(size + 1)
            if (len(raw), sha256_bytes(raw)) != (size, seal):
                raise RuntimeAuditError("E_CODEQL_EXECUTION", "result artifact changed")
            records.append(
                _codeql_result_record(
                    rule, query, inventory["queries"][query], result, raw, info
                )
            )
    return records, sessions


def _codeql_run_info_batch(profile, source, scratch, deadline, requests, count, start):
    directory = scratch / f"query-batch-{start}"
    directory.mkdir()
    return _codeql_run_session(
        profile,
        source,
        directory,
        deadline,
        requests,
        (_CODEQL_INFO_LIMIT,) * count,
    )


def _codeql_run_session(profile, source, directory, deadline, requests, limits):
    from .runtime_audit_process import run_bounded_command

    remaining = int(deadline - audit_io.time.monotonic())
    if remaining < 1:
        raise RuntimeAuditError(
            "E_ADAPTER_TIMEOUT", "query evidence deadline exhausted"
        )
    out = directory / "stdout.bin"
    argv = [profile["version_argv"][0], "execute", "cli-server"]
    facts = run_bounded_command(
        argv, source, remaining, directory, stdout_path=out, stdin_data=requests
    )
    _validate_runner_facts(facts, remaining)
    if audit_io._adapter_command_failed(facts, [0], deadline):
        raise RuntimeAuditError("E_CODEQL_EXECUTION", "native CodeQL session failed")
    with local_file(directory, out.name).open("rb") as stream:
        raw = stream.read(sum(limits) + len(limits) + 1)
    if not _codeql_matching_stdout(raw, facts):
        raise RuntimeAuditError("E_CODEQL_EXECUTION", "native CodeQL stream differs")
    frames = raw.split(b"\0")
    if (
        len(frames) != len(limits) + 1
        or frames[-1]
        or any(not 0 < len(frame) <= limit for frame, limit in zip(frames[:-1], limits))
    ):
        raise RuntimeAuditError(
            "E_CODEQL_EXECUTION", "native CodeQL frame count or size differs"
        )
    return frames[:-1], {
        "requests_sha256": sha256_bytes(requests),
        "invocation": {"argv": argv, "argv_sha256": digest(argv), "execution": facts},
    }


def _codeql_query_result_record(
    profile,
    source,
    scratch,
    deadline,
    rule_id,
    query_path,
    query_sha,
    result_path,
    artifact,
    raw,
):
    from .runtime_audit_process import run_bounded_command

    remaining = int(deadline - audit_io.time.monotonic())
    if remaining < 1:
        raise RuntimeAuditError(
            "E_ADAPTER_TIMEOUT", "query evidence deadline exhausted"
        )
    directory = scratch / ("query-evidence-" + sha256_bytes(rule_id.encode())[:16])
    directory.mkdir()
    out = directory / "stdout.json"
    argv = [profile["version_argv"][0], "bqrs", "info", str(artifact), "--format=json"]
    facts = run_bounded_command(argv, source, remaining, directory, stdout_path=out)
    _validate_runner_facts(facts, remaining)
    if audit_io._adapter_command_failed(facts, [0], deadline):
        raise RuntimeAuditError("E_CODEQL_EXECUTION", "native result inspection failed")
    with audit_io.local_file(directory, out.name).open("rb") as stream:
        info = stream.read(65_537)
    if not _codeql_matching_stdout(info, facts):
        raise RuntimeAuditError("E_CODEQL_EXECUTION", "result info bytes differ")
    with audit_io.local_file(artifact.parent, artifact.name).open("rb") as stream:
        current = stream.read(len(raw) + 1)
    if current != raw:
        raise RuntimeAuditError("E_CODEQL_EXECUTION", "result artifact changed")
    return {
        **_codeql_result_record(rule_id, query_path, query_sha, result_path, raw, info),
        "invocation": {
            "argv": argv,
            "argv_sha256": audit_io.digest(argv),
            "execution": facts,
        },
    }


def _codeql_result_record(rule_id, query_path, query_sha, result_path, raw, info):
    return {
        "rule_id": rule_id,
        "query_path": query_path,
        "query_sha256": query_sha,
        "result_path": result_path,
        "result_sha256": sha256_bytes(raw),
        "result_bytes": len(raw),
        "result_sets": audit_io._codeql_result_sets(info),
        "native_artifacts": {
            "result": audit_io._codeql_native_blob(raw),
            "info": audit_io._codeql_native_blob(info),
        },
    }


def _codeql_steps_facts(invocations, streams, started, budget, expected_steps=3):
    if expected_steps not in (1, 2, 3) or len(invocations) != expected_steps:
        raise RuntimeAuditError("E_CODEQL_CHALLENGE", "all native steps required")
    return dict(
        exit_code=invocations[-1]["execution"]["exit_code"],
        timed_out=False,
        timeout_seconds=budget,
        duration_ms=int((audit_io.time.monotonic() - started) * 1000),
        launch_error=False,
        output_limit_exceeded=False,
        cleanup_confirmed=True,
        stdout_sha256=sha256_bytes(bytes(streams["stdout"])),
        stdout_bytes=len(streams["stdout"]),
        stderr_sha256=sha256_bytes(bytes(streams["stderr"])),
        stderr_bytes=len(streams["stderr"]),
    )


def _native_source_accounting(
    execution, report, inventory, lane, *, execution_context=None
):
    if lane.get("engine") == "syft":
        from .deep_audit_sarif import _execution_syft, _native_syft_accounting

        sources = {item["path"]: item["sha256"] for item in inventory["files"]}
        _execution_syft(report, lane, sources)
        return _native_syft_accounting(
            report, audit_io._trivy_source_map(inventory, lane)
        )
    if lane.get("engine") == "osv":
        return _osv_source_accounting(
            report, audit_io._trivy_source_map(inventory, lane), lane.get("mode")
        )
    if execution.get("codeql_source_execution") is not None:
        return audit_io._codeql_source_accounting(
            execution["codeql_source_execution"], inventory, lane
        )
    if execution.get("semgrep_rule_execution") is not None:
        return audit_io._semgrep_source_accounting(
            execution, inventory, lane, execution_context=execution_context
        )
    if lane.get("engine") == "trivy":
        try:
            return audit_io.verify_trivy_rule_execution(
                execution["trivy_rule_execution"],
                lane,
                audit_io._trivy_source_map(inventory, lane),
                report,
            )
        except (KeyError, RuntimeAuditError, TypeError, ValueError):
            return {"state": "INCOMPLETE", "checks": {}, "findings": 0}
    return audit_io._native_runtime_accounting(report, inventory, lane)


def _check_script_scope(rules, inventory):
    """Text rules can only account for scripts identified by the captured bytes."""
    for rule in rules:
        if rule["rule_id"] != "script.dynamic-evaluation":
            continue
        scripts = {
            item["path"]
            for item in inventory["files"]
            if item["language"] in {"shell", "powershell"}
        }
        if set(rule["executed_sources"]) != scripts:
            raise RuntimeAuditError("E_SEMGREP_EXECUTION", "script inventory differs")


def _semgrep_source_accounting(
    execution, inventory, lane, *, execution_context=None, rule_sources=None
):
    sources = {item["path"]: item["sha256"] for item in inventory["files"]}
    checked = audit_io.verify_semgrep_rule_execution(
        execution["semgrep_rule_execution"],
        lane,
        sources,
        execution["raw_report"],
        execution_context=execution_context,
    )
    _check_script_scope(checked["rules"], inventory)
    if rule_sources is not None:
        rule_sources.update(
            (rule["rule_id"], rule["executed_sources"]) for rule in checked["rules"]
        )
    measured = set().union(
        *(set(rule["executed_sources"]) for rule in checked["rules"])
    )
    required = {
        item["path"]
        for item in inventory["files"]
        if item["language"] in lane["languages"]
    }
    measured.intersection_update(required)
    policy_excluded = (
        required.intersection(
            path
            for rule in checked["rules"]
            for path in rule.get("policy_excluded_sources", ())
        )
        - measured
        if measured & required
        else set()
    )
    # A rule exclusion explains a gap. It never shrinks the source inventory.
    missing = sorted(required - measured)
    unexplained = set(missing) - policy_excluded
    blade_gap = (
        lane.get("tool_version") == "2.0.0"
        and "php" in lane["languages"]
        and all(path.lower().endswith(".blade.php") for path in unexplained)
    )
    if unexplained and not blade_gap:
        raise RuntimeAuditError(
            "E_SEMGREP_EXECUTION", "native source accounting incomplete"
        )
    return {
        "state": "INCOMPLETE" if missing else "COMPLETE",
        "required_paths": sorted(required),
        "measured_paths": sorted(measured),
        "missing_paths": missing,
        **(
            {"policy_excluded_paths": sorted(policy_excluded)}
            if policy_excluded
            else {}
        ),
        "rule_execution_sha256": audit_io.digest(checked),
    }


def _runtime_coverage_errors(report, inventory, lane, challenges, obligations):
    errors = []
    source_state = audit_io._native_runtime_accounting(report, inventory, lane)["state"]
    if source_state != "COMPLETE":
        errors.append("NATIVE_SOURCE_ACCOUNTING_REQUIRED")
    if not audit_io._gitleaks_challenges_complete(challenges, obligations):
        errors.append("NATIVE_CHALLENGES_REQUIRED")
    return errors


def _trivy_coverage_errors(execution, report, inventory, lane, challenges, obligations):
    errors = []
    evidence = execution.get("trivy_rule_execution")
    if evidence is None or not lane.get("native_policy"):
        errors.append("NATIVE_SOURCE_ACCOUNTING_REQUIRED")
    else:
        try:
            audit_io.verify_trivy_rule_execution(
                evidence,
                lane,
                audit_io._trivy_source_map(inventory, lane),
                report,
            )
        except (RuntimeAuditError, ValueError, TypeError, KeyError):
            errors.append("NATIVE_SOURCE_ACCOUNTING_INVALID")
    if not audit_io._gitleaks_challenges_complete(challenges, obligations):
        errors.append("NATIVE_CHALLENGES_REQUIRED")
    return errors


def _trivy_challenge_evidence(
    config, ignore, sources, paired, observation, source_root
):
    sarif_raw = paired.get("sarif_raw")
    json_raw = paired.get("json_raw")
    if not isinstance(sarif_raw, bytes) or not isinstance(json_raw, bytes):
        raise RuntimeAuditError("E_TRIVY_EXECUTION", "paired native output is missing")
    artifact_rows = observation.get("execution", {}).get("native_artifacts", [])
    policy = next(
        (item for item in artifact_rows if item.get("kind") == "policy_inventory"), None
    )
    if (
        not isinstance(policy, dict)
        or policy.get("sha256") != sha256_bytes(json_raw)
        or policy.get("bytes") != len(json_raw)
    ):
        raise RuntimeAuditError(
            "E_TRIVY_EXECUTION", "native policy artifact binding differs"
        )
    source_bytes = audit_io._trivy_source_bytes(source_root, sources)
    native = audit_io.strict_json(json_raw)
    return {
        "schema": "factory.trivy-rule-execution.v1",
        "config_base64": base64.b64encode(config).decode("ascii"),
        "ignore_base64": base64.b64encode(ignore).decode("ascii"),
        "sources": sources,
        "source_bytes_base64": {
            path: base64.b64encode(raw).decode("ascii")
            for path, raw in sorted(source_bytes.items())
        },
        "target_bindings": audit_io._trivy_target_bindings(
            native, sources, source_bytes
        ),
        "observations": [
            audit_io._trivy_observation(
                "sarif", paired["sarif_argv"], paired["sarif_facts"], sarif_raw
            ),
            audit_io._trivy_observation(
                "json", paired["json_argv"], paired["json_facts"], json_raw
            ),
        ],
    }


def _gitleaks_coverage_errors(accounting, challenges, obligations):
    errors = []
    if not audit_io._gitleaks_accounting_complete(accounting):
        errors.append("NATIVE_SOURCE_ACCOUNTING_REQUIRED")
    if not audit_io._gitleaks_challenges_complete(challenges, obligations):
        errors.append("NATIVE_CHALLENGES_REQUIRED")
    return errors


def _gitleaks_accounting_complete(accounting):
    if not isinstance(accounting, dict) or not isinstance(
        accounting.get("rules"), list
    ):
        return False
    return all(
        isinstance(rule, dict)
        and isinstance(rule.get("sources"), list)
        and bool(rule["sources"])
        and all(row.get("disposition") == "executed" for row in rule["sources"])
        for rule in accounting["rules"]
    )


def _semgrep_fixture_binding(manifest, obligation, source, fixture_path):
    obligation_paths = set(obligation.get("paths", []))
    if (
        not isinstance(manifest, dict)
        or not manifest
        or fixture_path not in obligation_paths
        or fixture_path not in manifest
        or not set(manifest) <= obligation_paths
    ):
        raise RuntimeAuditError(
            "E_CHALLENGE_BINDING",
            "fixture paths must be a bound subset of obligation paths",
        )
    for path, source_sha in manifest.items():
        audit_io.bound_bytes(
            source, {"path": audit_io.relative_path(path), "sha256": source_sha}
        )


def _gitleaks_preflight(inventory, lane, contract):
    source_count = sum(
        item["language"] in lane["languages"] for item in inventory["files"]
    )
    rule_count = len(lane["rule_ids"])
    pairs = source_count * rule_count
    per_pair = (
        768
        + max(
            (audit_io._json_string_size(item["path"]) for item in inventory["files"]),
            default=0,
        )
        + max(
            (audit_io._json_string_size(rule) for rule in lane["rule_ids"]),
            default=0,
        )
    )
    estimate = pairs * per_pair + audit_io._json_size_upper_bound(inventory["files"])
    if pairs > 200_000 or estimate > audit_io.NATIVE_COVERAGE_LIMIT:
        audit_io._native_budget_error(
            "E_GITLEAKS_LEDGER_SIZE",
            source_count,
            rule_count,
            estimate,
            audit_io.NATIVE_COVERAGE_LIMIT,
        )
    audit_io._gitleaks_obligations(contract, lane)
