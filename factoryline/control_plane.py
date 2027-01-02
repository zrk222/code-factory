"""Local-first tenant-scoped evidence control-plane primitives.

This persistent SQLite store remains the policy boundary for hosted and SCM
adapters.  It is distinct from the read-only mission-control summary.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import uuid
from typing import Any, Iterable
from . import utc_iso as _now
from . import CodedRuntimeError
from typing import Callable
from urllib.parse import unquote, urlsplit


CONTROL_PLANE_SCHEMA = "factory.control-plane.v1"
EVIDENCE_SCHEMA = "factory.evidence.record.v1"
AUDIT_SCHEMA = "factory.audit.event.v1"
APPROVAL_SCHEMA = "factory.approval.request.v1"


class ControlPlaneError(CodedRuntimeError):
    """Structured, fail-closed control-plane error."""


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str
    roles: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.subject.strip():
            raise ControlPlaneError(
                "E_IDENTITY_REQUIRED", "principal subject is required"
            )
        if not self.tenant_id.strip():
            raise ControlPlaneError(
                "E_TENANT_REQUIRED", "principal tenant_id is required"
            )


def _required_claim(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ControlPlaneError(
            "E_IDENTITY_CLAIM", f"verified claim {name} is required"
        )
    return value.strip()


def roles_from_groups(
    groups: Iterable[str], role_map: dict[str, str]
) -> tuple[str, ...]:
    """Map verified directory groups to a sorted, deduplicated role tuple."""
    roles = {
        role_map[group]
        for group in groups
        if group in role_map and role_map[group].strip()
    }
    if not roles:
        raise ControlPlaneError(
            "E_NO_ROLE", "verified identity has no mapped factory role"
        )
    return tuple(sorted(roles))


def principal_from_verified_oidc(
    claims: dict[str, Any],
    *,
    expected_issuer: str,
    role_map: dict[str, str],
) -> Principal:
    """Build a tenant principal from already verified OIDC claims, failing closed."""
    if claims.get("signature_verified") is not True:
        raise ControlPlaneError(
            "E_UNVERIFIED_IDENTITY", "OIDC claims must be verified before authorization"
        )
    issuer = _required_claim(claims.get("iss"), "iss")
    if issuer != expected_issuer:
        raise ControlPlaneError("E_IDENTITY_ISSUER", "OIDC issuer is not trusted")
    tenant_id = _required_claim(claims.get("tenant_id"), "tenant_id")
    subject = _required_claim(claims.get("sub"), "sub")
    groups = claims.get("groups", [])
    if not isinstance(groups, list) or not all(
        isinstance(group, str) for group in groups
    ):
        raise ControlPlaneError("E_IDENTITY_CLAIM", "groups must be a list of strings")
    return Principal(
        subject=subject, tenant_id=tenant_id, roles=roles_from_groups(groups, role_map)
    )


ROLE_ACTIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"evidence.read", "evidence.list", "audit.verify"}),
    "operator": frozenset(
        {
            "evidence.read",
            "evidence.list",
            "evidence.write",
            "approval.request",
            "repair.execute",
            "audit.verify",
        }
    ),
    "approver": frozenset(
        {"evidence.read", "evidence.list", "approval.decide", "audit.verify"}
    ),
    "admin": frozenset(
        {
            "evidence.read",
            "evidence.list",
            "evidence.write",
            "approval.request",
            "approval.decide",
            "repair.execute",
            "audit.verify",
        }
    ),
    "platform_admin": frozenset(
        {
            "evidence.read",
            "evidence.list",
            "evidence.write",
            "approval.request",
            "approval.decide",
            "audit.verify",
        }
    ),
}


def canonical_json(value: Any) -> bytes:
    """Serialize a JSON-compatible value into stable bytes for evidence hashing."""
    try:
        return json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ControlPlaneError(
            "E_NON_CANONICAL_DATA", f"value is not canonical JSON: {exc}"
        ) from exc


def sha256(value: bytes) -> str:
    """Return the lowercase SHA-256 digest that binds the supplied byte string."""
    return hashlib.sha256(value).hexdigest()


def authorize(principal: Principal, action: str, tenant_id: str) -> None:
    """Fail closed unless a tenant-scoped principal owns the requested action."""
    if not tenant_id.strip():
        raise ControlPlaneError("E_TENANT_REQUIRED", "resource tenant_id is required")
    allowed = frozenset().union(
        *(ROLE_ACTIONS.get(role, frozenset()) for role in principal.roles)
    )
    if action not in allowed:
        raise ControlPlaneError(
            "E_ACTION_DENIED",
            f"action {action!r} is not granted to {principal.subject!r}",
        )
    is_platform = "platform_admin" in principal.roles and principal.tenant_id == "*"
    if principal.tenant_id != tenant_id and not is_platform:
        raise ControlPlaneError(
            "E_TENANT_BOUNDARY", "principal cannot access another tenant"
        )


class EvidenceStore:
    """Durable evidence and approval store with a hash-linked audit trail."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _initialize(self) -> None:
        with self._connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS evidence (
                  evidence_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                  payload_json TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                  schema TEXT NOT NULL, subject_digest TEXT, policy_digest TEXT,
                  verdict TEXT NOT NULL, created_at TEXT NOT NULL, inserted_by TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS evidence_tenant_created ON evidence(tenant_id, created_at, evidence_id);
                CREATE TABLE IF NOT EXISTS approvals (
                  approval_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                  evidence_id TEXT NOT NULL REFERENCES evidence(evidence_id), requester TEXT NOT NULL,
                  reason TEXT NOT NULL, status TEXT NOT NULL, requested_at TEXT NOT NULL,
                  decided_at TEXT, approver TEXT, decision_reason TEXT
                );
                CREATE INDEX IF NOT EXISTS approvals_tenant_status ON approvals(tenant_id, status, requested_at, approval_id);
                CREATE TABLE IF NOT EXISTS workflow_approval_uses (
                  approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id),
                  tenant_id TEXT NOT NULL, fingerprint TEXT NOT NULL, consumed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                  sequence INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
                  action TEXT NOT NULL, actor TEXT NOT NULL, resource_id TEXT NOT NULL,
                  payload_json TEXT NOT NULL, previous_hash TEXT NOT NULL,
                  event_hash TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS audit_tenant_sequence ON audit_events(tenant_id, sequence);
                """
            )

    @staticmethod
    def _row_payload(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "schema": EVIDENCE_SCHEMA,
            "evidence_id": row["evidence_id"],
            "tenant_id": row["tenant_id"],
            "payload": json.loads(row["payload_json"]),
            "payload_sha256": row["payload_sha256"],
            "subject_digest": row["subject_digest"],
            "policy_digest": row["policy_digest"],
            "verdict": row["verdict"],
            "created_at": row["created_at"],
            "inserted_by": row["inserted_by"],
        }

    def _audit(
        self,
        db: sqlite3.Connection,
        *,
        tenant_id: str,
        action: str,
        actor: str,
        resource_id: str,
        payload: dict[str, Any],
    ) -> None:
        created_at = _now()
        payload_json = canonical_json(payload).decode("utf-8")
        previous = db.execute(
            "SELECT event_hash FROM audit_events WHERE tenant_id = ? ORDER BY sequence DESC LIMIT 1",
            (tenant_id,),
        ).fetchone()
        previous_hash = previous["event_hash"] if previous else ""
        db.execute(
            "INSERT INTO audit_events (tenant_id, action, actor, resource_id, payload_json, previous_hash, event_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                tenant_id,
                action,
                actor,
                resource_id,
                payload_json,
                previous_hash,
                "pending",
                created_at,
            ),
        )
        sequence = int(db.execute("SELECT last_insert_rowid()").fetchone()[0])
        event = {
            "schema": AUDIT_SCHEMA,
            "sequence": sequence,
            "tenant_id": tenant_id,
            "action": action,
            "actor": actor,
            "resource_id": resource_id,
            "payload": payload,
            "previous_hash": previous_hash,
            "created_at": created_at,
        }
        hash_values = (sha256(canonical_json(event)), sequence)
        db.execute(
            "UPDATE audit_events SET event_hash = ? WHERE sequence = ?",
            hash_values,
        )

    def put(
        self,
        principal: Principal,
        payload: dict[str, Any],
        *,
        evidence_id: str | None = None,
    ) -> dict[str, Any]:
        """Persist immutable tenant evidence and append its writer to the audit chain."""
        if not isinstance(payload, dict):
            raise ControlPlaneError(
                "E_INVALID_EVIDENCE", "evidence payload must be a JSON object"
            )
        tenant_id = str(payload.get("tenant_id", ""))
        authorize(principal, "evidence.write", tenant_id)
        schema = str(payload.get("schema", ""))
        if not schema.startswith("factory."):
            raise ControlPlaneError(
                "E_INVALID_EVIDENCE", "evidence schema must start with factory."
            )
        evidence_id = evidence_id or uuid.uuid4().hex
        payload_bytes = canonical_json(payload)
        digest, created_at = sha256(payload_bytes), _now()
        verdict = str(payload.get("verdict", payload.get("ok", "UNKNOWN")))
        with self._connect() as db:
            existing = db.execute(
                "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
            if existing:
                if (
                    existing["tenant_id"] != tenant_id
                    or existing["payload_sha256"] != digest
                ):
                    raise ControlPlaneError(
                        "E_EVIDENCE_IMMUTABLE",
                        "evidence id is already bound to different content",
                    )
                return self._row_payload(existing)
            evidence_values = (
                evidence_id,
                tenant_id,
                payload_bytes.decode("utf-8"),
                digest,
                schema,
                payload.get("subject_digest"),
                payload.get("policy_sha256", payload.get("policy_digest")),
                verdict,
                created_at,
                principal.subject,
            )
            db.execute(
                "INSERT INTO evidence (evidence_id, tenant_id, payload_json, payload_sha256, schema, subject_digest, policy_digest, verdict, created_at, inserted_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                evidence_values,
            )
            self._audit(
                db,
                tenant_id=tenant_id,
                action="evidence.write",
                actor=principal.subject,
                resource_id=evidence_id,
                payload={"payload_sha256": digest, "verdict": verdict},
            )
            return self._row_payload(
                db.execute(
                    "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
                ).fetchone()
            )

    def get(
        self, principal: Principal, tenant_id: str, evidence_id: str
    ) -> dict[str, Any]:
        """Return exactly one evidence record after tenant and role authorization."""
        authorize(principal, "evidence.read", tenant_id)
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM evidence WHERE evidence_id = ? AND tenant_id = ?",
                (evidence_id, tenant_id),
            ).fetchone()
            if not row:
                raise ControlPlaneError("E_NOT_FOUND", "evidence not found")
            return self._row_payload(row)

    def list(self, principal: Principal, tenant_id: str) -> list[dict[str, Any]]:
        """List only the evidence records visible inside the requested tenant boundary."""
        authorize(principal, "evidence.list", tenant_id)
        with self._connect() as db:
            return [
                self._row_payload(row)
                for row in db.execute(
                    "SELECT * FROM evidence WHERE tenant_id = ? ORDER BY created_at, evidence_id",
                    (tenant_id,),
                ).fetchall()
            ]

    def request_approval(
        self, principal: Principal, tenant_id: str, evidence_id: str, reason: str
    ) -> dict[str, Any]:
        """Create a review-required approval record bound to existing tenant evidence."""
        authorize(principal, "approval.request", tenant_id)
        if not reason.strip():
            raise ControlPlaneError("E_REASON_REQUIRED", "approval reason is required")
        with self._connect() as db:
            if not db.execute(
                "SELECT evidence_id FROM evidence WHERE evidence_id = ? AND tenant_id = ?",
                (evidence_id, tenant_id),
            ).fetchone():
                raise ControlPlaneError("E_NOT_FOUND", "evidence not found")
            approval_id, requested_at = uuid.uuid4().hex, _now()
            request_values = (
                approval_id,
                tenant_id,
                evidence_id,
                principal.subject,
                reason.strip(),
                requested_at,
            )
            db.execute(
                "INSERT INTO approvals (approval_id, tenant_id, evidence_id, requester, reason, status, requested_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)",
                request_values,
            )
            self._audit(
                db,
                tenant_id=tenant_id,
                action="approval.request",
                actor=principal.subject,
                resource_id=approval_id,
                payload={"evidence_id": evidence_id, "reason": reason.strip()},
            )
            return dict(
                db.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
            )

    def get_approval(
        self,
        principal: Principal,
        tenant_id: str,
        approval_id: str,
        *,
        allow_requester: bool = False,
    ) -> dict[str, Any]:
        """Read one tenant approval request without changing its review state."""
        authorize(principal, "evidence.read", tenant_id)
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM approvals WHERE approval_id = ? AND tenant_id = ?",
                (approval_id, tenant_id),
            ).fetchone()
            if not row:
                raise ControlPlaneError("E_NOT_FOUND", "approval request not found")
            return dict(row)

    def decide_approval(
        self,
        principal: Principal,
        tenant_id: str,
        approval_id: str,
        decision: str,
        reason: str,
    ) -> dict[str, Any]:
        """Record one authorized, non-self terminal decision in the audit chain."""
        authorize(principal, "approval.decide", tenant_id)
        decision = decision.strip().lower()
        if decision not in {"approved", "rejected"}:
            raise ControlPlaneError(
                "E_INVALID_DECISION", "decision must be approved or rejected"
            )
        if not reason.strip():
            raise ControlPlaneError("E_REASON_REQUIRED", "decision reason is required")
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM approvals WHERE approval_id = ? AND tenant_id = ?",
                (approval_id, tenant_id),
            ).fetchone()
            if not row:
                raise ControlPlaneError("E_NOT_FOUND", "approval request not found")
            if row["status"] != "pending":
                raise ControlPlaneError(
                    "E_ALREADY_DECIDED", "approval request has already been decided"
                )
            if row["requester"] == principal.subject:
                raise ControlPlaneError(
                    "E_SELF_APPROVAL", "requester cannot approve its own request"
                )
            decision_values = (
                decision,
                _now(),
                principal.subject,
                reason.strip(),
                approval_id,
                tenant_id,
            )
            db.execute(
                "UPDATE approvals SET status = ?, decided_at = ?, approver = ?, decision_reason = ? WHERE approval_id = ? AND tenant_id = ? AND status = 'pending'",
                decision_values,
            )
            self._audit(
                db,
                tenant_id=tenant_id,
                action="approval.decide",
                actor=principal.subject,
                resource_id=approval_id,
                payload={"decision": decision, "reason": reason.strip()},
            )
            return dict(
                db.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
            )

    def workflow_approval_verifier(
        self,
        principal: Principal,
        tenant_id: str,
        approval_id: str,
        *,
        resolve_principal,
        require_requester: bool = False,
    ):
        """Build a host-registered phase verifier from a durable approval.

        The host must authenticate the caller and resolve current approver roles;
        constructing Principal objects does not authenticate anyone. Exact retries
        reuse the same approval fingerprint, never a different source/run/plan.
        """
        authorize(principal, "evidence.read", tenant_id)
        if not callable(resolve_principal):
            raise ControlPlaneError(
                "E_IDENTITY_REQUIRED", "current identity resolver required"
            )

        def verify(expected):
            approval = self.get_approval(principal, tenant_id, approval_id)
            if require_requester and approval["requester"] != principal.subject:
                raise ControlPlaneError(
                    "E_APPROVAL_REQUESTER",
                    "only the authenticated approval requester may dispatch this action",
                )
            _workflow_approver(approval, tenant_id, resolve_principal)
            return self._consume_workflow_approval(
                principal, tenant_id, approval, expected
            )

        return verify

    def _consume_workflow_approval(self, principal, tenant_id, approval, expected):
        fingerprint = sha256(canonical_json(expected))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute(
                "SELECT * FROM approvals WHERE approval_id=? AND tenant_id=?",
                (approval["approval_id"], tenant_id),
            ).fetchone()
            if not current or dict(current) != approval:
                raise ControlPlaneError(
                    "E_APPROVAL_CHANGED", "approval changed during identity check"
                )
            row = db.execute(
                "SELECT * FROM evidence WHERE evidence_id=? AND tenant_id=?",
                (approval["evidence_id"], tenant_id),
            ).fetchone()
            _workflow_approval_evidence(row, tenant_id, expected)
            prior = db.execute(
                "SELECT fingerprint,tenant_id FROM workflow_approval_uses WHERE approval_id=?",
                (approval["approval_id"],),
            ).fetchone()
            if prior:
                if tuple(prior) != (fingerprint, tenant_id):
                    raise ControlPlaneError(
                        "E_APPROVAL_REPLAY", "approval is bound to another action"
                    )
                return dict(expected)
            use_values = (approval["approval_id"], tenant_id, fingerprint, _now())
            db.execute(
                "INSERT INTO workflow_approval_uses VALUES (?,?,?,?)",
                use_values,
            )
            self._audit(
                db,
                tenant_id=tenant_id,
                action="approval.workflow.consume",
                actor=principal.subject,
                resource_id=approval["approval_id"],
                payload={"fingerprint": fingerprint, "approver": approval["approver"]},
            )
        return dict(expected)

    def verify_audit(self, principal: Principal, tenant_id: str) -> dict[str, Any]:
        """Verify all hash links in one authorized tenant audit trail."""
        authorize(principal, "audit.verify", tenant_id)
        with self._connect() as db:
            rows = db.execute(
                "SELECT * FROM audit_events WHERE tenant_id = ? ORDER BY sequence",
                (tenant_id,),
            ).fetchall()
        previous, errors = "", []
        for row in rows:
            if row["previous_hash"] != previous:
                errors.append(f"sequence {row['sequence']}: previous hash mismatch")
            try:
                payload = json.loads(row["payload_json"])
            except json.JSONDecodeError:
                errors.append(f"sequence {row['sequence']}: invalid payload JSON")
                previous = row["event_hash"]
                continue
            event = {
                "schema": AUDIT_SCHEMA,
                "sequence": row["sequence"],
                "tenant_id": row["tenant_id"],
                "action": row["action"],
                "actor": row["actor"],
                "resource_id": row["resource_id"],
                "payload": payload,
                "previous_hash": row["previous_hash"],
                "created_at": row["created_at"],
            }
            if sha256(canonical_json(event)) != row["event_hash"]:
                errors.append(f"sequence {row['sequence']}: event hash mismatch")
            previous = row["event_hash"]
        return {
            "schema": CONTROL_PLANE_SCHEMA,
            "tenant_id": tenant_id,
            "audit_schema": AUDIT_SCHEMA,
            "events": len(rows),
            "valid": not errors,
            "errors": errors,
        }


def _workflow_approver(approval, tenant_id, resolve_principal):
    if (
        approval["status"] != "approved"
        or approval["approver"] == approval["requester"]
    ):
        raise ControlPlaneError(
            "E_APPROVAL_REQUIRED", "independent approved decision required"
        )
    current = resolve_principal(approval["approver"], tenant_id)
    if not isinstance(current, Principal) or current.subject != approval["approver"]:
        raise ControlPlaneError("E_IDENTITY_REQUIRED", "approver identity differs")
    authorize(current, "approval.decide", tenant_id)


def _workflow_approval_evidence(row, tenant_id, expected):
    if row is None:
        raise ControlPlaneError("E_NOT_FOUND", "approval evidence not found")
    try:
        payload = json.loads(row["payload_json"])
        expiry = datetime.fromisoformat(payload["expires_at"])
        valid = (
            payload["schema"] == "factory.workflow-approval.v1"
            and payload["tenant_id"] == tenant_id
            and payload["phase_evidence"] == expected
            and sha256(canonical_json(payload)) == row["payload_sha256"]
            and expiry.tzinfo is not None
            and expiry > datetime.now(timezone.utc)
        )
    except (ValueError, KeyError, TypeError) as error:
        raise ControlPlaneError(
            "E_APPROVAL_EVIDENCE", "invalid approval evidence"
        ) from error
    if not valid:
        raise ControlPlaneError(
            "E_APPROVAL_EVIDENCE", "expired or mismatched approval evidence"
        )


def principal_from_args(
    subject: str, tenant_id: str, roles: Iterable[str]
) -> Principal:
    """Normalize trusted command-line identity fields into an immutable principal."""
    return Principal(
        subject=subject,
        tenant_id=tenant_id,
        roles=tuple(sorted({role.strip() for role in roles if role.strip()})),
    )


# Dependency-free REST adapter for the local control-plane contract.
#
# The WSGI application deliberately does not authenticate headers. A deployment
# adapter must verify its OIDC, SSO, or SCM credential first and then pass the
# verified subject, tenant, and roles in the explicit headers below. Missing or
# unverified identity data is rejected; no anonymous tenant is created.
IDENTITY_HEADERS = (
    "HTTP_X_FACTORY_SUBJECT",
    "HTTP_X_FACTORY_TENANT",
    "HTTP_X_FACTORY_ROLES",
)


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2).encode(
        "utf-8"
    )


def _finish(start_response: Callable, status: str, value: Any) -> list[bytes]:
    body = _json_bytes(value)
    start_response(
        status,
        [("Content-Type", "application/json"), ("Content-Length", str(len(body)))],
    )
    return [body]


def _principal(environ: dict[str, Any]) -> Principal:
    missing = [name for name in IDENTITY_HEADERS if not environ.get(name)]
    if missing:
        raise ControlPlaneError(
            "E_IDENTITY_REQUIRED",
            "verified subject, tenant, and roles headers are required",
        )
    roles = tuple(
        sorted(
            {
                item.strip()
                for item in environ[IDENTITY_HEADERS[2]].split(",")
                if item.strip()
            }
        )
    )
    return Principal(
        subject=str(environ[IDENTITY_HEADERS[0]]),
        tenant_id=str(environ[IDENTITY_HEADERS[1]]),
        roles=roles,
    )


def _body(environ: dict[str, Any]) -> dict[str, Any]:
    try:
        length = int(environ.get("CONTENT_LENGTH") or "0")
        raw = environ["wsgi.input"].read(length)
        value = json.loads(raw.decode("utf-8"))
    except (KeyError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ControlPlaneError(
            "E_INVALID_JSON", "request body must be a JSON object"
        ) from exc
    if not isinstance(value, dict):
        raise ControlPlaneError("E_INVALID_JSON", "request body must be a JSON object")
    return value


class ControlPlaneAPI:
    """Small REST surface over :class:`EvidenceStore` for local integration tests."""

    def __init__(self, db_path: Path):
        self.store = EvidenceStore(Path(db_path))

    def _health_route(
        self, method: str, path: list[str], start_response: Callable
    ) -> list[bytes] | None:
        if method != "GET" or path != ["healthz"]:
            return None
        return _finish(
            start_response,
            "200 OK",
            {"schema": "factory.control-plane.health.v1", "ok": True},
        )

    def _evidence_route(
        self,
        method: str,
        path: list[str],
        principal: Principal,
        environ: dict[str, Any],
        start_response: Callable,
    ) -> list[bytes] | None:
        if method == "POST" and path == ["v1", "evidence"]:
            return _finish(
                start_response, "201 Created", self.store.put(principal, _body(environ))
            )
        if method == "GET" and len(path) == 3 and path[2] != "":
            return _finish(
                start_response,
                "200 OK",
                self.store.get(principal, principal.tenant_id, path[2]),
            )
        if method == "GET" and path == ["v1", "evidence"]:
            return _finish(
                start_response,
                "200 OK",
                {
                    "schema": "factory.evidence.list.v1",
                    "tenant_id": principal.tenant_id,
                    "records": self.store.list(principal, principal.tenant_id),
                },
            )
        return None

    def _approval_route(
        self,
        method: str,
        path: list[str],
        principal: Principal,
        environ: dict[str, Any],
        start_response: Callable,
    ) -> list[bytes] | None:
        if method == "POST" and len(path) == 4 and path[2] == "approvals":
            body = _body(environ)
            return _finish(
                start_response,
                "201 Created",
                self.store.request_approval(
                    principal,
                    principal.tenant_id,
                    path[3],
                    str(body.get("reason", "")),
                ),
            )
        if (
            method == "POST"
            and len(path) == 5
            and path[2] == "approvals"
            and path[4] == "decision"
        ):
            body = _body(environ)
            return _finish(
                start_response,
                "200 OK",
                self.store.decide_approval(
                    principal,
                    principal.tenant_id,
                    path[3],
                    str(body.get("decision", "")),
                    str(body.get("reason", "")),
                ),
            )
        return None

    def _audit_route(
        self,
        method: str,
        path: list[str],
        principal: Principal,
        _environ: dict[str, Any],
        start_response: Callable,
    ) -> list[bytes] | None:
        if method != "GET" or path != ["v1", "audit"]:
            return None
        return _finish(
            start_response,
            "200 OK",
            self.store.verify_audit(principal, principal.tenant_id),
        )

    def _dispatch(
        self,
        method: str,
        path: list[str],
        environ: dict[str, Any],
        start_response: Callable,
    ) -> list[bytes]:
        health = self._health_route(method, path, start_response)
        if health is not None:
            return health
        if len(path) < 2 or path[0] != "v1" or path[1] not in {"evidence", "audit"}:
            raise ControlPlaneError("E_NOT_FOUND", "route not found")
        principal = _principal(environ)
        for handler in (self._evidence_route, self._approval_route, self._audit_route):
            response = handler(method, path, principal, environ, start_response)
            if response is not None:
                return response
        raise ControlPlaneError("E_NOT_FOUND", "route not found")

    def _error_response(
        self, exc: ControlPlaneError, start_response: Callable
    ) -> list[bytes]:
        status = _control_status(exc.code)
        return _finish(
            start_response,
            status,
            {
                "schema": "factory.control-plane.result.v1",
                "verdict": "ERROR",
                "error": {"code": exc.code, "message": exc.message},
            },
        )

    def __call__(
        self, environ: dict[str, Any], start_response: Callable
    ) -> list[bytes]:
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        path = [
            unquote(part)
            for part in urlsplit(str(environ.get("PATH_INFO", "/"))).path.split("/")
            if part
        ]
        try:
            return self._dispatch(method, path, environ, start_response)
        except ControlPlaneError as exc:
            return self._error_response(exc, start_response)


def _control_status(code: str) -> str:
    if code == "E_NOT_FOUND":
        return "404 Not Found"
    if code in {"E_ACTION_DENIED", "E_TENANT_BOUNDARY"}:
        return "403 Forbidden"
    return "400 Bad Request"


def create_app(db_path: Path) -> ControlPlaneAPI:
    """Return a WSGI app; deployment owns the server and authentication adapter."""
    return ControlPlaneAPI(Path(db_path))
