"""PostgreSQL persistence for hosted PR assurance and its transactional outbox."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
import json
import os
import re
from types import MethodType
import uuid
from typing import Any, Iterator

from .control_plane import Principal, canonical_json, sha256
from .pr_assurance import PRAssuranceError, PullRequestEvent, github_check_request


POSTGRES_SCHEMA = "factory.hosted-pr-assurance.postgres.v1"
MAX_OUTBOX_ATTEMPTS = 25
SUPPORT_EVIDENCE = frozenset(
    {
        "named_support_owner",
        "monitored_escalation_channel",
        "production_telemetry",
        "dependency_failure_mapping",
        "tested_restore_drill",
        "approved_legal_security_privacy_terms",
        "signed_order_form",
    }
)


def validate_operations_policy(body: dict) -> None:
    """Require the complete policy on each edit, including explicit evidence clearing."""
    fields = {
        "expected_revision",
        "pause_approvals",
        "require_approver_role",
        "max_approval_age_minutes",
        "support_evidence",
    }
    if set(body) != fields:
        raise PRAssuranceError(
            "E_POLICY_INVALID", "supply all and only the documented policy fields"
        )
    for key, low, high in (
        ("expected_revision", 0, 2**63 - 2),
        ("max_approval_age_minutes", 1, 43200),
    ):
        if type(body[key]) is not int or not low <= body[key] <= high:
            raise PRAssuranceError("E_POLICY_INVALID", f"invalid {key}")
    if any(
        type(body[k]) is not bool for k in ("pause_approvals", "require_approver_role")
    ):
        raise PRAssuranceError("E_POLICY_INVALID", "approval settings must be booleans")
    _validate_support(body["support_evidence"])


def _validate_support(refs):
    if not isinstance(refs, dict) or not refs.keys() <= SUPPORT_EVIDENCE:
        raise PRAssuranceError("E_POLICY_INVALID", "unsupported evidence reference")
    for pin in refs.values():
        if not isinstance(pin, str) or not re.fullmatch("[0-9a-f]{64}", pin):
            raise PRAssuranceError(
                "E_POLICY_INVALID", "evidence must use SHA-256 digests"
            )


def delivery_policy(cursor, tenant_id, *, edit=False):
    """Serialize even the first policy insert against concurrent approval decisions."""
    checked_cursor(cursor).execute(
        "SELECT pg_advisory_xact_lock(hashtext(%s))"
        if edit
        else "SELECT pg_advisory_xact_lock_shared(hashtext(%s))",
        (tenant_id,),
    )
    checked_cursor(cursor).execute(
        """SELECT revision, policy_json, policy_sha256 FROM factory_delivery_policies
           WHERE tenant_id=%s ORDER BY revision DESC LIMIT 1""",
        (tenant_id,),
    )
    row = cursor.fetchone()
    if row is None:
        return None
    revision, policy, pin = row
    if (
        policy.get("tenant_id") != tenant_id
        or policy.get("revision") != revision
        or sha256(canonical_json(policy)) != pin
    ):
        raise PRAssuranceError(
            "E_DATABASE_POLICY", "stored policy does not match its digest"
        )
    fields = {
        key: value
        for key, value in policy.items()
        if key not in ("revision", "tenant_id")
    }
    try:
        validate_operations_policy({**fields, "expected_revision": revision - 1})
    except PRAssuranceError as exc:
        raise PRAssuranceError("E_DATABASE_POLICY", "stored policy is invalid") from exc
    return {**policy, "policy_sha256": pin}


def _enforce_policy(cursor, principal, policy, created_at, decision):
    if not policy or decision != "approved":
        return
    if policy["pause_approvals"]:
        raise PRAssuranceError(
            "E_APPROVAL_PAUSED", "tenant policy pauses new approvals"
        )
    if policy["require_approver_role"] and "approver" not in principal.roles:
        raise PRAssuranceError(
            "E_ACTION_DENIED", "tenant policy requires the approver role"
        )
    checked_cursor(cursor).execute(
        "SELECT clock_timestamp() - %s BETWEEN interval '0 seconds' AND make_interval(mins => %s)",
        (created_at, policy["max_approval_age_minutes"]),
    )
    if cursor.fetchone()[0] is not True:
        raise PRAssuranceError(
            "E_APPROVAL_EXPIRED", "request is stale, submit fresh evidence"
        )


def _validate_decision(principal: Principal, decision: str, reason: str) -> None:
    if "approver" not in principal.roles and "admin" not in principal.roles:
        raise PRAssuranceError(
            "E_ACTION_DENIED", "verified identity lacks approval authority"
        )
    if decision not in {"approved", "rejected"} or not reason.strip():
        raise PRAssuranceError(
            "E_INVALID_DECISION",
            "approved or rejected decision and reason are required",
        )


def _require_pending(row: Any, principal: Principal) -> None:
    if not row:
        raise PRAssuranceError("E_NOT_FOUND", "approval was not found in this tenant")
    if row[9] != "pending":
        raise PRAssuranceError("E_ALREADY_DECIDED", "approval is already terminal")
    if row[8] == principal.subject:
        raise PRAssuranceError(
            "E_SELF_APPROVAL", "requester cannot approve its own request"
        )


def _retained_delivery(
    row: Any, event: PullRequestEvent
) -> tuple[PullRequestEvent, str, str]:
    if not row or (
        int(row[0]),
        row[1],
        int(row[2]),
        row[3],
        row[4],
        row[5],
        row[6],
    ) != (
        event.installation_id,
        event.repository,
        event.pull_request,
        event.head_sha,
        event.actor,
        event.action,
        event.payload_sha256,
    ):
        raise PRAssuranceError(
            "E_WEBHOOK_REPLAY",
            "delivery conflicts with retained authenticated event",
        )
    return (
        PullRequestEvent(
            delivery_id=event.delivery_id,
            repository=row[1],
            pull_request=int(row[2]),
            installation_id=int(row[0]),
            head_sha=row[3],
            actor=row[4],
            action=row[5],
            payload_sha256=row[6],
        ),
        str(row[8]),
        row[7],
    )


SCHEMA_SQL = r"""
CREATE TABLE IF NOT EXISTS factory_installations (
    installation_id BIGINT PRIMARY KEY,
    tenant_id TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS factory_pr_deliveries (
    tenant_id TEXT NOT NULL,
    delivery_id TEXT NOT NULL,
    installation_id BIGINT NOT NULL REFERENCES factory_installations(installation_id),
    repository TEXT NOT NULL,
    pull_request BIGINT NOT NULL,
    head_sha TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    approval_id UUID NOT NULL UNIQUE,
    requester TEXT NOT NULL,
    approval_status TEXT NOT NULL DEFAULT 'pending',
    approver TEXT,
    decision_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, delivery_id)
);
CREATE TABLE IF NOT EXISTS factory_oidc_uses (
    tenant_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    subject TEXT NOT NULL,
    approval_id UUID NOT NULL,
    used_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, jti)
);
ALTER TABLE factory_pr_deliveries ADD COLUMN IF NOT EXISTS policy_sha256 TEXT;
CREATE TABLE IF NOT EXISTS factory_delivery_policies (
    tenant_id TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK (revision > 0),
    policy_json JSONB NOT NULL,
    policy_sha256 TEXT NOT NULL,
    PRIMARY KEY (tenant_id, revision)
);
ALTER TABLE factory_delivery_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE factory_delivery_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS factory_policy_tenant ON factory_delivery_policies;
CREATE POLICY factory_policy_tenant ON factory_delivery_policies
  USING (tenant_id = current_setting('factory.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('factory.tenant_id', true));
CREATE TABLE IF NOT EXISTS factory_check_outbox (
    outbox_id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    approval_id UUID NOT NULL UNIQUE,
    installation_id BIGINT NOT NULL,
    repository TEXT NOT NULL,
    request_json JSONB NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 25),
    last_error TEXT,
    check_run_id BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS factory_outbox_window ON factory_check_outbox (tenant_id, created_at);
CREATE INDEX IF NOT EXISTS factory_outbox_backlog ON factory_check_outbox (tenant_id, created_at)
  WHERE state <> 'published';
ALTER TABLE factory_pr_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE factory_pr_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE factory_oidc_uses ENABLE ROW LEVEL SECURITY;
ALTER TABLE factory_oidc_uses FORCE ROW LEVEL SECURITY;
ALTER TABLE factory_check_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE factory_check_outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS factory_pr_tenant ON factory_pr_deliveries;
CREATE POLICY factory_pr_tenant ON factory_pr_deliveries
  USING (tenant_id = current_setting('factory.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('factory.tenant_id', true));
DROP POLICY IF EXISTS factory_oidc_tenant ON factory_oidc_uses;
CREATE POLICY factory_oidc_tenant ON factory_oidc_uses
  USING (tenant_id = current_setting('factory.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('factory.tenant_id', true));
DROP POLICY IF EXISTS factory_outbox_tenant ON factory_check_outbox;
CREATE POLICY factory_outbox_tenant ON factory_check_outbox
  USING (tenant_id = current_setting('factory.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('factory.tenant_id', true));
"""


@dataclass(frozen=True)
class OutboxRecord:
    """One tenant-bound GitHub Check publication awaiting or recording dispatch."""

    outbox_id: str
    tenant_id: str
    approval_id: str
    installation_id: int
    repository: str
    request: dict[str, Any]
    attempts: int


@lru_cache(maxsize=1)
def _native_driver():
    try:
        import psycopg

        Connection, Cursor = psycopg.connection.Connection, psycopg.cursor.Cursor
    except ImportError as exc:  # pragma: no cover - depends on optional install
        raise PRAssuranceError(
            "E_HOSTED_DEPENDENCY", "install factoryline-code-factory[hosted]"
        ) from exc
    return psycopg, Connection, Cursor, Connection.connect.__func__, Cursor.execute


def _postgres_driver():
    psycopg, Connection, Cursor, connect, execute = _native_driver()
    if (
        psycopg.Connection is not Connection
        or psycopg.Cursor is not Cursor
        or type(psycopg.connect) is not MethodType
        or psycopg.connect.__self__ is not Connection
        or psycopg.connect.__func__ is not connect
        or Cursor.execute is not execute
    ):
        raise PRAssuranceError("E_DATABASE", "unexpected PostgreSQL driver")
    return psycopg


@dataclass(frozen=True, slots=True)
class PostgresAdapter:
    """Connection options only. The store owns the native driver and session."""

    timezone: str | None = None

    def __post_init__(self):
        if self.timezone is not None and (
            type(self.timezone) is not str
            or not re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*", self.timezone)
        ):
            raise PRAssuranceError("E_DATABASE_CONFIG", "invalid session timezone")


def _checked_connection(db, *, idle):
    pg = _postgres_driver()
    status = pg.pq.TransactionStatus
    if (
        type(db) is not pg.Connection
        or db.closed
        or db.autocommit
        or db.cursor_factory is not pg.Cursor
        or db.row_factory is not pg.rows.tuple_row
        or db.info.transaction_status != (status.IDLE if idle else status.INTRANS)
    ):
        raise PRAssuranceError("E_DATABASE", "invalid PostgreSQL session")
    return db


def _open_postgres(dsn, adapter):
    if type(adapter) is not PostgresAdapter or type(dsn) is not str or not dsn.strip():
        raise PRAssuranceError(
            "E_DATABASE_CONFIG", "checked PostgreSQL adapter required"
        )
    pg = _postgres_driver()
    if adapter.timezone is not None:
        options = pg.conninfo.conninfo_to_dict(dsn).get(
            "options", os.getenv("PGOPTIONS", "")
        )
        dsn = pg.conninfo.make_conninfo(
            dsn, options=f"{options} -c TimeZone={adapter.timezone}"
        )
    db = pg.connect(dsn)
    try:
        _checked_connection(db, idle=True)
        if (
            adapter.timezone
            and db.info.parameter_status("TimeZone") != adapter.timezone
        ):
            raise PRAssuranceError("E_DATABASE", "session timezone was not applied")
    except Exception:
        if type(db) is pg.Connection:
            db.close()
        raise
    return db


def _bound_value(value):
    if value is None or any(
        type(value) is cls for cls in (str, int, bool, datetime, uuid.UUID)
    ):
        return value
    if type(value) is list:
        ids = value.copy()
        if ids and all(type(v) is uuid.UUID for v in ids):
            return ids
    raise PRAssuranceError("E_DATABASE", "invalid PostgreSQL parameter")


def _checked_bindings(sql, params):
    if type(sql) is not str or not sql.strip() or "\0" in sql:
        raise PRAssuranceError("E_DATABASE", "invalid PostgreSQL statement")
    if params is None:
        if "%" in sql:
            raise PRAssuranceError("E_DATABASE", "missing PostgreSQL parameters")
        return None
    if (
        type(params) is not tuple
        or sql.count("%s") != len(params)
        or "%" in sql.replace("%s", "")
    ):
        raise PRAssuranceError("E_DATABASE", "invalid PostgreSQL bindings")
    return tuple(_bound_value(v) for v in params)


_active_session = ContextVar("hosted_postgres_session", default=None)
_active_cursor = ContextVar("hosted_postgres_cursor", default=None)


@dataclass(frozen=True, slots=True)
class _HostedCursor:
    db: Any
    native: Any

    def execute(self, sql, params=None):
        params = _checked_bindings(sql, params)
        native = checked_cursor(self).native
        Cursor = _postgres_driver().Cursor

        Cursor.execute(native, sql, params)

    def fetchone(self):
        return self.native.fetchone()

    def fetchall(self):
        return self.native.fetchall()

    @property
    def rowcount(self):
        return self.native.rowcount


def checked_cursor(cursor):
    """Recheck the active owner after the caller has evaluated SQL and parameters."""
    if (
        type(cursor) is not _HostedCursor
        or _active_cursor.get() is not cursor
        or _active_session.get() is not cursor.db
    ):
        raise PRAssuranceError("E_DATABASE", "unbound PostgreSQL cursor")
    native = cursor.native
    if (
        type(native) is not _postgres_driver().Cursor
        or native.closed
        or native.row_factory is not _postgres_driver().rows.tuple_row
        or native.connection is not cursor.db
    ):
        raise PRAssuranceError("E_DATABASE", "invalid PostgreSQL cursor")
    _checked_connection(cursor.db, idle=native.statusmessage is None)
    return cursor


@contextmanager
def postgres_cursor(db):
    """Yield a checked cursor scoped to the active PostgreSQL session."""
    if db is None or _active_session.get() is not db:
        raise PRAssuranceError("E_DATABASE", "unowned PostgreSQL session")
    with _checked_connection(db, idle=True).cursor() as native:
        cursor = _HostedCursor(db, native)
        token = _active_cursor.set(cursor)
        try:
            yield checked_cursor(cursor)
        finally:
            _active_cursor.reset(token)


def _database_error(exc: Exception, duplicate_code: str) -> PRAssuranceError:
    if getattr(exc, "sqlstate", None) == "23505":
        return PRAssuranceError(
            duplicate_code, "unique hosted assurance record already exists"
        )
    return PRAssuranceError("E_DATABASE", "hosted assurance database operation failed")


class PostgresAssuranceStore:
    """Tenant-isolated PostgreSQL store with atomic approval and Check outbox writes."""

    def __init__(self, dsn: str, *, connect: PostgresAdapter | None = None):
        if type(dsn) is not str or not dsn.strip():
            raise PRAssuranceError("E_DATABASE_CONFIG", "PostgreSQL DSN is required")
        if connect is not None and type(connect) is not PostgresAdapter:
            raise PRAssuranceError(
                "E_DATABASE_CONFIG", "checked PostgreSQL adapter required"
            )
        self.dsn = dsn
        self._adapter = PostgresAdapter() if connect is None else connect

    @property
    def connect(self):
        """Return the checked adapter for opening sessions for this store."""
        return self._adapter

    @contextmanager
    def _open(self):
        if type(self) is not PostgresAssuranceStore:
            raise PRAssuranceError("E_DATABASE", "invalid PostgreSQL store")
        try:
            db = _open_postgres(self.dsn, self.connect)
        except PRAssuranceError:
            raise
        except Exception as exc:
            raise PRAssuranceError(
                "E_DATABASE", "PostgreSQL connection failed"
            ) from exc
        with db:
            token = _active_session.set(db)
            try:
                yield db
            finally:
                _active_session.reset(token)

    @contextmanager
    def _transaction(self, tenant_id: str | None = None) -> Iterator[tuple[Any, Any]]:
        with self._open() as db:
            with postgres_cursor(db) as cursor:
                if tenant_id is not None:
                    # A policy read following a lock wait must see the writer's commit.
                    checked_cursor(cursor).execute(
                        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"
                    )
                    checked_cursor(cursor).execute(
                        "SELECT set_config('factory.tenant_id', %s, true)", (tenant_id,)
                    )
                yield db, cursor

    def initialize(self) -> None:
        """Apply the idempotent schema and forced RLS policies or fail closed."""
        try:
            with self._transaction() as (_db, cursor):
                checked_cursor(cursor).execute(SCHEMA_SQL)
        except Exception as exc:
            raise _database_error(exc, "E_DATABASE_CONFLICT") from exc

    def ping(self) -> bool:
        """Return true only when PostgreSQL accepts a minimal query."""
        try:
            with self._transaction() as (_db, cursor):
                checked_cursor(cursor).execute("SELECT 1")
                return cursor.fetchone()[0] == 1
        except Exception as exc:
            raise _database_error(exc, "E_DATABASE_CONFLICT") from exc

    def register_installation(self, tenant_id: str, installation_id: int) -> None:
        """Create or confirm an immutable installation-to-tenant mapping."""
        if not tenant_id.strip() or installation_id <= 0:
            raise PRAssuranceError(
                "E_INSTALLATION_TENANT",
                "tenant and positive installation id are required",
            )
        try:
            with self._transaction() as (_db, cursor):
                checked_cursor(cursor).execute(
                    """INSERT INTO factory_installations (installation_id, tenant_id) VALUES (%s, %s)
                       ON CONFLICT (installation_id) DO UPDATE SET tenant_id = factory_installations.tenant_id
                       RETURNING tenant_id""",
                    (installation_id, tenant_id),
                )
                bound = cursor.fetchone()[0]
        except Exception as exc:
            raise _database_error(exc, "E_INSTALLATION_TENANT") from exc
        if bound != tenant_id:
            raise PRAssuranceError(
                "E_INSTALLATION_TENANT",
                "installation is already bound to another tenant",
            )

    def tenant_for_installation(self, installation_id: int) -> str:
        """Resolve the immutable routing tenant for one GitHub installation."""
        try:
            with self._transaction() as (_db, cursor):
                checked_cursor(cursor).execute(
                    "SELECT tenant_id FROM factory_installations WHERE installation_id = %s",
                    (installation_id,),
                )
                row = cursor.fetchone()
        except Exception as exc:
            raise _database_error(exc, "E_INSTALLATION_TENANT") from exc
        if not row:
            raise PRAssuranceError(
                "E_INSTALLATION_TENANT", "installation is not registered"
            )
        return str(row[0])

    def ingest(
        self,
        tenant_id: str,
        event: PullRequestEvent,
        *,
        allow_duplicate: bool = False,
    ) -> dict[str, Any]:
        """Commit authenticated PR evidence and one pending approval transactionally."""
        evidence = {
            "schema": "factory.hosted-pr-assurance.evidence.v1",
            "tenant_id": tenant_id,
            "event": event.to_dict(),
            "verdict": "PENDING_APPROVAL",
        }
        evidence_sha256 = sha256(canonical_json(evidence))
        approval_id = str(uuid.uuid4())
        requester = f"github-app:{event.installation_id}"
        duplicate = False
        retained_event = event
        try:
            with self._transaction(tenant_id) as (_db, cursor):
                checked_cursor(cursor).execute(
                    "SELECT tenant_id FROM factory_installations WHERE installation_id = %s",
                    (event.installation_id,),
                )
                mapped = cursor.fetchone()
                if not mapped or mapped[0] != tenant_id:
                    raise PRAssuranceError(
                        "E_INSTALLATION_TENANT",
                        "installation does not belong to routed tenant",
                    )
                insert_values = (
                    tenant_id,
                    event.delivery_id,
                    event.installation_id,
                    event.repository,
                    event.pull_request,
                    event.head_sha,
                    event.actor,
                    event.action,
                    event.payload_sha256,
                    evidence_sha256,
                    approval_id,
                    requester,
                )
                if allow_duplicate:
                    checked_cursor(cursor).execute(
                        """INSERT INTO factory_pr_deliveries
                       (tenant_id, delivery_id, installation_id, repository, pull_request, head_sha,
                        actor, action, payload_sha256, evidence_sha256, approval_id, requester)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (tenant_id, delivery_id) DO NOTHING RETURNING approval_id, evidence_sha256""",
                        insert_values,
                    )
                    inserted = cursor.fetchone()
                    if inserted:
                        approval_id = str(inserted[0])
                        evidence_sha256 = inserted[1]
                    else:
                        checked_cursor(cursor).execute(
                            """SELECT installation_id, repository, pull_request,
                                      head_sha, actor, action, payload_sha256,
                                      evidence_sha256, approval_id
                               FROM factory_pr_deliveries
                               WHERE tenant_id=%s AND delivery_id=%s FOR UPDATE""",
                            (tenant_id, event.delivery_id),
                        )
                        retained = cursor.fetchone()
                        retained_event, approval_id, evidence_sha256 = (
                            _retained_delivery(retained, event)
                        )
                        duplicate = True
                else:
                    checked_cursor(cursor).execute(
                        """INSERT INTO factory_pr_deliveries
                       (tenant_id, delivery_id, installation_id, repository, pull_request, head_sha,
                        actor, action, payload_sha256, evidence_sha256, approval_id, requester)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                        insert_values,
                    )
        except PRAssuranceError:
            raise
        except Exception as exc:  # pragma: no cover - normalized by real driver
            raise _database_error(exc, "E_WEBHOOK_REPLAY") from exc
        return {
            "schema": POSTGRES_SCHEMA,
            "markers": [
                "POSTGRES_RLS_BOUND",
                "INSTALLATION_TENANT_ROUTED",
                "HOSTED_INGRESS_TRANSACTIONAL",
            ],
            "tenant_id": tenant_id,
            "approval_id": approval_id,
            "evidence_sha256": evidence_sha256,
            "event": retained_event.to_dict(),
            "duplicate": duplicate,
            "check_request": github_check_request(
                retained_event,
                evidence_digest=evidence_sha256,
                approval_id=approval_id,
                status="pending",
            ),
        }

    def decide(
        self,
        principal: Principal,
        approval_id: str,
        *,
        issuer: str,
        jti: str,
        decision: str,
        reason: str,
    ) -> dict[str, Any]:
        """Commit one independent decision and its unique Check outbox row atomically."""
        _validate_decision(principal, decision, reason)
        try:
            with self._transaction(principal.tenant_id) as (_db, cursor):
                policy = delivery_policy(cursor, principal.tenant_id)
                policy_pin = policy["policy_sha256"] if policy else None
                checked_cursor(cursor).execute(
                    """SELECT installation_id, repository, pull_request, head_sha, actor, action,
                              payload_sha256, evidence_sha256, requester, approval_status, delivery_id, created_at
                       FROM factory_pr_deliveries WHERE tenant_id = %s AND approval_id = %s FOR UPDATE""",
                    (principal.tenant_id, approval_id),
                )
                row = cursor.fetchone()
                _require_pending(row, principal)
                _enforce_policy(cursor, principal, policy, row[11], decision)
                (
                    installation_id,
                    repository,
                    pull_request,
                    head_sha,
                    actor,
                    action,
                    payload_sha256,
                    evidence_sha256,
                    _requester,
                    _approval_status,
                    delivery_id,
                    _created_at,
                ) = row
                checked_cursor(cursor).execute(
                    "INSERT INTO factory_oidc_uses (tenant_id,issuer,jti,subject,approval_id) VALUES (%s,%s,%s,%s,%s)",
                    (principal.tenant_id, issuer, jti, principal.subject, approval_id),
                )
                event = PullRequestEvent(
                    delivery_id=delivery_id,
                    repository=repository,
                    pull_request=int(pull_request),
                    installation_id=int(installation_id),
                    head_sha=head_sha,
                    actor=actor,
                    action=action,
                    payload_sha256=payload_sha256,
                )
                request = github_check_request(
                    event,
                    evidence_digest=evidence_sha256,
                    approval_id=approval_id,
                    status=decision,
                )
                checked_cursor(cursor).execute(
                    """UPDATE factory_pr_deliveries SET approval_status=%s,approver=%s,
                       decision_reason=%s,decided_at=clock_timestamp(),policy_sha256=%s WHERE tenant_id=%s AND approval_id=%s""",
                    (
                        decision,
                        principal.subject,
                        reason.strip(),
                        policy_pin,
                        principal.tenant_id,
                        approval_id,
                    ),
                )
                outbox_id = str(uuid.uuid4())
                checked_cursor(cursor).execute(
                    """INSERT INTO factory_check_outbox
                       (outbox_id,tenant_id,approval_id,installation_id,repository,request_json)
                       VALUES (%s,%s,%s,%s,%s,%s::jsonb)""",
                    (
                        outbox_id,
                        principal.tenant_id,
                        approval_id,
                        event.installation_id,
                        event.repository,
                        canonical_json(request).decode("utf-8"),
                    ),
                )
        except PRAssuranceError:
            raise
        except Exception as exc:  # pragma: no cover - normalized by real driver
            raise _database_error(exc, "E_OIDC_REPLAY") from exc
        return {
            "schema": POSTGRES_SCHEMA,
            "markers": ["CHECK_OUTBOX_TRANSACTIONAL", "HOSTED_DECISION_TRANSACTIONAL"],
            "tenant_id": principal.tenant_id,
            "approval_id": approval_id,
            "outbox_id": outbox_id,
            "status": decision,
            "publication": "pending",
            "policy_sha256": policy_pin,
        }

    def claim_outbox(self, tenant_id: str, *, limit: int = 20) -> list[OutboxRecord]:
        """Claim pending Check rows with PostgreSQL skip-locked concurrency semantics."""
        if not 1 <= limit <= 20:
            raise PRAssuranceError(
                "E_OUTBOX_LIMIT", "outbox claim limit must be between 1 and 20"
            )
        with self._transaction(tenant_id) as (_db, cursor):
            checked_cursor(cursor).execute(
                """SELECT outbox_id,tenant_id,approval_id,installation_id,repository,request_json,attempts
                   FROM factory_check_outbox
                   WHERE tenant_id=%s AND state='pending' AND attempts < 25
                   ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT %s""",
                (tenant_id, limit),
            )
            rows = cursor.fetchall()
            ids = [row[0] for row in rows]
            if ids:
                checked_cursor(cursor).execute(
                    "UPDATE factory_check_outbox SET attempts=attempts+1 WHERE outbox_id = ANY(%s)",
                    (ids,),
                )
        records = []
        for row in rows:
            (
                outbox_id,
                row_tenant,
                approval_id,
                installation_id,
                repository,
                request,
                attempts,
            ) = row
            records.append(
                OutboxRecord(
                    outbox_id=str(outbox_id),
                    tenant_id=row_tenant,
                    approval_id=str(approval_id),
                    installation_id=int(installation_id),
                    repository=repository,
                    request=request
                    if isinstance(request, dict)
                    else json.loads(request),
                    attempts=int(attempts) + 1,
                )
            )
        return records

    def mark_published(self, record: OutboxRecord, check_run_id: int) -> dict[str, Any]:
        """Store a positive remote Check id and mark the outbox row published."""
        if check_run_id <= 0:
            raise PRAssuranceError(
                "E_GITHUB_RESPONSE", "GitHub check-run id must be positive"
            )
        with self._transaction(record.tenant_id) as (_db, cursor):
            checked_cursor(cursor).execute(
                """UPDATE factory_check_outbox SET state='published',check_run_id=%s,published_at=now(),last_error=NULL
                   WHERE tenant_id=%s AND outbox_id=%s AND state='pending'""",
                (check_run_id, record.tenant_id, record.outbox_id),
            )
            if cursor.rowcount != 1:
                raise PRAssuranceError(
                    "E_OUTBOX_STATE", "outbox row is not publishable"
                )
        return {
            "marker": "OUTBOX_PUBLISHED",
            "markers": ["GITHUB_APP_PUBLICATION_BOUND"],
            "outbox_id": record.outbox_id,
            "check_run_id": check_run_id,
        }

    def mark_failed(self, record: OutboxRecord, error_code: str) -> dict[str, Any]:
        """Retain or exhaust a failed outbox row without exposing credential data."""
        state = "exhausted" if record.attempts >= MAX_OUTBOX_ATTEMPTS else "pending"
        marker = "OUTBOX_EXHAUSTED" if state == "exhausted" else "OUTBOX_PENDING"
        safe_error = str(error_code)[:1000]
        with self._transaction(record.tenant_id) as (_db, cursor):
            checked_cursor(cursor).execute(
                """UPDATE factory_check_outbox SET state=%s,last_error=%s
                   WHERE tenant_id=%s AND outbox_id=%s AND state='pending' AND attempts=%s""",
                (
                    state,
                    safe_error,
                    record.tenant_id,
                    record.outbox_id,
                    record.attempts,
                ),
            )
            if cursor.rowcount != 1:
                return {"marker": "OUTBOX_STALE_ATTEMPT", "outbox_id": record.outbox_id}
        return {
            "marker": marker,
            "markers": ["OUTBOX_FAILURE_RETAINED"],
            "outbox_id": record.outbox_id,
            "attempts": record.attempts,
        }


def initialize_schema(store: PostgresAssuranceStore) -> None:
    """Create and verify the PostgreSQL RLS and outbox schema or refuse startup."""
    store.initialize()
