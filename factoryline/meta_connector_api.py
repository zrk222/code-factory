"""OAuth-protected, receipt-backed REST resource for Meta AI Connectors.

The service accepts bounded audit summaries from an authenticated account. It
never clones repositories, executes code, or treats submitted evidence as an
independent attestation. OAuth authorization is delegated to a configured IdP.
"""

from __future__ import annotations

from base64 import b64encode, urlsafe_b64decode
from binascii import Error as Base64Error
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
import re
import _sqlite3
import sqlite3
import stat
import time
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit
from urllib.parse import parse_qs
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .hosted_identity import HttpxTransport, JwksCache, get_jwks
from . import __version__, canonical_sha
from .pr_assurance import PRAssuranceError, verify_oidc_token


MAX_BODY = 524_288
MAX_FINDINGS = 500
MAX_AUDITS = 200
MAX_TOKEN_SECONDS = 900
MAX_MCP_TOKEN_SECONDS = 86400
RETENTION_SECONDS = 7 * 86400
PURGE_BATCH_LIMIT = 5000
PAID_CUTOFF = datetime(2027, 1, 1, tzinfo=timezone.utc)
SHA = re.compile(r"[a-f0-9]{40}(?:[a-f0-9]{24})?\Z")
HEX64 = re.compile(r"[a-f0-9]{64}\Z")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z")
LABELS = frozenset({"PASS", "FAIL", "NOT_RUN", "INCOMPLETE", "BLOCKED"})
LANES = ("code_factory", "forgeline", "appforge", "saasforge", "full_depth")
MCP_PROTOCOL = "2025-11-25"
MCP_SUPPORTED_PROTOCOLS = frozenset({"2025-03-26", "2025-06-18", MCP_PROTOCOL})
MCP_TOOLS = (
    (
        "list_audits",
        "List recent, account-owned audit summaries",
        {
            "offset": {"type": "integer", "minimum": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50},
        },
    ),
    (
        "get_audit",
        "Read one audit summary and its lane outcomes",
        {"audit_id": {"type": "string", "format": "uuid"}},
    ),
    (
        "get_findings",
        "Read bounded findings and their suggested resolutions",
        {
            "audit_id": {"type": "string", "format": "uuid"},
            "offset": {"type": "integer", "minimum": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50},
        },
    ),
    (
        "get_coverage",
        "Read covered and incomplete audit lanes",
        {"audit_id": {"type": "string", "format": "uuid"}},
    ),
    (
        "get_repair_plan",
        "Read advisory repair actions from one audit",
        {"audit_id": {"type": "string", "format": "uuid"}},
    ),
)


READ_SCHEMA = "factory.muse.read.v1"
SCOPE_SCHEMA = "factory.muse.scope.v1"
PROOF_SCOPE_SCHEMA = "factory.muse.proof-scope.v1"
EXPECTED_OUTPUT_SCHEMA = "factory.muse.expected-output.v1"
PAYLOAD_TYPE = "application/vnd.factory.muse.read.v1+json"
NOTICE_VERSION = "muse-audit-read-proof-v1"
SCOPE_HEADER = "HTTP_X_FACTORY_MUSE_SCOPE"
IDENTITY_CAPTURE = "factory.muse.identity_capture"
OBJECT_OPERATIONS = {
    None: "get_audit",
    "findings": "list_findings",
    "coverage": "get_coverage",
    "repair-plan": "get_repair_plan",
}
AUDIT_OPERATIONS = frozenset({"list_audits", *OBJECT_OPERATIONS.values()})
PAGED_OPERATIONS = frozenset({"list_audits", "list_findings"})
MAX_RECEIPTS = 128
MAX_BYTES = 1_048_576
RETENTION = timedelta(days=7)


class StorageUnavailable(Exception):
    """A database operation failed without exposing provider details."""


class PostgresConnection:
    """Expose the subset of sqlite3.Connection used by the connector."""

    def __init__(self, dsn: str):
        try:
            import psycopg

            Connection = psycopg.connection.Connection

            if (
                psycopg.Connection is not Connection
                or psycopg.connect != Connection.connect
            ):
                raise StorageUnavailable("unexpected PostgreSQL adapter")
            self._driver = psycopg
            self._connection = psycopg.connect(dsn, connect_timeout=5)
        except Exception:
            raise StorageUnavailable("audit storage is unavailable") from None

    def __enter__(self) -> PostgresConnection:
        try:
            self._check_native()
        except StorageUnavailable:
            if type(self._connection) is self._driver.Connection:
                self._connection.close()
            raise
        return self

    def _check_native(self):
        Connection = self._driver.connection.Connection
        Cursor = self._driver.cursor.Cursor
        db = self._connection
        status = self._driver.pq.TransactionStatus
        if (
            type(db) is not Connection
            or db.closed
            or db.autocommit
            or db.execute != Connection.execute.__get__(db)
            or db.cursor != Connection.cursor.__get__(db)
            or db.cursor_factory is not Cursor
            or db.row_factory is not self._driver.rows.tuple_row
            or db.info.transaction_status not in (status.IDLE, status.INTRANS)
        ):
            raise StorageUnavailable("invalid PostgreSQL transaction")

    def __exit__(self, kind: Any, value: Any, traceback: Any) -> None:
        try:
            if kind is None:
                self._connection.commit()
            else:
                self._connection.rollback()
        except self._driver.Error:
            raise StorageUnavailable("audit storage is unavailable") from None
        finally:
            self._connection.close()

    def execute(self, statement: str, parameters: tuple[Any, ...] = ()) -> Any:
        """Execute the connector's limited SQL dialect using PostgreSQL parameters."""
        self._check_native()
        _check_parameters(statement, parameters)
        session = _active_connector.get()
        if type(session) is not _ConnectorSession or session.connection is not self:
            raise StorageUnavailable("inactive connector transaction")
        if statement == "BEGIN IMMEDIATE":
            return None
        try:
            return self._connection.execute(_postgres_statement(statement), parameters)
        except self._driver.Error:
            raise StorageUnavailable("audit storage is unavailable") from None


def _check_parameters(statement, parameters):
    if (
        type(statement) is not str
        or not statement.strip()
        or "\0" in statement
        or type(parameters) is not tuple
        or statement.count("?") != len(parameters)
        or any(
            v is not None and type(v) not in (str, int, bool, float) for v in parameters
        )
    ):
        raise StorageUnavailable("invalid connector parameters")


def _postgres_statement(statement):
    # Only the connector's fixed statements use this qmark dialect.
    return statement.replace("?", "%s")


_active_connector = ContextVar("active_connector", default=None)


@dataclass(frozen=True, slots=True)
class _ConnectorSession:
    connection: sqlite3.Connection | PostgresConnection

    @property
    def postgres(self):
        return type(self.connection) is PostgresConnection

    def execute(self, statement, parameters=()):
        _check_parameters(statement, parameters)
        checked_connection(self)
        return self.connection.execute(statement, parameters)


def checked_connection(db):
    """Reject escaped, substituted or inactive handles before dispatch."""
    if type(db) is not _ConnectorSession or db is not _active_connector.get():
        raise StorageUnavailable("inactive connector transaction")
    native = db.connection
    if db.postgres:
        native._check_native()
    elif type(native) is not _sqlite3.Connection or native.isolation_level is None:
        raise StorageUnavailable("invalid SQLite transaction")
    return db


@contextmanager
def _connector_session(database):
    connection = connect(database)
    if type(connection) is not (
        PostgresConnection if is_postgres(database) else sqlite3.Connection
    ):
        raise StorageUnavailable("unexpected connector driver")
    session = _ConnectorSession(connection)
    try:
        with connection:
            token = _active_connector.set(session)
            try:
                yield checked_connection(session)
            finally:
                _active_connector.reset(token)
    finally:
        if not session.postgres:
            connection.close()


def connect(database: str) -> sqlite3.Connection | PostgresConnection:
    """Select durable PostgreSQL by DSN; retain SQLite for local workflows."""
    if is_postgres(database):
        return PostgresConnection(database)
    if (
        sqlite3.connect is not _sqlite3.connect
        or sqlite3.Connection is not _sqlite3.Connection
    ):
        raise StorageUnavailable("unexpected SQLite adapter")
    return sqlite3.connect(database, timeout=5)


def is_postgres(database: str) -> bool:
    """Identify PostgreSQL connection strings without opening a database connection."""
    return database.startswith(("postgresql://", "postgres://"))


class ClerkTokenError(Exception):
    """The access token could not be verified or is not authorized."""


def _jwt_part(part: str) -> bytes:
    return urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _clerk_public_key(jwks: Mapping[str, Any], kid: str) -> Any:
    key = next(
        key
        for key in jwks["keys"]
        if isinstance(key, dict)
        and key.get("kid") == kid
        and key.get("kty") == "RSA"
        and key.get("use", "sig") == "sig"
    )
    modulus = int.from_bytes(_jwt_part(key["n"]), "big")
    exponent = int.from_bytes(_jwt_part(key["e"]), "big")
    if modulus.bit_length() < 2048 or exponent != 65537:
        raise ValueError("token key")
    return rsa.RSAPublicNumbers(exponent, modulus).public_key()


def _validate_clerk_identity(
    claims: dict[str, Any], issuer: str, resource: str
) -> None:
    audience = claims.get("aud")
    audiences = [audience] if isinstance(audience, str) else audience
    if claims.get("iss") != issuer or not isinstance(audiences, list):
        raise ValueError("token claims")
    if resource not in audiences or not isinstance(claims.get("sub"), str):
        raise ValueError("token claims")
    if not claims["sub"] or not isinstance(claims.get("scope"), str):
        raise ValueError("token claims")
    if "cf.audit.read" not in claims["scope"].split():
        raise ValueError("token claims")


def _validate_clerk_time(claims: dict[str, Any], now: int) -> None:
    issued, expires = claims.get("iat"), claims.get("exp")
    if type(issued) is not int or type(expires) is not int:
        raise ValueError("token claims")
    if not 0 < expires - issued <= MAX_MCP_TOKEN_SECONDS:
        raise ValueError("token claims")
    if issued > now + 60 or expires < now - 60:
        raise ValueError("token claims")
    if "nbf" in claims and (type(claims["nbf"]) is not int or claims["nbf"] > now + 60):
        raise ValueError("token claims")


def verify_clerk_mcp_token(
    token: str, jwks: Mapping[str, Any], issuer: str, resource: str
) -> dict[str, Any]:
    """Verify a resource-bound Clerk OAuth JWT without trusting client registration."""
    try:
        if len(token) > 8192 or token.count(".") != 2:
            raise ValueError("token shape")
        header_part, claims_part, signature_part = token.split(".")

        header, claims = (
            json.loads(_jwt_part(header_part)),
            json.loads(_jwt_part(claims_part)),
        )
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise ValueError("token payload")
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise ValueError("token algorithm")
        _clerk_public_key(jwks, header["kid"]).verify(
            _jwt_part(signature_part),
            f"{header_part}.{claims_part}".encode("ascii"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        _validate_clerk_identity(claims, issuer, resource)
        _validate_clerk_time(claims, int(time.time()))
    except (
        ValueError,
        TypeError,
        KeyError,
        StopIteration,
        Base64Error,
        InvalidSignature,
    ):
        raise ClerkTokenError("access token could not be verified") from None
    return {**claims, "signature_verified": True}


def verify_clerk_oauth_token(
    token: str, endpoint: str, client_id: str, client_secret: str
) -> dict[str, Any]:
    """Require an active token from the one configured OAuth client."""
    import httpx

    if not token or len(token) > 8192 or not client_id or not client_secret:
        raise ClerkTokenError("access token could not be verified")
    payload = _introspect_clerk_token(token, endpoint, client_id, client_secret, httpx)
    _validate_clerk_introspection(payload, client_id)
    now = int(time.time())
    return {
        "signature_verified": True,
        "sub": payload["sub"],
        "scope": payload["scope"],
        "aud": _oauth_audience(payload, token),
        "iat": now,
        "exp": now + 1,
    }


def _validate_clerk_introspection(payload: Any, client_id: str) -> None:
    if not isinstance(payload, dict) or payload.get("active") is not True:
        raise ClerkTokenError("access token is inactive")
    if payload.get("client_id") != client_id:
        raise ClerkTokenError("access token client does not match")
    if not isinstance(payload.get("sub"), str) or not payload["sub"]:
        raise ClerkTokenError("access token subject is invalid")
    if not isinstance(payload.get("scope"), str):
        raise ClerkTokenError("access token scopes are invalid")


def _introspect_clerk_token(
    token: str, endpoint: str, client_id: str, client_secret: str, httpx: Any
) -> Any:
    credentials = b64encode(f"{client_id}:{client_secret}".encode()).decode()
    try:
        response = httpx.post(
            endpoint,
            data={"token": token},
            headers={"Authorization": f"Basic {credentials}"},
            timeout=5,
            follow_redirects=False,
        )
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError):
        raise ClerkTokenError("access token could not be verified") from None


def _oauth_audience(payload: dict[str, Any], token: str) -> Any:
    audience = payload.get("aud")
    if audience is not None or token.count(".") != 2:
        return audience
    try:
        return json.loads(_jwt_part(token.split(".")[1])).get("aud")
    except (ValueError, TypeError, AttributeError):
        return None


class ConnectorError(Exception):
    def __init__(self, status: str, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _text(value: Any, name: str, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > maximum
        or any(0xD800 <= ord(char) <= 0xDFFF for char in value)
    ):
        raise ConnectorError("400 Bad Request", "INVALID_INPUT", f"{name} is invalid")
    return value.strip()


def _timestamp(value: Any) -> datetime:
    try:
        parsed = datetime.fromisoformat(
            _text(value, "created_at", 40).replace("Z", "+00:00")
        )
        if parsed.tzinfo is None:
            raise ValueError("timezone required")
        return parsed.astimezone(timezone.utc)
    except ValueError as exc:
        raise ConnectorError(
            "400 Bad Request", "INVALID_TIME", "created_at needs a timezone"
        ) from exc


def _validated_findings(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) > MAX_FINDINGS:
        raise ConnectorError(
            "400 Bad Request", "INVALID_FINDINGS", "findings exceed the 500 item limit"
        )
    return [_validated_finding(item) for item in value]


def _validated_finding(finding: Any) -> dict[str, Any]:
    required = {"path", "line", "severity", "title", "resolution", "lane"}
    if not isinstance(finding, dict) or set(finding) != required:
        raise ConnectorError(
            "400 Bad Request", "INVALID_FINDING", "finding fields are invalid"
        )
    line = finding["line"]
    if (
        not isinstance(line, int)
        or isinstance(line, bool)
        or not 0 <= line <= 1_000_000
    ):
        raise ConnectorError(
            "400 Bad Request", "INVALID_FINDING", "finding line is invalid"
        )
    path = _text(finding["path"], "path", 300)
    if (
        path.startswith(("/", "\\"))
        or re.match(r"^[A-Za-z]:", path)
        or "://" in path
        or ".." in path.replace("\\", "/").split("/")
    ):
        raise ConnectorError(
            "400 Bad Request", "INVALID_FINDING", "finding path is unsafe"
        )
    lane = _text(finding["lane"], "lane", 30)
    severity = _text(finding["severity"], "severity", 10)
    if lane not in LANES or severity not in {
        "critical",
        "high",
        "medium",
        "low",
        "info",
    }:
        raise ConnectorError(
            "400 Bad Request", "INVALID_FINDING", "finding lane or severity is invalid"
        )
    return {
        "path": path,
        "line": line,
        "lane": lane,
        "severity": severity,
        "title": _text(finding["title"], "title", 160),
        "resolution": _text(finding["resolution"], "resolution", 500),
    }


def _validate_snapshot(value: Any, now: datetime) -> dict[str, Any]:
    fields = {
        "schema",
        "repository",
        "commit_sha",
        "policy_sha256",
        "created_at",
        "outcomes",
        "findings",
        "coverage",
    }
    if (
        not isinstance(value, dict)
        or set(value) != fields
        or value["schema"] != "factory.meta.audit.v1"
    ):
        raise ConnectorError(
            "400 Bad Request",
            "INVALID_SNAPSHOT",
            "snapshot fields or schema are invalid",
        )
    repository = _text(value["repository"], "repository", 201)
    commit = _text(value["commit_sha"], "commit_sha", 64)
    policy = (
        None
        if value["policy_sha256"] is None
        else _text(value["policy_sha256"], "policy_sha256", 64)
    )
    if (
        not REPOSITORY.fullmatch(repository)
        or any(part.startswith(".") or ".." in part for part in repository.split("/"))
        or not SHA.fullmatch(commit)
        or (policy is not None and not HEX64.fullmatch(policy))
    ):
        raise ConnectorError(
            "400 Bad Request",
            "INVALID_BINDING",
            "repository or digest binding is invalid",
        )
    created = _timestamp(value["created_at"])
    age = (now - created).total_seconds()
    if age < -60 or age > RETENTION_SECONDS:
        raise ConnectorError(
            "400 Bad Request",
            "STALE_SNAPSHOT",
            "snapshot must be recent and cannot be future dated",
        )
    outcomes = value["outcomes"]
    if (
        not isinstance(outcomes, dict)
        or set(outcomes) != set(LANES)
        or any(
            not isinstance(label, str) or label not in LABELS
            for label in outcomes.values()
        )
    ):
        raise ConnectorError(
            "400 Bad Request",
            "INVALID_OUTCOMES",
            "all five audit lanes need explicit states",
        )
    if policy is None and outcomes["code_factory"] == "PASS":
        raise ConnectorError(
            "400 Bad Request",
            "INVALID_OUTCOMES",
            "missing policy cannot pass Code Factory",
        )
    cleaned = _validated_findings(value["findings"])
    coverage = value["coverage"]
    if not isinstance(coverage, list) or len(coverage) > 50:
        raise ConnectorError(
            "400 Bad Request", "INVALID_COVERAGE", "coverage list is invalid"
        )
    return {
        "schema": value["schema"],
        "repository": repository,
        "commit_sha": commit,
        "policy_sha256": policy,
        "created_at": created.isoformat(),
        "outcomes": outcomes,
        "findings": cleaned,
        "coverage": [_text(item, "coverage item", 300) for item in coverage],
    }


def _openapi_operation(path: str, method: str) -> dict[str, Any]:
    operation: dict[str, Any] = {
        "operationId": f"{method}_{path.strip('/').replace('/', '_').replace('{id}', 'id') or 'health'}",
        "summary": {
            "/health": "Process liveness",
            "/ready": "Storage readiness",
            "/openapi.json": "API contract",
            "/v1/capabilities": "Audit capability and limits",
            "/v1/account": "Linked account state",
            "/v1/account/relink": "Relink after fresh OAuth consent",
            "/v1/audits": "Audit summaries",
            "/v1/audits/{id}": "One audit summary",
            "/v1/audits/{id}/findings": "Paginated findings",
            "/v1/audits/{id}/coverage": "Coverage limits",
            "/v1/audits/{id}/repair-plan": "Actionable repair steps",
        }[path],
        "responses": {
            "201" if method == "post" and path == "/v1/audits" else "200": {
                "description": "Bounded JSON result",
                "content": {"application/json": {"schema": {"type": "object"}}},
            },
            "400": {"description": "Invalid or oversized input"},
            "401": {"description": "Missing, expired, or revoked access token"},
            "403": {"description": "Required OAuth scope missing"},
            "404": {"description": "Unknown resource or account-owned audit"},
        },
    }
    if path.startswith("/v1/audits") and method in {"get", "post"}:
        operation["responses"]["402"] = {
            "description": f"ENTITLEMENT_REQUIRED from {PAID_CUTOFF.date()} at 00:00 UTC"
        }
    if "{id}" in path:
        operation["parameters"] = [
            {
                "name": "id",
                "in": "path",
                "required": True,
                "schema": {"type": "string", "format": "uuid"},
            }
        ]
    if method == "get" and path in {"/v1/audits", "/v1/audits/{id}/findings"}:
        operation.setdefault("parameters", []).extend(
            [
                {
                    "name": "offset",
                    "in": "query",
                    "schema": {"type": "integer", "minimum": 0, "default": 0},
                },
                {
                    "name": "limit",
                    "in": "query",
                    "schema": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "default": 20,
                    },
                },
            ]
        )
    if method == "post" and path == "/v1/audits":
        operation["requestBody"] = {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {"$ref": "#/components/schemas/AuditSnapshot"}
                }
            },
        }
    if path not in {"/health", "/ready", "/openapi.json", "/v1/capabilities"}:
        operation["security"] = [
            {
                "oauth": [
                    "cf.audit.link"
                    if path == "/v1/account/relink"
                    else "cf.audit.write"
                    if method in {"post", "delete"}
                    else "cf.audit.read"
                ]
            }
        ]
    return operation


class MetaConnectorAPI:
    """WSGI application with exact-subject SQLite storage and injected JWT verifier."""

    def __init__(
        self,
        database: str,
        verifier: Callable[[str], dict[str, Any]],
        *,
        authorization_url: str,
        token_url: str,
        issuer_url: str | None = None,
        public_base_url: str | None = None,
        fixed_tenant: str | None = None,
        supports_relink: bool = True,
        max_token_seconds: int = MAX_TOKEN_SECONDS,
        mcp_verifier: Callable[[str], dict[str, Any]] | None = None,
        entitled_subjects: frozenset[tuple[str, str]] = frozenset(),
        clock: Callable[[], datetime] | None = None,
    ):
        self.database, self.verifier = database, verifier
        self.mcp_verifier = mcp_verifier or verifier
        self._postgres = is_postgres(database)
        self.authorization_url, self.token_url = authorization_url, token_url
        authority = urlsplit(authorization_url)
        self.issuer_url = issuer_url or f"{authority.scheme}://{authority.netloc}"
        self.public_base_url = public_base_url
        self.fixed_tenant = fixed_tenant
        self.supports_relink = supports_relink
        self.max_token_seconds = max_token_seconds
        self.entitled_subjects = entitled_subjects
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        with self._db() as db:
            checked_connection(db).execute(
                "CREATE TABLE IF NOT EXISTS meta_accounts (tenant TEXT NOT NULL, subject TEXT NOT NULL, revoked_at INTEGER, PRIMARY KEY (tenant, subject))"
            )
            checked_connection(db).execute(
                "CREATE TABLE IF NOT EXISTS meta_audits (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, subject TEXT NOT NULL, created INTEGER NOT NULL, payload TEXT NOT NULL)"
            )
            checked_connection(db).execute(
                "CREATE INDEX IF NOT EXISTS meta_audits_owner ON meta_audits(tenant, subject, created)"
            )
            checked_connection(db).execute(
                "CREATE INDEX IF NOT EXISTS meta_audits_expiry ON meta_audits(created)"
            )

    def _db(self):
        return _connector_session(self.database)

    def purge_expired(self, limit: int = PURGE_BATCH_LIMIT) -> int:
        """Delete expired summaries without requiring another user upload.

        Bounded per call so a leaked cron secret cannot turn into an unbounded
        delete; the daily cron drains the backlog over successive runs.
        """
        cutoff = int(datetime.now(timezone.utc).timestamp()) - RETENTION_SECONDS
        with self._db() as db:
            return (
                checked_connection(db)
                .execute(
                    "DELETE FROM meta_audits WHERE id IN "
                    "(SELECT id FROM meta_audits WHERE created<? LIMIT ?)",
                    (cutoff, limit),
                )
                .rowcount
            )

    def _account_row(self, db: Any, tenant: str, subject: str) -> Any:
        if db.postgres:
            return (
                checked_connection(db)
                .execute(
                    "SELECT revoked_at FROM meta_accounts WHERE tenant=? AND subject=? FOR UPDATE",
                    (tenant, subject),
                )
                .fetchone()
            )
        return (
            checked_connection(db)
            .execute(
                "SELECT revoked_at FROM meta_accounts WHERE tenant=? AND subject=?",
                (tenant, subject),
            )
            .fetchone()
        )

    def _verified_identity(
        self,
        environ: Mapping[str, Any],
        scope: str,
        *,
        verifier: Callable[[str], dict[str, Any]] | None = None,
        max_token_seconds: int | None = None,
    ) -> tuple[str, str, dict[str, Any]]:
        header = environ.get("HTTP_AUTHORIZATION", "")
        if (
            not isinstance(header, str)
            or not header.startswith("Bearer ")
            or len(header) > 8192
        ):
            raise ConnectorError(
                "401 Unauthorized", "AUTH_REQUIRED", "Bearer access token required"
            )
        try:
            claims = (verifier or self.verifier)(header[7:])
        except (PRAssuranceError, ClerkTokenError, ValueError, TypeError) as exc:
            raise ConnectorError(
                "401 Unauthorized",
                "TOKEN_INVALID",
                "access token could not be verified",
            ) from exc
        if not isinstance(claims, dict) or claims.get("signature_verified") is not True:
            raise ConnectorError(
                "401 Unauthorized", "TOKEN_INVALID", "verified access token required"
            )
        try:
            tenant_claim = claims.get("tenant_id")
            if self.fixed_tenant is not None:
                if tenant_claim is not None and tenant_claim != self.fixed_tenant:
                    raise ConnectorError(
                        "401 Unauthorized",
                        "TOKEN_INVALID",
                        "identity claims are invalid",
                    )
                tenant_claim = self.fixed_tenant
            tenant = _text(tenant_claim, "tenant_id", 100)
            subject = _text(claims.get("sub"), "sub", 200)
            if tenant != tenant_claim or subject != claims["sub"]:
                raise ConnectorError(
                    "401 Unauthorized", "TOKEN_INVALID", "identity claims are invalid"
                )
        except ConnectorError as exc:
            raise ConnectorError(
                "401 Unauthorized", "TOKEN_INVALID", "identity claims are invalid"
            ) from exc
        issued, expires = claims.get("iat"), claims.get("exp")
        if (
            not isinstance(issued, int)
            or isinstance(issued, bool)
            or not isinstance(expires, int)
            or isinstance(expires, bool)
            or not 0
            < expires - issued
            <= (
                self.max_token_seconds
                if max_token_seconds is None
                else max_token_seconds
            )
        ):
            raise ConnectorError(
                "401 Unauthorized",
                "TOKEN_LIFETIME",
                "access token lifetime exceeds the configured issuer limit",
            )
        scopes = claims.get("scope", "")
        if not isinstance(scopes, str) or scope not in scopes.split():
            raise ConnectorError(
                "403 Forbidden", "SCOPE_REQUIRED", f"{scope} scope required"
            )
        return tenant, subject, claims

    def _identity(
        self,
        environ: Mapping[str, Any],
        scope: str,
        *,
        require_paid: bool = False,
    ) -> tuple[str, str]:
        tenant, subject, _claims = self._verified_identity(environ, scope)
        if require_paid:
            self._require_paid_access(tenant, subject)
        with self._db() as db:
            row = (
                checked_connection(db)
                .execute(
                    "SELECT revoked_at FROM meta_accounts WHERE tenant=? AND subject=?",
                    (tenant, subject),
                )
                .fetchone()
            )
            if row and row[0] is not None:
                raise ConnectorError(
                    "401 Unauthorized", "ACCOUNT_REVOKED", "linked account is revoked"
                )
            # Existing accounts must remain readable while a quote holds the writer.
            if row is None:
                checked_connection(db).execute(
                    "INSERT INTO meta_accounts(tenant, subject) VALUES (?,?) "
                    "ON CONFLICT(tenant,subject) DO NOTHING",
                    (tenant, subject),
                )
        capture = environ.get(IDENTITY_CAPTURE)
        if capture is not None:
            capture.extend((tenant, subject))
        return tenant, subject

    def _require_paid_access(self, tenant: str, subject: str) -> None:
        if (
            self.clock().astimezone(timezone.utc) >= PAID_CUTOFF
            and (
                tenant,
                subject,
            )
            not in self.entitled_subjects
        ):
            raise ConnectorError(
                "402 Payment Required",
                "ENTITLEMENT_REQUIRED",
                "audit access requires a provisioned entitlement",
            )

    @staticmethod
    def _body(environ: Mapping[str, Any]) -> Any:
        try:
            length = int(environ.get("CONTENT_LENGTH", "0"))
            if not 0 < length <= MAX_BODY:
                raise ValueError("body size")
            raw = environ["wsgi.input"].read(length)
            if len(raw) != length:
                raise ValueError("short body")
            return json.loads(raw.decode("utf-8"))
        except (
            KeyError,
            ValueError,
            UnicodeError,
            TypeError,
            json.JSONDecodeError,
        ) as exc:
            raise ConnectorError(
                "400 Bad Request", "INVALID_BODY", "bounded UTF-8 JSON body required"
            ) from exc

    @staticmethod
    def _page(environ: Mapping[str, Any]) -> tuple[int, int]:
        raw = str(environ.get("QUERY_STRING", ""))
        if len(raw) > 100:
            raise ConnectorError(
                "400 Bad Request", "INVALID_PAGE", "pagination query is too long"
            )
        query = parse_qs(raw, keep_blank_values=True)
        if set(query) - {"offset", "limit"} or any(
            len(values) != 1 for values in query.values()
        ):
            raise ConnectorError(
                "400 Bad Request", "INVALID_PAGE", "unsupported pagination parameter"
            )
        try:
            offset, limit = (
                int(query.get("offset", ["0"])[0]),
                int(query.get("limit", ["20"])[0]),
            )
        except ValueError as exc:
            raise ConnectorError(
                "400 Bad Request", "INVALID_PAGE", "pagination must be integer"
            ) from exc
        if not 0 <= offset <= 1_000_000 or not 1 <= limit <= 50:
            raise ConnectorError(
                "400 Bad Request", "INVALID_PAGE", "pagination outside bounds"
            )
        return offset, limit

    def _owned(self, audit_id: str, tenant: str, subject: str) -> dict[str, Any]:
        with self._db() as db:
            row = (
                checked_connection(db)
                .execute(
                    "SELECT payload FROM meta_audits WHERE id=? AND tenant=? AND subject=? AND created>=?",
                    (
                        audit_id,
                        tenant,
                        subject,
                        int(datetime.now(timezone.utc).timestamp()) - RETENTION_SECONDS,
                    ),
                )
                .fetchone()
            )
        if not row:
            raise ConnectorError("404 Not Found", "NOT_FOUND", "audit not found")
        return json.loads(row[0])

    def _route(
        self, method: str, path: str, environ: Mapping[str, Any]
    ) -> tuple[str, Any]:
        response = self._metadata_route(method, path)
        if response is not None:
            return response
        response = self._api_route(method, path, environ)
        if response is not None:
            return response
        raise ConnectorError("404 Not Found", "NOT_FOUND", "route not found")

    def _metadata_route(self, method: str, path: str) -> tuple[str, Any] | None:
        if method == "GET" and path == "/health":
            return "200 OK", {"schema": "factory.meta.health.v1", "ok": True}
        if method == "GET" and path == "/ready":
            with self._db() as db:
                checked_connection(db).execute("SELECT 1").fetchone()
            return "200 OK", {"schema": "factory.meta.ready.v1", "ok": True}
        if method == "GET" and path in {"/openapi.json", "/openapi/muse.json"}:
            return "200 OK", self.openapi(muse=path == "/openapi/muse.json")
        if method == "GET" and path == "/.well-known/oauth-protected-resource":
            if not self.public_base_url:
                raise ConnectorError(
                    "404 Not Found", "NOT_FOUND", "resource metadata unavailable"
                )
            return "200 OK", {
                "resource": self.public_base_url.rstrip("/") + "/mcp",
                "authorization_servers": [self.issuer_url],
                "scopes_supported": ["cf.audit.read"],
            }
        if method == "GET" and path == "/v1/capabilities":
            limits = [
                "submitted summaries are not independent attestations",
                "no repository execution",
                "no release approval or certification",
                "full-depth state follows supplied receipt",
            ]
            if not self.supports_relink:
                limits.append(
                    "self-service relink is unavailable for this OAuth provider"
                )
            return "200 OK", {
                "schema": "factory.meta.capabilities.v1",
                "mode": "receipt-backed",
                "operations": [
                    "list audits",
                    "audit summary",
                    "findings",
                    "coverage",
                    "repair plan",
                    "delete account",
                ],
                "limits": limits,
            }
        return None

    def _api_route(
        self, method: str, path: str, environ: Mapping[str, Any]
    ) -> tuple[str, Any] | None:
        if path == "/v1/account":
            return self._account_route(method, environ)
        if path == "/v1/account/relink":
            return self._relink_route(method, environ)
        if path == "/v1/audits":
            return self._collection_route(method, environ)
        parts = path.strip("/").split("/")
        if len(parts) in (3, 4) and parts[:2] == ["v1", "audits"]:
            return self._item_route(method, parts, environ)
        return None

    def _mcp_result(
        self,
        name: str,
        arguments: Any,
        environ: Mapping[str, Any],
        tenant: str,
        subject: str,
    ) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise ConnectorError(
                "400 Bad Request",
                "INVALID_ARGUMENTS",
                "tool arguments must be an object",
            )
        tools = {item[0]: item[2] for item in MCP_TOOLS}
        if name not in tools or set(arguments) - set(tools[name]):
            raise ConnectorError(
                "400 Bad Request", "INVALID_TOOL", "unknown tool or argument"
            )
        audit_id = arguments.get("audit_id")
        if name != "list_audits" and (
            not isinstance(audit_id, str)
            or not re.fullmatch(r"[0-9a-f-]{36}", audit_id)
        ):
            raise ConnectorError(
                "400 Bad Request", "INVALID_ARGUMENTS", "audit_id is invalid"
            )
        query = {}
        for key, maximum in (("offset", 1_000_000), ("limit", 50)):
            if key not in arguments:
                continue
            value = arguments[key]
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not (1 if key == "limit" else 0) <= value <= maximum
            ):
                raise ConnectorError(
                    "400 Bad Request", "INVALID_ARGUMENTS", f"{key} is invalid"
                )
            query[key] = value
        mounted = dict(environ)
        mounted["QUERY_STRING"] = "&".join(
            f"{key}={value}" for key, value in query.items()
        )
        if name == "list_audits":
            _, value = self._list_audits(tenant, subject, mounted)
        else:
            audit = self._owned(audit_id, tenant, subject)
            if name == "get_audit":
                value = {
                    "id": audit_id,
                    **{key: item for key, item in audit.items() if key != "findings"},
                    "finding_count": len(audit["findings"]),
                    "provenance": "authenticated_submitter; not independent attestation",
                }
            else:
                resource = {
                    "get_findings": "findings",
                    "get_coverage": "coverage",
                    "get_repair_plan": "repair-plan",
                }[name]
                _, value = self._audit_detail_route(resource, audit, mounted)
        return {
            "content": [
                {"type": "text", "text": json.dumps(value, ensure_ascii=False)}
            ],
            "structuredContent": value,
        }

    def _mcp_route(
        self, environ: Mapping[str, Any]
    ) -> tuple[str, Any, list[tuple[str, str]]]:
        """Stateless, read-only Streamable HTTP over account-scoped summaries."""
        rejected = self._validate_mcp_transport(environ)
        if rejected is not None:
            return rejected
        tenant, subject = self._mcp_identity(environ)
        request = self._mcp_request(environ)
        return self._dispatch_mcp_request(request, environ, tenant, subject)

    def _validate_mcp_transport(
        self, environ: Mapping[str, Any]
    ) -> tuple[str, Any, list[tuple[str, str]]] | None:
        origin = environ.get("HTTP_ORIGIN")
        public = urlsplit(self.public_base_url or "")
        allowed_origin = f"{public.scheme}://{public.netloc}" if public.netloc else ""
        if origin and origin != allowed_origin:
            raise ConnectorError(
                "403 Forbidden", "ORIGIN_FORBIDDEN", "origin is not allowed"
            )
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        if method != "POST":
            return (
                "405 Method Not Allowed",
                {"error": "POST required"},
                [("Allow", "POST")],
            )
        if "application/json" not in str(environ.get("CONTENT_TYPE", "")):
            raise ConnectorError(
                "415 Unsupported Media Type",
                "INVALID_CONTENT_TYPE",
                "JSON content type required",
            )
        accept = str(environ.get("HTTP_ACCEPT", ""))
        if "application/json" not in accept or "text/event-stream" not in accept:
            raise ConnectorError(
                "406 Not Acceptable",
                "INVALID_ACCEPT",
                "JSON and event-stream acceptance required",
            )
        version = str(environ.get("HTTP_MCP_PROTOCOL_VERSION", MCP_PROTOCOL))
        if version not in MCP_SUPPORTED_PROTOCOLS:
            raise ConnectorError(
                "400 Bad Request",
                "INVALID_PROTOCOL",
                "unsupported MCP protocol version",
            )

    def _mcp_identity(self, environ: Mapping[str, Any]) -> tuple[str, str]:
        tenant, subject, claims = self._verified_identity(
            environ,
            "cf.audit.read",
            verifier=self.mcp_verifier,
            max_token_seconds=MAX_MCP_TOKEN_SECONDS,
        )
        if self.public_base_url:
            audience = claims.get("aud")
            audiences = [audience] if isinstance(audience, str) else audience
            if (
                not isinstance(audiences, list)
                or self.public_base_url.rstrip("/") + "/mcp" not in audiences
            ):
                raise ConnectorError(
                    "401 Unauthorized",
                    "TOKEN_AUDIENCE",
                    "token is not issued for this MCP resource",
                )
        return tenant, subject

    def _mcp_request(self, environ: Mapping[str, Any]) -> dict[str, Any]:
        request = self._body(environ)
        if (
            not isinstance(request, dict)
            or request.get("jsonrpc") != "2.0"
            or not isinstance(request.get("method"), str)
        ):
            raise ConnectorError(
                "400 Bad Request", "INVALID_RPC", "one JSON-RPC message required"
            )
        return request

    def _dispatch_mcp_request(
        self,
        request: dict[str, Any],
        environ: Mapping[str, Any],
        tenant: str,
        subject: str,
    ) -> tuple[str, Any, list[tuple[str, str]]]:
        rpc_method, request_id = request["method"], request.get("id")
        params = request.get("params", {})
        self._check_mcp_account(rpc_method, params, tenant, subject)
        notification = self._mcp_notification_response(rpc_method, request_id)
        if notification is not None:
            return notification
        self._validate_mcp_rpc_params(request_id, params)
        try:
            result = self._mcp_rpc_result(rpc_method, params, environ, tenant, subject)
        except ConnectorError as exc:
            return (
                "200 OK",
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "content": [{"type": "text", "text": exc.message}],
                        "isError": True,
                    },
                },
                [],
            )
        if result is None:
            return (
                "200 OK",
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32601, "message": "method not found"},
                },
                [],
            )
        return "200 OK", {"jsonrpc": "2.0", "id": request_id, "result": result}, []

    def _check_mcp_account(
        self, rpc_method: str, params: Any, tenant: str, subject: str
    ) -> None:
        if isinstance(params, dict) and rpc_method == "tools/call":
            self._require_paid_access(tenant, subject)
        with self._db() as db:
            row = self._account_row(db, tenant, subject)
            if row and row[0] is not None:
                raise ConnectorError(
                    "401 Unauthorized", "ACCOUNT_REVOKED", "linked account is revoked"
                )

    def _mcp_notification_response(
        self, rpc_method: str, request_id: Any
    ) -> tuple[str, Any, list[tuple[str, str]]] | None:
        if request_id is None:
            if rpc_method == "notifications/initialized":
                return "202 Accepted", None, []
            raise ConnectorError(
                "400 Bad Request", "INVALID_RPC", "unsupported notification"
            )

    def _validate_mcp_rpc_params(self, request_id: Any, params: Any) -> None:
        if isinstance(request_id, bool) or not isinstance(request_id, (int, str)):
            raise ConnectorError(
                "400 Bad Request", "INVALID_RPC", "request id is invalid"
            )
        if not isinstance(params, dict):
            raise ConnectorError(
                "400 Bad Request", "INVALID_RPC", "request params must be an object"
            )

    def _mcp_rpc_result(
        self,
        rpc_method: str,
        params: dict[str, Any],
        environ: Mapping[str, Any],
        tenant: str,
        subject: str,
    ) -> Any | None:
        if rpc_method == "initialize":
            requested = params.get("protocolVersion")
            return {
                "protocolVersion": (
                    requested
                    if isinstance(requested, str)
                    and requested in MCP_SUPPORTED_PROTOCOLS
                    else MCP_PROTOCOL
                ),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "code-factory-audit-evidence",
                    "version": __version__,
                },
            }
        if rpc_method == "ping":
            return {}
        if rpc_method == "tools/list":
            return self._mcp_tool_list()
        if rpc_method == "tools/call":
            return self._mcp_result(
                params.get("name"),
                params.get("arguments", {}),
                environ,
                tenant,
                subject,
            )
        return None

    def _mcp_tool_list(self) -> dict[str, Any]:
        return {
            "tools": [
                {
                    "name": name,
                    "description": description
                    + ". Submitted evidence is not independent certification.",
                    "inputSchema": {
                        "type": "object",
                        "properties": properties,
                        "required": ["audit_id"] if "audit_id" in properties else [],
                        "additionalProperties": False,
                    },
                    "annotations": {
                        "readOnlyHint": True,
                        "destructiveHint": False,
                        "idempotentHint": True,
                        "openWorldHint": False,
                    },
                }
                for name, description, properties in MCP_TOOLS
            ]
        }

    def _account_route(
        self, method: str, environ: Mapping[str, Any]
    ) -> tuple[str, Any]:
        if method not in {"GET", "DELETE"}:
            raise ConnectorError("404 Not Found", "NOT_FOUND", "route not found")
        tenant, subject = self._identity(
            environ, "cf.audit.read" if method == "GET" else "cf.audit.write"
        )
        if method == "GET":
            return "200 OK", {
                "schema": "factory.meta.account.v1",
                "tenant_id": tenant,
                "subject": subject,
            }
        with self._db() as db:
            checked_connection(db).execute("BEGIN IMMEDIATE")
            self._account_row(db, tenant, subject)
            checked_connection(db).execute(
                "DELETE FROM meta_audits WHERE tenant=? AND subject=?",
                (tenant, subject),
            )
            checked_connection(db).execute(
                "UPDATE meta_accounts SET revoked_at=? WHERE tenant=? AND subject=?",
                (int(datetime.now(timezone.utc).timestamp()), tenant, subject),
            )
        return "200 OK", {
            "schema": "factory.meta.account.v1",
            "status": "revoked_and_deleted",
        }

    def _relink_route(self, method: str, environ: Mapping[str, Any]) -> tuple[str, Any]:
        if method != "POST":
            raise ConnectorError("404 Not Found", "NOT_FOUND", "route not found")
        if not self.supports_relink:
            raise ConnectorError(
                "501 Not Implemented",
                "RELINK_UNSUPPORTED",
                "this OAuth provider does not prove fresh authorization; contact support",
            )
        tenant, subject, claims = self._verified_identity(environ, "cf.audit.link")
        auth_time = claims.get("auth_time")
        if (
            not isinstance(auth_time, int)
            or isinstance(auth_time, bool)
            or auth_time > claims["iat"]
        ):
            raise ConnectorError(
                "401 Unauthorized",
                "FRESH_LINK_REQUIRED",
                "fresh OAuth authorization required",
            )
        with self._db() as db:
            checked_connection(db).execute("BEGIN IMMEDIATE")
            row = self._account_row(db, tenant, subject)
            if row and row[0] is not None and auth_time <= row[0]:
                raise ConnectorError(
                    "401 Unauthorized",
                    "FRESH_LINK_REQUIRED",
                    "authorize again after unlinking",
                )
            checked_connection(db).execute(
                "INSERT INTO meta_accounts(tenant, subject, revoked_at) VALUES (?,?,NULL) "
                "ON CONFLICT(tenant,subject) DO UPDATE SET revoked_at=NULL",
                (tenant, subject),
            )
        return "200 OK", {"schema": "factory.meta.account.v1", "status": "linked"}

    def _collection_route(
        self, method: str, environ: Mapping[str, Any]
    ) -> tuple[str, Any]:
        if method not in {"GET", "POST"}:
            raise ConnectorError("404 Not Found", "NOT_FOUND", "route not found")
        tenant, subject = self._identity(
            environ,
            "cf.audit.write" if method == "POST" else "cf.audit.read",
            require_paid=True,
        )
        if method == "POST":
            return self._create_audit(tenant, subject, environ)
        return self._list_audits(tenant, subject, environ)

    def _create_audit(
        self, tenant: str, subject: str, environ: Mapping[str, Any]
    ) -> tuple[str, Any]:
        now = datetime.now(timezone.utc)
        snapshot = _validate_snapshot(self._body(environ), now)
        digest = sha256(
            json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        audit_id = str(uuid4())
        with self._db() as db:
            checked_connection(db).execute("BEGIN IMMEDIATE")
            account = self._account_row(db, tenant, subject)
            if account is None or account[0] is not None:
                raise ConnectorError(
                    "401 Unauthorized", "ACCOUNT_REVOKED", "linked account is revoked"
                )
            checked_connection(db).execute(
                "DELETE FROM meta_audits WHERE created<?",
                (int(now.timestamp()) - RETENTION_SECONDS,),
            )
            count = (
                checked_connection(db)
                .execute(
                    "SELECT COUNT(*) FROM meta_audits WHERE tenant=? AND subject=?",
                    (tenant, subject),
                )
                .fetchone()[0]
            )
            if count >= MAX_AUDITS:
                raise ConnectorError(
                    "409 Conflict",
                    "AUDIT_LIMIT",
                    "delete old audits before uploading more",
                )
            checked_connection(db).execute(
                "INSERT INTO meta_audits VALUES (?,?,?,?,?)",
                (audit_id, tenant, subject, int(now.timestamp()), json.dumps(snapshot)),
            )
        return "201 Created", {
            "id": audit_id,
            "snapshot_sha256": digest,
            "provenance": "authenticated_submitter; not independent attestation",
        }

    def _list_audits(
        self, tenant: str, subject: str, environ: Mapping[str, Any]
    ) -> tuple[str, Any]:
        offset, limit = self._page(environ)
        with self._db() as db:
            rows = (
                checked_connection(db)
                .execute(
                    "SELECT id,payload FROM meta_audits WHERE tenant=? AND subject=? AND created>=? ORDER BY created DESC,id DESC LIMIT ? OFFSET ?",
                    (
                        tenant,
                        subject,
                        int(datetime.now(timezone.utc).timestamp()) - RETENTION_SECONDS,
                        limit,
                        offset,
                    ),
                )
                .fetchall()
            )
        return "200 OK", {
            "items": [
                {
                    "id": item_id,
                    "repository": payload["repository"],
                    "commit_sha": payload["commit_sha"],
                    "outcomes": payload["outcomes"],
                }
                for item_id, raw in rows
                if (payload := json.loads(raw))
            ],
            "offset": offset,
            "limit": limit,
        }

    def _item_route(
        self, method: str, parts: list[str], environ: Mapping[str, Any]
    ) -> tuple[str, Any]:
        if method not in {"GET", "DELETE"}:
            raise ConnectorError("404 Not Found", "NOT_FOUND", "route not found")
        tenant, subject = self._identity(
            environ,
            "cf.audit.write" if method == "DELETE" else "cf.audit.read",
            require_paid=method == "GET",
        )
        audit_id = parts[2]
        if not re.fullmatch(r"[0-9a-f-]{36}", audit_id):
            raise ConnectorError("404 Not Found", "NOT_FOUND", "audit not found")
        audit = self._owned(audit_id, tenant, subject)
        if len(parts) == 3:
            if method == "DELETE":
                with self._db() as db:
                    checked_connection(db).execute(
                        "DELETE FROM meta_audits WHERE id=? AND tenant=? AND subject=?",
                        (audit_id, tenant, subject),
                    )
                return "200 OK", {"id": audit_id, "status": "deleted"}
            return "200 OK", {
                "id": audit_id,
                **{k: v for k, v in audit.items() if k != "findings"},
                "finding_count": len(audit["findings"]),
                "provenance": "authenticated_submitter; not independent attestation",
            }
        if method == "GET":
            return self._audit_detail_route(parts[3], audit, environ)
        raise ConnectorError("404 Not Found", "NOT_FOUND", "route not found")

    def _audit_detail_route(
        self, resource: str, audit: dict[str, Any], environ: Mapping[str, Any]
    ) -> tuple[str, Any]:
        if resource == "findings":
            offset, limit = self._page(environ)
            return "200 OK", {
                "items": audit["findings"][offset : offset + limit],
                "total": len(audit["findings"]),
                "offset": offset,
                "limit": limit,
            }
        if resource == "coverage":
            return "200 OK", {
                "coverage": audit["coverage"],
                "outcomes": audit["outcomes"],
                "full_depth": audit["outcomes"]["full_depth"],
            }
        if resource == "repair-plan":
            return "200 OK", {
                "actions": [
                    {
                        "path": item["path"],
                        "line": item["line"],
                        "action": item["resolution"],
                    }
                    for item in audit["findings"][:50]
                ],
                "remaining_findings": max(0, len(audit["findings"]) - 50),
                "rerun": "Repair the exact candidate, rerun affected lanes, and upload a new commit-bound summary.",
                "authority": "advisory only",
            }
        raise ConnectorError("404 Not Found", "NOT_FOUND", "route not found")

    def openapi(self, *, muse: bool = False) -> dict[str, Any]:
        """Return the public OpenAPI contract for account-linked audit resource queries."""
        paths = {
            "/health": ["get"],
            "/ready": ["get"],
            "/openapi.json": ["get"],
            "/v1/capabilities": ["get"],
            "/v1/account": ["get", "delete"],
            "/v1/audits": ["get", "post"],
            "/v1/audits/{id}": ["get", "delete"],
            "/v1/audits/{id}/findings": ["get"],
            "/v1/audits/{id}/coverage": ["get"],
            "/v1/audits/{id}/repair-plan": ["get"],
        }
        if self.supports_relink:
            paths["/v1/account/relink"] = ["post"]
        specification = {
            "openapi": "3.1.0",
            "info": {
                "title": "Code Factory Meta Connector",
                "version": "1.0.0",
                "description": "Receipt-backed audit queries; no code execution, certification, or release authority.",
            },
            "paths": {
                path: {method: _openapi_operation(path, method) for method in methods}
                for path, methods in paths.items()
            },
            "components": {
                "schemas": {
                    "Finding": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": [
                            "path",
                            "line",
                            "severity",
                            "title",
                            "resolution",
                            "lane",
                        ],
                        "properties": {
                            "path": {"type": "string", "maxLength": 300},
                            "line": {"type": "integer", "minimum": 0},
                            "severity": {
                                "enum": ["critical", "high", "medium", "low", "info"]
                            },
                            "title": {"type": "string", "maxLength": 160},
                            "resolution": {"type": "string", "maxLength": 500},
                            "lane": {"enum": list(LANES)},
                        },
                    },
                    "AuditSnapshot": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": [
                            "schema",
                            "repository",
                            "commit_sha",
                            "policy_sha256",
                            "created_at",
                            "outcomes",
                            "findings",
                            "coverage",
                        ],
                        "properties": {
                            "schema": {"const": "factory.meta.audit.v1"},
                            "repository": {
                                "type": "string",
                                "pattern": "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$",
                            },
                            "commit_sha": {
                                "type": "string",
                                "pattern": "^[a-f0-9]{40}([a-f0-9]{24})?$",
                            },
                            "policy_sha256": {
                                "type": ["string", "null"],
                                "pattern": "^[a-f0-9]{64}$",
                            },
                            "created_at": {"type": "string", "format": "date-time"},
                            "outcomes": {
                                "type": "object",
                                "additionalProperties": False,
                                "required": list(LANES),
                                "properties": {
                                    name: {"enum": sorted(LABELS)} for name in LANES
                                },
                            },
                            "findings": {
                                "type": "array",
                                "maxItems": MAX_FINDINGS,
                                "items": {"$ref": "#/components/schemas/Finding"},
                            },
                            "coverage": {
                                "type": "array",
                                "maxItems": 50,
                                "items": {"type": "string", "maxLength": 300},
                            },
                        },
                    },
                },
                "securitySchemes": {
                    "oauth": {
                        "type": "oauth2",
                        "flows": {
                            "authorizationCode": {
                                "authorizationUrl": self.authorization_url,
                                "tokenUrl": self.token_url,
                                "scopes": {
                                    "cf.audit.read": "Read own audit summaries",
                                    "cf.audit.write": "Upload and delete own audit summaries",
                                },
                            }
                        },
                    }
                },
            },
        }
        if self.supports_relink:
            specification["components"]["securitySchemes"]["oauth"]["flows"][
                "authorizationCode"
            ]["scopes"]["cf.audit.link"] = "Relink after a fresh OAuth authorization"
        if self.public_base_url:
            specification["servers"] = [{"url": self.public_base_url}]
        if muse:
            # Explicit opt-in keeps future operator routes out of model discovery.
            specification["paths"] = {
                path: {"get": specification["paths"][path]["get"]}
                for path in (
                    "/v1/capabilities",
                    "/v1/account",
                    "/v1/audits",
                    "/v1/audits/{id}",
                    "/v1/audits/{id}/findings",
                    "/v1/audits/{id}/coverage",
                    "/v1/audits/{id}/repair-plan",
                )
            }
            components = specification["components"]
            del components["schemas"]
            flow = components["securitySchemes"]["oauth"]["flows"]["authorizationCode"]
            flow["scopes"] = {"cf.audit.read": flow["scopes"]["cf.audit.read"]}
        return specification

    def _receipted_read(self, method: str, path: str, environ: Mapping[str, Any]):
        from .enterprise_receipts import EnterpriseReceiptError

        target = audit_read_target(path) if method == "GET" else None
        if target is None:
            raise ConnectorError(
                "400 Bad Request", "MUSE_READ_EXCLUDED", "route has no audit read proof"
            )
        scope = environ[SCOPE_HEADER]
        if not isinstance(scope, str) or re.fullmatch(r"[0-9a-f]{64}", scope) is None:
            raise ConnectorError(
                "400 Bad Request", "MUSE_SCOPE_INVALID", "supply a scope SHA-256"
            )
        account: list[str] = []
        status, value = self._route(
            method, path, {**environ, IDENTITY_CAPTURE: account}
        )
        if status != "200 OK":
            return status, value, []
        try:
            proof = seal_muse_read(target, account, scope, value, self.clock())
        except (EnterpriseReceiptError, KeyError, OSError, ValueError) as exc:
            raise ConnectorError(
                "503 Service Unavailable",
                "MUSE_READ_PROOF_UNAVAILABLE",
                "a signed audit read receipt could not be issued",
            ) from exc
        return (
            status,
            value,
            [("X-Factory-Muse-Receipt", json.dumps(proof, separators=(",", ":")))],
        )

    def _dispatch(self, path: str, environ: Mapping[str, Any]):
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        if SCOPE_HEADER in environ:
            return self._receipted_read(method, path, environ)
        if path == "/mcp":
            return self._mcp_route(environ)
        status, value = self._route(method, path, environ)
        return status, value, []

    def __call__(
        self, environ: Mapping[str, Any], start_response: Callable
    ) -> list[bytes]:
        path = str(environ.get("PATH_INFO", "/"))
        try:
            status, value, extra_headers = self._dispatch(path, environ)
        except ConnectorError as exc:
            status, value = (
                exc.status,
                {"error": {"code": exc.code, "message": exc.message}},
            )
            extra_headers = []
            if (
                path == "/mcp"
                and self.public_base_url
                and status in {"401 Unauthorized", "403 Forbidden"}
            ):
                challenge = (
                    f'Bearer resource_metadata="{self.public_base_url.rstrip("/")}/.well-known/oauth-protected-resource", '
                    'scope="cf.audit.read"'
                )
                if status == "403 Forbidden" and exc.code == "SCOPE_REQUIRED":
                    challenge += ', error="insufficient_scope"'
                extra_headers.append(("WWW-Authenticate", challenge))
        except (sqlite3.Error, StorageUnavailable):
            status, value = (
                "503 Service Unavailable",
                {
                    "error": {
                        "code": "STORAGE_UNAVAILABLE",
                        "message": "audit storage is unavailable",
                    }
                },
            )
            extra_headers = []
        body = (
            b""
            if value is None
            else json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode(
                "utf-8"
            )
        )
        start_response(
            status,
            [
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(body))),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ]
            + extra_headers,
        )
        return [body]


def _validated_provider(env: Mapping[str, str]) -> str:
    required = (
        "FACTORY_META_DATABASE",
        "FACTORY_META_OIDC_ISSUER",
        "FACTORY_META_AUTHORIZATION_URL",
        "FACTORY_META_TOKEN_URL",
    )
    if any(not env.get(key) for key in required):
        raise ConnectorError(
            "500 Internal Server Error",
            "CONFIG_MISSING",
            "Meta connector identity and storage configuration required",
        )
    if env.get("VERCEL") and not is_postgres(env["FACTORY_META_DATABASE"]):
        raise ConnectorError(
            "500 Internal Server Error",
            "CONFIG_INVALID",
            "Vercel connector requires durable PostgreSQL storage",
        )
    provider = env.get("FACTORY_META_OIDC_PROVIDER", "generic")
    if provider not in {"generic", "clerk"}:
        raise ConnectorError(
            "500 Internal Server Error", "CONFIG_INVALID", "unsupported OIDC provider"
        )
    provider_required = (
        ("FACTORY_META_OIDC_AUDIENCE", "FACTORY_META_JWKS_URL")
        if provider == "generic"
        else ("FACTORY_META_CLERK_CLIENT_ID", "FACTORY_META_CLERK_CLIENT_SECRET")
    )
    if any(not env.get(key) for key in provider_required):
        raise ConnectorError(
            "500 Internal Server Error",
            "CONFIG_MISSING",
            "Meta connector identity configuration required",
        )
    https_fields = (
        "FACTORY_META_OIDC_ISSUER",
        "FACTORY_META_AUTHORIZATION_URL",
        "FACTORY_META_TOKEN_URL",
    )
    if provider == "generic":
        https_fields += ("FACTORY_META_JWKS_URL",)
    if any(not env[key].startswith("https://") for key in https_fields):
        raise ConnectorError(
            "500 Internal Server Error",
            "CONFIG_INVALID",
            "identity endpoints must use HTTPS",
        )
    return provider


def _entitled_subjects(env: Mapping[str, str]) -> frozenset[tuple[str, str]]:
    """Read a bounded, operator-provisioned tenant-to-subject entitlement map."""
    try:
        raw = json.loads(env.get("FACTORY_META_ENTITLED_SUBJECTS_JSON", "{}"))
    except json.JSONDecodeError as exc:
        raise ConnectorError(
            "500 Internal Server Error",
            "CONFIG_INVALID",
            "entitlement allowlist must be valid JSON",
        ) from exc
    if not isinstance(raw, dict) or len(raw) > 1000:
        raise ConnectorError(
            "500 Internal Server Error",
            "CONFIG_INVALID",
            "entitlement allowlist is invalid",
        )
    values: set[tuple[str, str]] = set()
    for tenant, subjects in raw.items():
        if (
            not isinstance(tenant, str)
            or not tenant
            or len(tenant) > 100
            or tenant.strip() != tenant
            or not isinstance(subjects, list)
            or len(subjects) > 1000
        ):
            raise ConnectorError(
                "500 Internal Server Error",
                "CONFIG_INVALID",
                "entitlement allowlist is invalid",
            )
        for subject in subjects:
            if (
                not isinstance(subject, str)
                or not subject
                or len(subject) > 200
                or subject.strip() != subject
            ):
                raise ConnectorError(
                    "500 Internal Server Error",
                    "CONFIG_INVALID",
                    "entitlement allowlist is invalid",
                )
            values.add((tenant, subject))
            if len(values) > 10_000:
                raise ConnectorError(
                    "500 Internal Server Error",
                    "CONFIG_INVALID",
                    "entitlement allowlist is too large",
                )
    return frozenset(values)


def _validated_public_base(env: Mapping[str, str]) -> str:
    public_base_url = env.get("FACTORY_META_PUBLIC_BASE_URL", "").rstrip("/")
    public_url = urlsplit(public_base_url)
    if public_base_url and (
        public_url.scheme != "https"
        or not public_url.hostname
        or public_url.username is not None
        or public_url.password is not None
        or public_url.query
        or public_url.fragment
    ):
        raise ConnectorError(
            "500 Internal Server Error",
            "CONFIG_INVALID",
            "public base URL must use HTTPS",
        )
    return public_base_url


def _connector_verifier(
    env: Mapping[str, str], provider: str
) -> tuple[Callable[[str], dict[str, Any]], str | None]:
    if provider == "clerk":
        fixed_tenant = env.get("FACTORY_META_TENANT_ID", "")
        if not fixed_tenant or len(fixed_tenant) > 100:
            raise ConnectorError(
                "500 Internal Server Error",
                "CONFIG_INVALID",
                "dedicated Clerk tenant ID required",
            )
        issuer = env["FACTORY_META_OIDC_ISSUER"].rstrip("/")
        introspection_url = f"{issuer}/oauth/token_info"

        def verify(token: str) -> dict[str, Any]:
            return verify_clerk_oauth_token(
                token,
                introspection_url,
                env["FACTORY_META_CLERK_CLIENT_ID"],
                env["FACTORY_META_CLERK_CLIENT_SECRET"],
            )

        return verify, fixed_tenant
    jwks = JwksCache(env["FACTORY_META_JWKS_URL"], HttpxTransport())

    def verify(token: str) -> dict[str, Any]:
        return verify_oidc_token(
            token,
            get_jwks(jwks),
            env["FACTORY_META_OIDC_ISSUER"],
            env["FACTORY_META_OIDC_AUDIENCE"],
        )

    return verify, None


def create_meta_connector_app_from_env(
    environ: Mapping[str, str] | None = None,
) -> MetaConnectorAPI:
    """Construct the production resource server; an external OAuth2 IdP owns linking."""
    env = dict(os.environ if environ is None else environ)
    # Piped provider CLI input can retain a terminal newline in a DSN or
    # client secret. Neither value permits raw line breaks.
    for key in ("FACTORY_META_DATABASE", "FACTORY_META_CLERK_CLIENT_SECRET"):
        if key in env:
            env[key] = env[key].rstrip("\r\n")
    provider = _validated_provider(env)
    public_base_url = _validated_public_base(env)
    verify, fixed_tenant = _connector_verifier(env, provider)
    mcp_verify = None
    if provider == "clerk":
        if not public_base_url:

            def mcp_verify(_token: str) -> dict[str, Any]:
                raise ClerkTokenError("MCP resource URL is not configured")

        else:
            issuer = env["FACTORY_META_OIDC_ISSUER"].rstrip("/")
            jwks = JwksCache(f"{issuer}/.well-known/jwks.json", HttpxTransport())
            resource = public_base_url + "/mcp"

            def mcp_verify(token: str) -> dict[str, Any]:
                return verify_clerk_mcp_token(token, get_jwks(jwks), issuer, resource)

    return MetaConnectorAPI(
        env["FACTORY_META_DATABASE"],
        verify,
        authorization_url=env["FACTORY_META_AUTHORIZATION_URL"],
        token_url=env["FACTORY_META_TOKEN_URL"],
        issuer_url=env["FACTORY_META_OIDC_ISSUER"].rstrip("/"),
        public_base_url=public_base_url or None,
        fixed_tenant=fixed_tenant,
        supports_relink=provider != "clerk",
        max_token_seconds=MAX_TOKEN_SECONDS,
        mcp_verifier=mcp_verify,
        entitled_subjects=_entitled_subjects(env),
    )


def get_meta_connector_app() -> MetaConnectorAPI:
    """Return the per-process app, initializing its database only once."""
    global _APP
    if _APP is None:
        _APP = create_meta_connector_app_from_env()
    return _APP


def app(environ: Mapping[str, Any], start_response: Callable) -> list[bytes]:
    """Lazy WSGI entrypoint for gunicorn factoryline.meta_connector_api:app."""
    return get_meta_connector_app()(environ, start_response)


_APP: MetaConnectorAPI | None = None


def audit_read_target(path: str) -> tuple[str, str] | None:
    """Map a supported route to a fixed operation and opaque resource digest."""
    if path == "/v1/audits":
        return "list_audits", canonical_sha(["list_audits"])
    match = re.fullmatch(
        r"/v1/audits/([0-9a-f-]{36})(?:/(findings|coverage|repair-plan))?/?", path
    )
    if match is None:
        return None
    operation = OBJECT_OPERATIONS[match[2]]
    return operation, canonical_sha([operation, match[1]])


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError(f"{label} must be a lowercase SHA-256")
    return value


def seal_muse_read(
    target: tuple[str, str],
    account: list[str],
    scope_sha256: str,
    value: dict,
    now: datetime,
) -> dict:
    """Sign an actual authorized response using the dedicated connector key."""
    from .enterprise_receipts import sign_payload

    policy = _digest(os.environ.get("FACTORY_META_MUSE_POLICY_SHA256"), "Muse policy")
    signer = os.environ.get("FACTORY_META_MUSE_RECEIPT_KEY_FILE")
    pem = os.environ.get("FACTORY_META_MUSE_RECEIPT_KEY_PEM")
    if len(account) != 2 or (pem and len(pem) > 16_384):
        raise ValueError("Muse receipt signing is unavailable")
    if bool(signer) == bool(pem):
        raise ValueError("configure exactly one Muse signing key source")
    operation, object_sha256 = target
    if operation not in AUDIT_OPERATIONS:
        raise ValueError("unknown Muse audit operation")
    return sign_payload(
        {
            "schema": READ_SCHEMA,
            "operation": operation,
            "object_sha256": _digest(object_sha256, "Muse object"),
            "page_sha256": canonical_sha(
                [value["offset"], value["limit"]]
                if operation in PAGED_OPERATIONS
                else None
            ),
            "account_sha256": canonical_sha(["factory.muse.account.v1", *account]),
            "scope_sha256": _digest(scope_sha256, "Muse scope"),
            "policy_sha256": policy,
            "data_class": "account_audit_metadata",
            "privacy_notice_version": NOTICE_VERSION,
            "auth_principal_type": "oauth_account",
            "oauth_scope": "cf.audit.read",
            "outcome": "success",
            "retention_seconds": int(RETENTION.total_seconds()),
            "observed_at": now.astimezone(timezone.utc).isoformat(),
            "payload_sha256": canonical_sha(value),
        },
        payload_type=PAYLOAD_TYPE,
        private_key_path=Path(signer) if signer else (pem or "").encode(),
        keyid="muse-connector",
        identity="code-factory-muse-connector",
        issuer="code-factory",
    )


def _checked_windows_descriptor(descriptor: int, target: Path) -> None:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    final_path = ctypes.WinDLL(
        "kernel32", use_last_error=True
    ).GetFinalPathNameByHandleW
    final_path.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    final_path.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32_768)
    length = final_path(msvcrt.get_osfhandle(descriptor), buffer, len(buffer), 0)
    actual = buffer.value.removeprefix("\\\\?\\")
    if actual.startswith("UNC\\"):
        actual = "\\\\" + actual[4:]
    if not 0 < length < len(buffer) or os.path.normcase(actual) != os.path.normcase(
        str(target)
    ):
        raise ValueError("Muse proof input changed during open")


def _workspace_bytes(workspace: Path, target: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    relative = target.relative_to(workspace)
    with ExitStack() as held:
        if os.name == "nt":
            fd = os.open(target, flags)
        else:
            directory_flags = flags | getattr(os, "O_DIRECTORY", 0)
            parent = os.open(workspace, directory_flags)
            held.callback(os.close, parent)
            for part in relative.parts[:-1]:
                parent = os.open(part, directory_flags, dir_fd=parent)
                held.callback(os.close, parent)
            fd = os.open(relative.name, flags, dir_fd=parent)
        handle = held.enter_context(os.fdopen(fd, "rb"))
        if os.name == "nt":
            _checked_windows_descriptor(fd, target)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Muse proof inputs must be regular files")
        return handle.read(MAX_BYTES + 1)


def _unique_json_members(pairs: list[tuple[str, Any]]) -> dict:
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("Muse proof JSON contains duplicate members")
    return members


def _read(workspace: Path, path: Path, digest: str) -> object:
    from hashlib import sha256

    try:
        target = (workspace / path).resolve()
    except RuntimeError as exc:
        raise ValueError("Muse proof path is invalid") from exc
    if not target.is_relative_to(workspace):
        raise ValueError("Muse proof inputs must remain inside the workspace")
    raw = _workspace_bytes(workspace, target)
    if len(raw) > MAX_BYTES or sha256(raw).hexdigest() != _digest(digest, "input"):
        raise ValueError("Muse proof input digest or size is invalid")
    try:
        return json.loads(raw, object_pairs_hook=_unique_json_members)
    except RecursionError as exc:
        raise ValueError("Muse proof JSON is nested too deeply") from exc


def _read_ref(workspace: Path, ref: object) -> object:
    if not isinstance(ref, dict) or set(ref) != {"path", "sha256"}:
        raise ValueError("Muse inputs need a path and SHA-256")
    return _read(workspace, Path(ref["path"]), ref["sha256"])


def _read_object(workspace: Path, ref: object, label: str) -> dict:
    value = _read_ref(workspace, ref)
    if not isinstance(value, dict):
        raise ValueError(f"Muse {label} must be an object")
    return value


def _read_operation(row: dict) -> tuple[str, str, str, str | None]:
    operation = row["operation"]
    if operation not in AUDIT_OPERATIONS:
        raise ValueError("unknown Muse audit operation")
    expected = row.get("payload_sha256")
    return (
        operation,
        _digest(row["object_sha256"], "Muse object"),
        _digest(row["page_sha256"], "Muse page"),
        _digest(expected, "Muse expected payload") if expected is not None else None,
    )


def _current_read(
    payload: dict, scope: dict, scope_sha256: str, now: datetime
) -> tuple[str, str, str, str]:
    seen = datetime.fromisoformat(payload["observed_at"])
    if seen.utcoffset() is None or not (now - RETENTION < seen <= now):
        raise ValueError("Muse read expired or has an invalid timestamp")
    expected = {
        "scope_sha256": scope_sha256,
        "account_sha256": scope["account_sha256"],
        "policy_sha256": scope["policy_sha256"],
        "auth_principal_type": "oauth_account",
        "oauth_scope": "cf.audit.read",
        "data_class": "account_audit_metadata",
        "privacy_notice_version": NOTICE_VERSION,
        "retention_seconds": int(RETENTION.total_seconds()),
        "outcome": "success",
    }
    if any(payload.get(key) != value for key, value in expected.items()):
        raise ValueError("Muse read scope, account, policy, or outcome differs")
    operation, object_sha256, page_sha256, _ = _read_operation(payload)
    return (
        operation,
        object_sha256,
        page_sha256,
        _digest(payload["payload_sha256"], "Muse payload"),
    )


def _verified_reads(
    envelopes: list, scope: dict, scope_sha256: str, trust_root: dict, now: datetime
) -> tuple[set, list[str], int]:
    from .enterprise_receipts import (
        EnterpriseReceiptError,
        verify_signed_document_value,
    )

    reads, diagnostics, seen, seen_envelopes = set(), [], set(), set()
    for index, envelope in enumerate(envelopes, start=1):
        try:
            if not isinstance(envelope, dict):
                raise ValueError("Muse receipt envelope must be an object")
            stamp = canonical_sha(envelope)
            if stamp in seen_envelopes:
                continue
            seen_envelopes.add(stamp)
            proof = verify_signed_document_value(
                envelope,
                payload_type=PAYLOAD_TYPE,
                schema=READ_SCHEMA,
                trust_root=trust_root,
                required_key_role="muse-read",
            )
            reads.add(_current_read(proof["payload"], scope, scope_sha256, now))
            seen.add(proof["payload_sha256"])
        except (
            EnterpriseReceiptError,
            KeyError,
            RecursionError,
            TypeError,
            ValueError,
        ):
            diagnostics.append(f"receipt {index} could not prove a current scoped read")
    return reads, diagnostics, len(seen)


def _scope_targets(scope: dict) -> list[tuple[str, str, str, str | None]]:
    if scope.get("schema") not in (SCOPE_SCHEMA, PROOF_SCOPE_SCHEMA):
        raise ValueError("invalid Muse scope manifest")
    for field in ("account_sha256", "policy_sha256"):
        _digest(scope.get(field), field)
    feature, commit = scope.get("feature"), scope.get("source_commit")
    if not isinstance(feature, str) or not 0 < len(feature) <= 120:
        raise ValueError("Muse scope requires a bounded mission name")
    if not isinstance(commit, str) or re.fullmatch(r"[0-9a-f]{40,64}", commit) is None:
        raise ValueError("Muse scope requires a source commit")
    required = scope.get("required")
    if not isinstance(required, list) or not 0 < len(required) <= MAX_RECEIPTS:
        raise ValueError("Muse scope must declare 1–128 reads")
    targets = [_read_operation(row) for row in required]
    if len(set(targets)) != len(targets):
        raise ValueError("Muse scope has duplicate reads")
    return targets


def _expected_targets(workspace: Path, scope: dict, targets: list[tuple]) -> dict:
    identity_fields = {"operation", "object_sha256", "page_sha256"}
    if any(row.keys() != identity_fields for row in scope["required"]):
        raise ValueError("Muse proof-scope reads must declare only their identity")
    expected = _read_object(workspace, scope["expected"], "expected output")
    if (
        set(expected) != {"schema", "required"}
        or expected["schema"] != EXPECTED_OUTPUT_SCHEMA
    ):
        raise ValueError("invalid Muse expected-output manifest")
    rows = expected["required"]
    if not isinstance(rows, list) or len(rows) != len(targets):
        raise ValueError("Muse expectations must cover the declared reads exactly once")
    expected_fields = identity_fields | {"payload_sha256"}
    if any(not isinstance(row, dict) or row.keys() != expected_fields for row in rows):
        raise ValueError("invalid Muse expected-output row")
    expected_reads = {
        row[:3]: _digest(row[3], "Muse expected payload")
        for row in map(_read_operation, rows)
    }
    declared = {row[:3] for row in targets if row[3] is None}
    if len(expected_reads) != len(targets) or expected_reads.keys() != declared:
        raise ValueError("Muse expectations must cover the declared reads exactly once")
    return expected_reads


def _prove_expected_reads(
    expected: dict, reads: set, coverage: dict, scope: dict
) -> dict:
    observed = {target: set() for target in expected}
    unexpected = set()
    for *parts, payload in reads:
        target = tuple(parts)
        if target in observed:
            observed[target].add(payload)
        else:
            unexpected.add(target)
    conflicts = sum(len(values) > 1 for values in observed.values())
    mismatches = sum(
        bool(values) and values != {expected[target]}
        for target, values in observed.items()
    )
    proof = {
        **coverage,
        "schema": "factory.muse.proof.v1",
        "state": "INCOMPLETE"
        if coverage["state"] != "COMPLETE" or mismatches or unexpected
        else "COMPLETE",
        "covered": coverage["covered"] - mismatches,
        "expected_sha256": scope["expected"]["sha256"],
        "trust_root_sha256": scope["trust_root"]["sha256"],
        "mismatched": mismatches,
        "conflicting": conflicts,
        "unexpected": len(unexpected),
    }
    return {**proof, "proof_sha256": canonical_sha(proof)}


def _missing_muse_reads(targets: list[tuple], reads: set) -> list[tuple]:
    """Match pinned responses exactly and legacy scope identities by their first three fields."""
    observed = {row[:3] for row in reads}
    return [
        row
        for row in targets
        if (row not in reads if row[3] is not None else row[:3] not in observed)
    ]


def verify_muse_scope(
    root: Path,
    scope_ref: dict,
    receipt_ref: dict,
    *,
    now: datetime | None = None,
    require_expected: bool = False,
) -> dict:
    """Report coverage of the exact declared reads against trusted DSSE proofs."""
    workspace = Path(root).resolve()
    scope = _read_object(workspace, scope_ref, "scope")
    targets = _scope_targets(scope)
    proof_scope = scope["schema"] == PROOF_SCOPE_SCHEMA
    if require_expected and not proof_scope:
        raise ValueError(
            "Muse prove requires a proof scope with pinned expected output"
        )
    expected = _expected_targets(workspace, scope, targets) if proof_scope else None
    envelopes = _read_ref(workspace, receipt_ref)
    if not isinstance(envelopes, list) or len(envelopes) > MAX_RECEIPTS:
        raise ValueError("Muse proof bundle must contain at most 128 envelopes")
    trust_root = _read_object(workspace, scope["trust_root"], "trust root")
    reads, rejected, accepted = _verified_reads(
        envelopes,
        scope,
        scope_ref["sha256"],
        trust_root,
        now or datetime.now(timezone.utc),
    )
    missing = _missing_muse_reads(targets, reads)
    coverage = {
        "schema": "factory.muse.coverage.v1",
        "state": "INCOMPLETE" if missing or rejected else "COMPLETE",
        "scope_sha256": scope_ref["sha256"],
        "feature": scope["feature"],
        "source_commit": scope["source_commit"],
        "evidence_sha256": receipt_ref["sha256"],
        "required": len(targets),
        "covered": len(targets) - len(missing),
        "verified_unique_receipts": accepted,
        "missing": [
            {"operation": operation, "object_sha256": target, "page_sha256": page}
            for operation, target, page, _ in missing
        ],
        "rejected": rejected,
    }
    return (
        _prove_expected_reads(expected, reads, coverage, scope)
        if expected is not None
        else coverage
    )
