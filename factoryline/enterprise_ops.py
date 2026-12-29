"""Enterprise operations primitives for the local Code Factory golden path.

The module deliberately composes the existing proof and control-plane ideas into
one small, portable operations surface.  It provides a tenant-bound evidence
workspace, an auditable identity lifecycle, an explicit proof-runner policy,
required-check evaluation, outcome telemetry, SLA readiness, and a compact
status read model.  The Docker runner is the only backend labelled isolated;
the process backend is always labelled as a process boundary.

No function in this module grants merge, deployment, billing, hosted identity,
or contractual SLA authority.  Those boundaries are returned in every
operator-facing receipt so a local success cannot be mistaken for a managed
enterprise service.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import tempfile
import time
from typing import Any, Iterable
import http.client
import urllib.error
import urllib.parse
import urllib.request
from . import runtime_audit_process as _runtime_process
from contextlib import contextmanager
from dataclasses import dataclass, field
import threading
from typing import Iterator, Literal, Protocol, cast
import weakref
from . import utc_iso as _now
from . import CodedMessageError, canonical_json_bytes as _workflow_bytes
from . import canonical_or_bytes_sha as _workflow_sha
from .assurance import AgenticControlError, _AGENTIC_AUTHORITY, _SHA, _agentic_digest
from . import PrefixedCodedRuntimeError
from urllib.parse import urlsplit

OPS_SCHEMA = "factory.enterprise-ops.v1"
EVIDENCE_SCHEMA = "factory.enterprise-ops.evidence.v1"
IDENTITY_SCHEMA = "factory.enterprise-ops.identity.v1"
RUNNER_SCHEMA = "factory.enterprise-ops.runner.v1"
CHECK_SCHEMA = "factory.enterprise-ops.required-checks.v1"
OUTCOME_SCHEMA = "factory.enterprise-ops.outcome.v1"
SLA_SCHEMA = "factory.enterprise-ops.sla-readiness.v1"
OTEL_SCHEMA = "factory.enterprise-ops.otel.v1"
OPS_DIR = ".factory/ops"
TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
SUBJECT_RE = re.compile(r"^[A-Za-z0-9._:@/+-]{1,160}$")
ROLE_SET = frozenset({"viewer", "operator", "reviewer", "service_owner", "admin"})
STATUS_SET = frozenset({"active", "suspended", "revoked"})
KNOWN_SLA_GATES = (
    "support_owner",
    "escalation_channel",
    "production_telemetry",
    "dependency_mapping",
    "restore_drill",
    "legal_security_terms",
    "signed_acceptance",
)
SAFE_RESULT_SET = frozenset(
    {"success", "failure", "deployed", "rolled_back", "incident", "aborted"}
)


class EnterpriseOpsError(CodedMessageError):
    """Stable fail-closed error for the enterprise operations surface."""


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise EnterpriseOpsError(
            "E_OPS_NON_CANONICAL", f"value is not canonical JSON: {exc}"
        ) from exc


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _require(value: Any, name: str, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EnterpriseOpsError("E_OPS_REQUIRED", f"{name} is required")
    normalized = value.strip()
    if pattern is not None and not pattern.fullmatch(normalized):
        raise EnterpriseOpsError("E_OPS_INVALID", f"{name} has an unsupported format")
    return normalized


def _tenant(value: Any) -> str:
    return _require(value, "tenant_id", TENANT_RE)


def _subject(value: Any) -> str:
    return _require(value, "subject", SUBJECT_RE)


def _ops_root(root: Path) -> Path:
    return Path(root).resolve()


def _ops_dir(root: Path, *, create: bool = True) -> Path:
    directory = _ops_root(root) / OPS_DIR
    if create:
        directory.mkdir(parents=True, exist_ok=True)
    return directory


def _config_path(root: Path) -> Path:
    return _ops_dir(root) / "config.json"


def _identity_path(root: Path) -> Path:
    return _ops_dir(root) / "identities.json"


def _db_path(root: Path) -> Path:
    return _ops_dir(root) / "evidence.db"


def _outcomes_path(root: Path) -> Path:
    return _ops_dir(root) / "outcomes.jsonl"


def _atomic_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return path


def _load_json(path: Path, *, code: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EnterpriseOpsError(code, f"unable to read {path.name}: {exc}") from exc


def _evidence_connection(root: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(_db_path(root))
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _ensure_initialized(root: Path) -> dict[str, Any]:
    config_path = _config_path(root)
    identity_path = _identity_path(root)
    if (
        not config_path.exists()
        or not identity_path.exists()
        or not _db_path(root).exists()
    ):
        raise EnterpriseOpsError(
            "E_OPS_NOT_INITIALIZED",
            "run factory ops init before using the operations workspace",
        )
    config = _load_json(config_path, code="E_OPS_CONFIG_INVALID")
    if not isinstance(config, dict) or config.get("schema") != OPS_SCHEMA:
        raise EnterpriseOpsError(
            "E_OPS_CONFIG_INVALID", "operations config has an unsupported schema"
        )
    _tenant(config.get("tenant_id"))
    return config


def _initialize_db(root: Path) -> None:
    with _evidence_connection(root) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                evidence_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                verdict TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                inserted_by TEXT NOT NULL
            )
            """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS evidence_tenant_created
              ON evidence(tenant_id, created_at, evidence_id)
            """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS audit_tenant_sequence
              ON audit_events(tenant_id, sequence)
            """)


def _identities(root: Path) -> list[dict[str, Any]]:
    value = _load_json(_identity_path(root), code="E_IDENTITY_REGISTRY_INVALID")
    if (
        not isinstance(value, dict)
        or value.get("schema") != IDENTITY_SCHEMA
        or not isinstance(value.get("identities"), list)
    ):
        raise EnterpriseOpsError(
            "E_IDENTITY_REGISTRY_INVALID", "identity registry has an unsupported schema"
        )
    return value["identities"]


def _identity(root: Path, tenant_id: str, subject: str) -> dict[str, Any]:
    matches = [
        item
        for item in _identities(root)
        if item.get("tenant_id") == tenant_id and item.get("subject") == subject
    ]
    if not matches:
        raise EnterpriseOpsError(
            "E_IDENTITY_UNKNOWN", "identity is not provisioned in this tenant"
        )
    item = matches[0]
    if item.get("status") != "active":
        raise EnterpriseOpsError(
            "E_IDENTITY_INACTIVE", "identity is suspended or revoked"
        )
    return item


def _authorize(
    root: Path, tenant_id: str, subject: str, roles: Iterable[str]
) -> dict[str, Any]:
    identity = _identity(root, tenant_id, subject)
    allowed = set(roles)
    if not allowed.intersection(
        {str(identity.get("role")), *identity.get("roles", [])}
    ):
        raise EnterpriseOpsError(
            "E_ACTION_DENIED", "identity role does not authorize this operation"
        )
    return identity


def _audit(
    root: Path,
    tenant_id: str,
    action: str,
    actor: str,
    resource_id: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    created_at = _now()
    payload_json = _canonical(payload).decode("utf-8")
    with _evidence_connection(root) as db:
        if not {
            "sequence",
            "tenant_id",
            "action",
            "actor",
            "resource_id",
            "payload_json",
            "previous_hash",
            "event_hash",
            "created_at",
        } <= {row[1] for row in db.execute("PRAGMA table_info(audit_events)")}:
            raise EnterpriseOpsError(
                "E_OPS_SCHEMA", "audit_events is missing required columns"
            )
        previous = db.execute(
            "SELECT event_hash FROM audit_events WHERE tenant_id = ? ORDER BY sequence DESC LIMIT 1",
            (tenant_id,),
        ).fetchone()
        previous_hash = str(previous["event_hash"]) if previous else ""
        db.execute(
            "INSERT INTO audit_events (tenant_id,action,actor,resource_id,payload_json,previous_hash,event_hash,created_at) VALUES (?,?,?,?,?,?,?,?)",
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
            "schema": "factory.enterprise-ops.audit.v1",
            "sequence": sequence,
            "tenant_id": tenant_id,
            "action": action,
            "actor": actor,
            "resource_id": resource_id,
            "payload": payload,
            "previous_hash": previous_hash,
            "created_at": created_at,
        }
        event_hash = _sha(event)
        db.execute(
            "UPDATE audit_events SET event_hash = ? WHERE sequence = ?",
            (event_hash, sequence),
        )
    return {"sequence": sequence, "event_hash": event_hash}


def initialize_workspace(
    root: Path,
    tenant_id: str,
    owner: str,
    *,
    retention_days: int = 90,
    force: bool = False,
) -> dict[str, Any]:
    """Create the portable operations workspace and its initial active owner."""
    root = _ops_root(root)
    tenant_id, owner = _tenant(tenant_id), _subject(owner)
    if (
        not isinstance(retention_days, int)
        or isinstance(retention_days, bool)
        or not 1 <= retention_days <= 3650
    ):
        raise EnterpriseOpsError(
            "E_RETENTION_INVALID", "retention_days must be between 1 and 3650"
        )
    config_path = _config_path(root)
    if config_path.exists() and not force:
        raise EnterpriseOpsError(
            "E_OPS_ALREADY_INITIALIZED",
            "operations workspace already exists; use --force only to replace it",
        )
    _ops_dir(root)
    config = {
        "schema": OPS_SCHEMA,
        "marker": "OPS_WORKSPACE_INITIALIZED",
        "tenant_id": tenant_id,
        "retention_days": retention_days,
        "created_at": _now(),
        "golden_path": ["admit", "verify", "review", "approve", "release"],
        "authority": {
            "merge": False,
            "deploy": False,
            "billing": False,
            "sso_enrollment": False,
            "sla_activation": False,
        },
    }
    _atomic_json(config_path, config)
    _atomic_json(
        _identity_path(root),
        {
            "schema": IDENTITY_SCHEMA,
            "marker": "IDENTITY_REGISTRY_INITIALIZED",
            "tenant_id": tenant_id,
            "identities": [
                {
                    "subject": owner,
                    "tenant_id": tenant_id,
                    "role": "admin",
                    "roles": ["admin"],
                    "status": "active",
                    "created_at": _now(),
                    "updated_at": _now(),
                }
            ],
        },
    )
    _initialize_db(root)
    _audit(
        root,
        tenant_id,
        "workspace.init",
        owner,
        tenant_id,
        {"retention_days": retention_days},
    )
    return workspace_status(root)


def provision_identity(
    root: Path,
    tenant_id: str,
    subject: str,
    role: str,
    *,
    actor: str,
    status: str = "active",
) -> dict[str, Any]:
    """Provision, suspend, or revoke one local identity with an audit event."""
    config = _ensure_initialized(root)
    tenant_id, subject = _tenant(tenant_id), _subject(subject)
    if config["tenant_id"] != tenant_id:
        raise EnterpriseOpsError(
            "E_TENANT_BOUNDARY",
            "identity tenant differs from the initialized operations tenant",
        )
    role = _require(role, "role").lower()
    status = _require(status, "status").lower()
    if role not in ROLE_SET:
        raise EnterpriseOpsError(
            "E_ROLE_INVALID", f"role must be one of {sorted(ROLE_SET)}"
        )
    if status not in STATUS_SET:
        raise EnterpriseOpsError(
            "E_IDENTITY_STATUS_INVALID", f"status must be one of {sorted(STATUS_SET)}"
        )
    _authorize(root, tenant_id, _subject(actor), {"admin"})
    registry = _load_json(_identity_path(root), code="E_IDENTITY_REGISTRY_INVALID")
    rows = registry["identities"]
    now = _now()
    existing = next(
        (
            item
            for item in rows
            if item.get("tenant_id") == tenant_id and item.get("subject") == subject
        ),
        None,
    )
    if existing:
        existing.update(
            {"role": role, "roles": [role], "status": status, "updated_at": now}
        )
        action = "identity.update"
    else:
        existing = {
            "subject": subject,
            "tenant_id": tenant_id,
            "role": role,
            "roles": [role],
            "status": status,
            "created_at": now,
            "updated_at": now,
        }
        rows.append(existing)
        action = "identity.provision"
    _atomic_json(_identity_path(root), registry)
    audit = _audit(
        root,
        tenant_id,
        action,
        _subject(actor),
        subject,
        {"role": role, "status": status},
    )
    return {
        "schema": IDENTITY_SCHEMA,
        "marker": "IDENTITY_LIFECYCLE_RECORDED",
        "eops_marker": "EOPS_IDENTITY_READY",
        "identity": existing,
        "audit": audit,
    }


def _validated_evidence_id(evidence_id: str | None, digest: str) -> str:
    supplied_id = evidence_id or "ev-" + digest[:32]
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", supplied_id):
        raise EnterpriseOpsError(
            "E_EVIDENCE_ID_INVALID", "evidence_id has an unsupported format"
        )
    return supplied_id


def put_evidence(
    root: Path,
    tenant_id: str,
    subject: str,
    payload: dict[str, Any],
    *,
    evidence_id: str | None = None,
) -> dict[str, Any]:
    """Store immutable tenant evidence only for an active operator or admin."""
    config = _ensure_initialized(root)
    tenant_id, subject = _tenant(tenant_id), _subject(subject)
    if config["tenant_id"] != tenant_id:
        raise EnterpriseOpsError(
            "E_TENANT_BOUNDARY",
            "evidence tenant differs from the initialized operations tenant",
        )
    _authorize(root, tenant_id, subject, {"operator", "admin", "reviewer"})
    if not isinstance(payload, dict) or payload.get("tenant_id") != tenant_id:
        raise EnterpriseOpsError(
            "E_EVIDENCE_TENANT",
            "evidence payload must be an object bound to the selected tenant",
        )
    digest = _sha(payload)
    supplied_id = _validated_evidence_id(evidence_id, digest)
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=int(config["retention_days"]))
    with _evidence_connection(root) as db:
        if not {
            "evidence_id",
            "tenant_id",
            "payload_json",
            "payload_sha256",
            "verdict",
            "created_at",
            "expires_at",
            "inserted_by",
        } <= {row[1] for row in db.execute("PRAGMA table_info(evidence)")}:
            raise EnterpriseOpsError(
                "E_OPS_SCHEMA", "evidence is missing required columns"
            )
        existing = db.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?", (supplied_id,)
        ).fetchone()
        if existing:
            if (
                existing["tenant_id"] != tenant_id
                or existing["payload_sha256"] != digest
            ):
                raise EnterpriseOpsError(
                    "E_EVIDENCE_IMMUTABLE",
                    "evidence id is already bound to different content",
                )
            return {
                "schema": EVIDENCE_SCHEMA,
                "marker": "EVIDENCE_REUSED",
                "eops_marker": "EOPS_EVIDENCE_READY",
                "evidence_id": supplied_id,
                "payload_sha256": digest,
                "tenant_id": tenant_id,
            }
        values = (
            supplied_id,
            tenant_id,
            _canonical(payload).decode("utf-8"),
            digest,
            str(payload.get("verdict", "UNKNOWN")),
            now.isoformat(),
            expires.isoformat(),
            subject,
        )
        db.execute(
            "INSERT INTO evidence (evidence_id,tenant_id,payload_json,payload_sha256,verdict,created_at,expires_at,inserted_by) VALUES (?,?,?,?,?,?,?,?)",
            values,
        )
    audit = _audit(
        root,
        tenant_id,
        "evidence.write",
        subject,
        supplied_id,
        {"payload_sha256": digest, "verdict": str(payload.get("verdict", "UNKNOWN"))},
    )
    return {
        "schema": EVIDENCE_SCHEMA,
        "marker": "EVIDENCE_RECORDED",
        "eops_marker": "EOPS_EVIDENCE_READY",
        "evidence_id": supplied_id,
        "payload_sha256": digest,
        "tenant_id": tenant_id,
        "expires_at": expires.isoformat(),
        "audit": audit,
    }


def _verify_evidence_rows(rows: Iterable[sqlite3.Row]) -> list[str]:
    errors: list[str] = []
    for row in rows:
        try:
            expected = _sha(json.loads(row["payload_json"]))
        except (json.JSONDecodeError, TypeError, ValueError):
            expected = ""
        if expected != row["payload_sha256"]:
            errors.append(f"evidence {row['evidence_id']}: payload hash mismatch")
    return errors


def _verify_audit_rows(rows: Iterable[sqlite3.Row]) -> list[str]:
    errors: list[str] = []
    previous = ""
    for row in rows:
        try:
            payload = json.loads(row["payload_json"])
        except json.JSONDecodeError:
            errors.append(f"audit {row['sequence']}: invalid payload JSON")
            previous = row["event_hash"]
            continue
        event = {
            "schema": "factory.enterprise-ops.audit.v1",
            "sequence": row["sequence"],
            "tenant_id": row["tenant_id"],
            "action": row["action"],
            "actor": row["actor"],
            "resource_id": row["resource_id"],
            "payload": payload,
            "previous_hash": row["previous_hash"],
            "created_at": row["created_at"],
        }
        if row["previous_hash"] != previous:
            errors.append(f"audit {row['sequence']}: previous hash mismatch")
        if _sha(event) != row["event_hash"]:
            errors.append(f"audit {row['sequence']}: event hash mismatch")
        previous = row["event_hash"]
    return errors


def verify_workspace(root: Path, tenant_id: str | None = None) -> dict[str, Any]:
    """Verify evidence digests and the tenant audit hash chain."""
    config = _ensure_initialized(root)
    tenant_id = _tenant(tenant_id or config["tenant_id"])
    if tenant_id != config["tenant_id"]:
        raise EnterpriseOpsError(
            "E_TENANT_BOUNDARY",
            "workspace verification cannot cross the initialized tenant",
        )
    with _evidence_connection(root) as db:
        if not {
            "evidence_id",
            "tenant_id",
            "payload_json",
            "payload_sha256",
            "created_at",
        } <= {row[1] for row in db.execute("PRAGMA table_info(evidence)")}:
            raise EnterpriseOpsError(
                "E_OPS_SCHEMA", "evidence is missing required columns"
            )
        evidence_rows = db.execute(
            "SELECT * FROM evidence WHERE tenant_id = ? ORDER BY created_at,evidence_id",
            (tenant_id,),
        ).fetchall()
        if not {
            "sequence",
            "tenant_id",
            "action",
            "actor",
            "resource_id",
            "payload_json",
            "previous_hash",
            "event_hash",
            "created_at",
        } <= {row[1] for row in db.execute("PRAGMA table_info(audit_events)")}:
            raise EnterpriseOpsError(
                "E_OPS_SCHEMA", "audit_events is missing required columns"
            )
        audit_rows = db.execute(
            "SELECT * FROM audit_events WHERE tenant_id = ? ORDER BY sequence",
            (tenant_id,),
        ).fetchall()
    errors = _verify_evidence_rows(evidence_rows) + _verify_audit_rows(audit_rows)
    return {
        "schema": OPS_SCHEMA,
        "marker": "OPS_WORKSPACE_VERIFIED" if not errors else "OPS_WORKSPACE_TAMPERED",
        "eops_marker": "EOPS_EVIDENCE_READY" if not errors else "EOPS_FAIL_CLOSED",
        "tenant_id": tenant_id,
        "evidence": len(evidence_rows),
        "audit_events": len(audit_rows),
        "valid": not errors,
        "errors": errors,
    }


def export_evidence(root: Path, out: Path) -> dict[str, Any]:
    """Export aggregate-safe evidence metadata and verification state."""
    verification = verify_workspace(root)
    config = _ensure_initialized(root)
    with _evidence_connection(root) as db:
        if not {
            "evidence_id",
            "tenant_id",
            "payload_sha256",
            "verdict",
            "created_at",
            "expires_at",
            "inserted_by",
        } <= {row[1] for row in db.execute("PRAGMA table_info(evidence)")}:
            raise EnterpriseOpsError(
                "E_OPS_SCHEMA", "evidence is missing required columns"
            )
        rows = db.execute(
            "SELECT evidence_id,payload_sha256,verdict,created_at,expires_at,inserted_by FROM evidence WHERE tenant_id = ? ORDER BY created_at,evidence_id",
            (config["tenant_id"],),
        ).fetchall()
    payload = {
        "schema": "factory.enterprise-ops.export.v1",
        "marker": "OPS_EXPORT_WRITTEN",
        "tenant_id": config["tenant_id"],
        "verification": verification,
        "records": [
            {
                "evidence_id": row["evidence_id"],
                "payload_sha256": row["payload_sha256"],
                "verdict": row["verdict"],
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
                "inserted_by": hashlib.sha256(
                    str(row["inserted_by"]).encode()
                ).hexdigest()[:16],
            }
            for row in rows
        ],
        "disclosure": "metadata-only; payloads, prompts, source paths, and credentials omitted",
    }
    path = _atomic_json(Path(out).resolve(), payload)
    return {**payload, "path": str(path)}


def _validate_command(command: Any) -> list[str]:
    if (
        not isinstance(command, list)
        or not command
        or not all(isinstance(part, str) and part for part in command)
    ):
        raise EnterpriseOpsError(
            "E_RUNNER_COMMAND_INVALID",
            "command must be a non-empty argv list; shell strings are rejected",
        )
    if any(part in {"&&", ";", "|", ">", "<", "`"} for part in command):
        raise EnterpriseOpsError(
            "E_RUNNER_COMMAND_INVALID", "shell operators are not allowed in proof argv"
        )
    return command


def _validate_runner_limits(
    backend: str, timeout_seconds: int, output_limit: int
) -> None:
    if backend not in {"docker", "process"}:
        raise EnterpriseOpsError(
            "E_RUNNER_BACKEND_INVALID", "backend must be docker or process"
        )
    if (
        not isinstance(timeout_seconds, int)
        or isinstance(timeout_seconds, bool)
        or not 1 <= timeout_seconds <= 3600
    ):
        raise EnterpriseOpsError(
            "E_RUNNER_TIMEOUT_INVALID", "timeout_seconds must be between 1 and 3600"
        )
    if (
        not isinstance(output_limit, int)
        or isinstance(output_limit, bool)
        or not 1024 <= output_limit <= 4 * 1024 * 1024
    ):
        raise EnterpriseOpsError(
            "E_RUNNER_OUTPUT_INVALID", "output_limit must be between 1024 and 4194304"
        )


def _runner_argv(
    workspace: Path,
    command: list[str],
    backend: str,
    timeout_seconds: int,
    image: str,
    allow_process_boundary: bool,
) -> tuple[list[str], dict[str, Any]]:
    if backend == "docker":
        if shutil.which("docker") is None:
            raise EnterpriseOpsError(
                "E_RUNNER_BACKEND_UNAVAILABLE",
                "Docker is not installed or not on PATH; process fallback is never implicit",
            )
        if not re.fullmatch(r"[A-Za-z0-9._/@:-]{1,200}", image):
            raise EnterpriseOpsError(
                "E_RUNNER_IMAGE_INVALID", "Docker image has an unsupported format"
            )
        argv = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--cpus",
            "1",
            "--memory",
            "512m",
            "--pids-limit",
            "256",
            "-v",
            f"{workspace.as_posix()}:/workspace:ro",
            "-w",
            "/workspace",
            image,
            *command,
        ]
        posture = {
            "backend": "docker",
            "isolation": "container",
            "network": "none",
            "filesystem": "read-only",
            "resource_limits": {"cpus": 1, "memory_mb": 512, "pids": 256},
        }
        return argv, posture
    if not allow_process_boundary:
        raise EnterpriseOpsError(
            "E_RUNNER_ISOLATION_REQUIRED",
            "process execution requires --allow-process-boundary and is never labelled isolated",
        )
    return command, {
        "backend": "process",
        "isolation": "not-isolated",
        "network": "not-enforced",
        "filesystem": "workspace-process",
        "resource_limits": {"timeout_seconds": timeout_seconds},
    }


def _execute_runner(
    argv: list[str], workspace: Path, timeout_seconds: int
) -> dict[str, Any]:
    """Supervise the exact argv while retaining only bounded temporary captures."""
    capture_root = workspace / OPS_DIR
    try:
        for directory in (workspace / ".factory", capture_root):
            _require_capture_path(directory, workspace)
            directory.mkdir(exist_ok=True)
            _require_capture_path(directory, workspace)
        temporary = tempfile.TemporaryDirectory(
            prefix=".proof-capture-", dir=capture_root
        )
    except (OSError, EnterpriseOpsError) as exc:
        raise EnterpriseOpsError(
            "E_RUNNER_CAPTURE", "proof output capture could not be prepared"
        ) from exc

    capture_dir = Path(temporary.name)
    stdout_path, stderr_path = capture_dir / "stdout.bin", capture_dir / "stderr.bin"
    try:
        _require_capture_path(capture_dir, workspace)
        captures = _runtime_process._open_capture_files(stdout_path, stderr_path)
    except (OSError, EnterpriseOpsError) as exc:
        _cleanup_capture_directory(temporary)
        raise EnterpriseOpsError(
            "E_RUNNER_CAPTURE", "proof output capture could not be prepared"
        ) from exc

    started = time.monotonic()
    deadline = started + timeout_seconds
    facts = _runtime_process._facts()
    facts["timeout_seconds"] = timeout_seconds
    try:
        # _run_command inherited the caller environment. Keep that behavior for
        # proof tools such as Docker, whose endpoint/context can be environment
        # configured, while reusing the existing bounded stream supervisor.
        child = _runtime_process._launch(argv, workspace, os.environ.copy())
    except OSError:
        _runtime_process._close_capture_files(*captures)
        facts = _runtime_process._launch_error_facts(facts, started)
        capture_cleanup_confirmed = _cleanup_capture_directory(temporary)
        return {
            "facts": facts,
            "stdout": "",
            "stderr": "",
            "capture_cleanup_confirmed": capture_cleanup_confirmed,
            "capture_read_complete": False,
        }

    execution_started = time.monotonic()
    try:
        facts = _runtime_process._run_child_bounded(
            child,
            facts,
            timeout_seconds,
            deadline,
            execution_started,
            captures[0],
            captures[1],
            None,
        )
    except Exception:
        # The supervisor attempts termination and joins its readers before
        # raising. Do not claim that cleanup succeeded on this exceptional path.
        _stop_runner_after_supervisor_error(child)
        facts.update(
            exit_code=child.poll(),
            launch_error=False,
            cleanup_confirmed=False,
            termination_reason="supervisor_error",
            supervisor_error=True,
        )

    stdout_bytes, stdout_ok, stdout_overflow = _read_capture(stdout_path, workspace)
    stderr_bytes, stderr_ok, stderr_overflow = _read_capture(stderr_path, workspace)
    facts["capture_file_limit_exceeded"] = stdout_overflow or stderr_overflow
    capture_cleanup_confirmed = _cleanup_capture_directory(temporary)
    return {
        "facts": facts,
        "stdout": stdout_bytes.decode("utf-8", errors="replace"),
        "stderr": stderr_bytes.decode("utf-8", errors="replace"),
        "capture_cleanup_confirmed": capture_cleanup_confirmed,
        "capture_read_complete": (
            stdout_ok and stderr_ok and not facts["capture_file_limit_exceeded"]
        ),
    }


def _stop_runner_after_supervisor_error(child: Any) -> None:
    try:
        _runtime_process._stop(child)
    except Exception:
        pass
    if child.poll() is None:
        try:
            child.kill()
            child.wait(timeout=10)
        except Exception:
            pass
    for stream in (child.stdout, child.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _require_capture_path(path: Path, workspace: Path) -> None:
    try:
        resolved_workspace = workspace.resolve(strict=True)
        path.resolve(strict=False).relative_to(resolved_workspace)
        candidate = path
        while candidate != resolved_workspace:
            try:
                entry = candidate.lstat()
            except FileNotFoundError:
                candidate = candidate.parent
                continue
            attributes = getattr(entry, "st_file_attributes", 0)
            if stat.S_ISLNK(entry.st_mode) or attributes & getattr(
                stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
            ):
                raise OSError("capture path is redirected")
            candidate = candidate.parent
        entry = resolved_workspace.lstat()
        attributes = getattr(entry, "st_file_attributes", 0)
        if stat.S_ISLNK(entry.st_mode) or attributes & getattr(
            stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
        ):
            raise OSError("capture workspace is redirected")
    except (OSError, ValueError) as exc:
        raise EnterpriseOpsError(
            "E_RUNNER_CAPTURE", "proof output capture path is not safe"
        ) from exc


def _read_capture(path: Path, workspace: Path) -> tuple[bytes, bool, bool]:
    try:
        _require_capture_path(path, workspace)
        with path.open("rb") as stream:
            data = stream.read(_runtime_process.MAX_OUTPUT + 1)
        exceeded = len(data) > _runtime_process.MAX_OUTPUT
        return data[: _runtime_process.MAX_OUTPUT], not exceeded, exceeded
    except OSError:
        return b"", False, False
    except EnterpriseOpsError:
        return b"", False, False


def _cleanup_capture_directory(temporary: tempfile.TemporaryDirectory) -> bool:
    try:
        temporary.cleanup()
    except OSError:
        return False
    return True


def _runner_completion_facts(
    backend: str,
    process_facts: dict[str, Any],
    execution: dict[str, Any],
    truncated: bool,
) -> dict[str, Any]:
    timed_out = process_facts["timed_out"]
    output_overflow = process_facts["output_limit_exceeded"]
    aborted_docker = backend == "docker" and (timed_out or output_overflow)
    return {
        "aborted_docker": aborted_docker,
        "container_cleanup": (
            "NOT_INDEPENDENTLY_VERIFIED" if backend == "docker" else "NOT_APPLICABLE"
        ),
        "output_complete": not (
            truncated
            or output_overflow
            or timed_out
            or not process_facts["cleanup_confirmed"]
            or aborted_docker
            or not execution["capture_cleanup_confirmed"]
            or not execution["capture_read_complete"]
        ),
    }


def run_proof(
    root: Path,
    command: list[str],
    *,
    backend: str = "docker",
    timeout_seconds: int = 120,
    output_limit: int = 65536,
    image: str = "python:3.12-slim",
    allow_process_boundary: bool = False,
) -> dict[str, Any]:
    """Run one bounded proof command with explicit isolation posture."""
    config = _ensure_initialized(root)
    workspace = _ops_root(root)
    command = _validate_command(command)
    _validate_runner_limits(backend, timeout_seconds, output_limit)
    argv, posture = _runner_argv(
        workspace, command, backend, timeout_seconds, image, allow_process_boundary
    )
    started = time.perf_counter()
    execution = _execute_runner(argv, workspace, timeout_seconds)
    process_facts = execution["facts"]
    if process_facts["launch_error"]:
        raise EnterpriseOpsError("E_RUNNER_EXECUTION", "proof command could not start")
    stdout, stderr = execution["stdout"], execution["stderr"]
    combined = stdout + ("\n" if stdout and stderr else "") + stderr
    truncated = len(combined) > output_limit
    completion = _runner_completion_facts(backend, process_facts, execution, truncated)
    result = {
        "schema": RUNNER_SCHEMA,
        "marker": "RUNNER_ISOLATION_ENFORCED"
        if posture["isolation"] == "container"
        else "RUNNER_NOT_ISOLATED",
        "eops_marker": "EOPS_RUNNER_READY",
        "tenant_id": config["tenant_id"],
        "command": command,
        "posture": posture,
        "status": _proof_runner_status(
            process_facts["timed_out"],
            process_facts["exit_code"],
            truncated,
            process_facts,
            execution["capture_cleanup_confirmed"],
            execution["capture_read_complete"],
            completion["aborted_docker"],
        ),
        "exit_code": process_facts["exit_code"],
        "elapsed_ms": round((time.perf_counter() - started) * 1000),
        "output": combined[:output_limit],
        "output_truncated": truncated,
        "output_complete": completion["output_complete"],
        "process_facts": {
            **process_facts,
            "cleanup_scope": "host child process and captured stream readers only",
            "capture_limit_bytes_per_stream": _runtime_process.MAX_OUTPUT,
            "capture_cleanup_confirmed": execution["capture_cleanup_confirmed"],
            "capture_read_complete": execution["capture_read_complete"],
            "capture_file_limit_exceeded": process_facts.get(
                "capture_file_limit_exceeded", False
            ),
        },
        "container_cleanup": completion["container_cleanup"],
        "authority": {
            "source_write": False,
            "merge": False,
            "deploy": False,
            "secrets": False,
        },
    }
    result["receipt_sha256"] = _sha(
        {key: value for key, value in result.items() if key != "receipt_sha256"}
    )
    return result


def _proof_runner_status(
    timed_out,
    exit_code,
    truncated,
    process_facts,
    capture_cleanup_confirmed,
    capture_read_complete,
    aborted_docker,
):
    if timed_out:
        return "timeout"
    if (
        truncated
        or process_facts["output_limit_exceeded"]
        or not process_facts["cleanup_confirmed"]
        or not capture_cleanup_confirmed
        or not capture_read_complete
        or aborted_docker
    ):
        return "incomplete"
    if exit_code != 0:
        return "failed"
    return "passed"


def _normalize_changed_paths(
    workspace: Path, changed_paths: Iterable[str]
) -> list[str]:
    normalized: list[str] = []
    for path in sorted({_require(path, "changed_path") for path in changed_paths}):
        candidate = (workspace / path).resolve()
        try:
            normalized.append(candidate.relative_to(workspace).as_posix())
        except ValueError as exc:
            raise EnterpriseOpsError(
                "E_PATH_ESCAPE", "changed path must stay inside the workspace"
            ) from exc
    return normalized


def _read_proof_receipts(
    workspace: Path, proof_receipts: Iterable[str]
) -> list[dict[str, Any]]:
    receipts: list[dict[str, Any]] = []
    for item in proof_receipts:
        path = Path(item) if Path(item).is_absolute() else workspace / item
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EnterpriseOpsError(
                "E_PROOF_RECEIPT_INVALID", f"proof receipt cannot be read: {exc}"
            ) from exc
        if (
            isinstance(value, dict)
            and not value.get("output_truncated", False)
            and (
                value.get("verified") is True
                or value.get("status") in {"verified", "passed"}
            )
        ):
            receipts.append(value)
    return receipts


def _receipt_paths(
    receipts: Iterable[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    indexed: dict[str, list[dict[str, Any]]] = {}
    for receipt in receipts:
        for path in receipt.get("changed_paths", []):
            indexed.setdefault(str(path), []).append(receipt)
    return indexed


def evaluate_required_checks(
    root: Path, changed_paths: Iterable[str], *, proof_receipts: Iterable[str] = ()
) -> dict[str, Any]:
    """Evaluate proof freshness for a diff without granting merge authority."""
    config = _ensure_initialized(root)
    workspace = _ops_root(root)
    normalized = _normalize_changed_paths(workspace, changed_paths)
    receipts = _read_proof_receipts(workspace, proof_receipts)
    indexed = _receipt_paths(receipts)
    missing = [path for path in normalized if path not in indexed]
    stale = []
    for path in normalized:
        changed = workspace / path
        if changed.exists() and any(
            item.get("created_at")
            and _parse_timestamp(item["created_at"]) < changed.stat().st_mtime
            for item in indexed.get(path, [])
        ):
            stale.append(path)
    decision = (
        "READY_FOR_HUMAN_REVIEW" if not missing and not stale else "REVIEW_REQUIRED"
    )
    return {
        "schema": CHECK_SCHEMA,
        "marker": "REQUIRED_CHECKS_READY"
        if decision == "READY_FOR_HUMAN_REVIEW"
        else "REQUIRED_CHECKS_REVIEW_REQUIRED",
        "eops_marker": "EOPS_CHECK_READY",
        "tenant_id": config["tenant_id"],
        "changed_paths": normalized,
        "proof_receipts": len(receipts),
        "missing": sorted(set(missing)),
        "stale": sorted(set(stale)),
        "decision": decision,
        "authority": {"merge": False, "deploy": False, "release": False},
    }


def _parse_timestamp(value: str) -> float:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return 0.0


def _outcome_rows(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    path = _outcomes_path(root)
    if not path.exists():
        return [], []
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    previous = ""
    for index, line in enumerate(
        path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
    ):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"line {index}: invalid JSON")
            continue
        supplied = value.get("event_sha256")
        core = {key: item for key, item in value.items() if key != "event_sha256"}
        if supplied != _sha(core):
            errors.append(f"line {index}: event hash mismatch")
        if value.get("previous_sha256", "") != previous:
            errors.append(f"line {index}: previous hash mismatch")
        previous = str(supplied or "")
        rows.append(value)
    return rows, errors


def record_outcome(
    root: Path,
    tenant_id: str,
    subject: str,
    *,
    service: str,
    environment: str,
    result: str,
    duration_ms: int,
    deployed: bool = False,
    incident: bool = False,
    rollback: bool = False,
) -> dict[str, Any]:
    """Append one allowlisted outcome event to the hash-linked operations ledger."""
    config = _ensure_initialized(root)
    tenant_id, subject = _tenant(tenant_id), _subject(subject)
    if tenant_id != config["tenant_id"]:
        raise EnterpriseOpsError(
            "E_TENANT_BOUNDARY",
            "outcome tenant differs from the initialized operations tenant",
        )
    _authorize(root, tenant_id, subject, {"operator", "admin", "service_owner"})
    service, environment, result = (
        _require(service, "service"),
        _require(environment, "environment"),
        _require(result, "result").lower(),
    )
    if result not in SAFE_RESULT_SET:
        raise EnterpriseOpsError(
            "E_OUTCOME_RESULT_INVALID",
            f"result must be one of {sorted(SAFE_RESULT_SET)}",
        )
    if (
        not isinstance(duration_ms, int)
        or isinstance(duration_ms, bool)
        or duration_ms < 0
    ):
        raise EnterpriseOpsError(
            "E_OUTCOME_DURATION_INVALID", "duration_ms must be a non-negative integer"
        )
    rows, errors = _outcome_rows(root)
    if errors:
        raise EnterpriseOpsError("E_OUTCOME_LEDGER_TAMPERED", "; ".join(errors))
    event = {
        "schema": OUTCOME_SCHEMA,
        "marker": "OUTCOME_RECORDED",
        "eops_marker": "EOPS_OUTCOME_READY",
        "tenant_id": tenant_id,
        "actor": subject,
        "service": service,
        "environment": environment,
        "result": result,
        "duration_ms": duration_ms,
        "deployed": bool(deployed),
        "incident": bool(incident),
        "rollback": bool(rollback),
        "created_at": _now(),
        "previous_sha256": rows[-1]["event_sha256"] if rows else "",
    }
    event["event_sha256"] = _sha(event)
    path = _outcomes_path(root)
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    return event


def outcome_summary(root: Path) -> dict[str, Any]:
    """Return aggregate outcome counts and integrity status."""
    rows, errors = _outcome_rows(root)
    deployments = sum(bool(item.get("deployed")) for item in rows)
    incidents = sum(bool(item.get("incident")) for item in rows)
    rollbacks = sum(bool(item.get("rollback")) for item in rows)
    return {
        "schema": OUTCOME_SCHEMA,
        "marker": "OUTCOME_SUMMARY_RECONCILED"
        if not errors
        else "OUTCOME_SUMMARY_TAMPERED",
        "events": len(rows),
        "deployments": deployments,
        "incidents": incidents,
        "rollbacks": rollbacks,
        "failed": sum(item.get("result") == "failure" for item in rows),
        "change_failure_rate": (incidents + rollbacks) / deployments
        if deployments
        else None,
        "integrity": {"valid": not errors, "errors": errors},
        "claim_boundary": "aggregate observations only; not a DORA benchmark or causal productivity claim",
    }


def export_otel(root: Path, out: Path) -> dict[str, Any]:
    """Export allowlisted outcome events in a small OTLP-shaped JSON envelope."""
    rows, errors = _outcome_rows(root)
    if errors:
        raise EnterpriseOpsError("E_OUTCOME_LEDGER_TAMPERED", "; ".join(errors))
    payload = {
        "schema": OTEL_SCHEMA,
        "marker": "OTEL_EXPORT_WRITTEN",
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {
                            "key": "service.name",
                            "value": {"stringValue": row["service"]},
                        },
                        {
                            "key": "deployment.environment",
                            "value": {"stringValue": row["environment"]},
                        },
                    ]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": str(row["event_sha256"])[:32],
                                "spanId": str(row["event_sha256"])[32:48],
                                "kind": 1,  # SPAN_KIND_INTERNAL; OTLP/JSON encodes enums as integers
                                "name": "factory.outcome",
                                "startTimeUnixNano": int(
                                    _parse_timestamp(row["created_at"]) * 1_000_000_000
                                ),
                                "endTimeUnixNano": int(
                                    _parse_timestamp(row["created_at"]) * 1_000_000_000
                                )
                                + int(row["duration_ms"]) * 1_000_000,
                                "durationNano": int(row["duration_ms"]) * 1_000_000,
                                "status": {
                                    "code": 1
                                    if row["result"] in {"success", "deployed"}
                                    else 2
                                },
                                "attributes": [
                                    {
                                        "key": "factory.result",
                                        "value": {"stringValue": row["result"]},
                                    },
                                    {
                                        "key": "factory.deployed",
                                        "value": {"boolValue": bool(row["deployed"])},
                                    },
                                    {
                                        "key": "factory.incident",
                                        "value": {"boolValue": bool(row["incident"])},
                                    },
                                    {
                                        "key": "factory.rollback",
                                        "value": {"boolValue": bool(row["rollback"])},
                                    },
                                ],
                            }
                        ]
                    }
                ],
            }
            for row in rows
        ],
        "events": len(rows),
        "disclosure": "allowlisted outcome metadata only; no prompts, paths, source, or credentials",
    }
    path = _atomic_json(Path(out).resolve(), payload)
    return {**payload, "path": str(path)}


def _otlp_endpoint_parts(endpoint: str) -> Any:
    """Parse an endpoint, refusing malformed URLs and URLs without a host."""

    try:
        parts = urlsplit(endpoint)
        host = parts.hostname
    except ValueError as error:
        raise EnterpriseOpsError("E_OTEL_ENDPOINT_INVALID", str(error)) from error
    if not host:
        raise EnterpriseOpsError(
            "E_OTEL_ENDPOINT_INVALID", "OTLP endpoint needs a host"
        )
    return parts


def _otlp_traces_url(endpoint: str) -> str:
    """Return the collector's /v1/traces URL after refusing unsafe endpoints."""
    parts = _otlp_endpoint_parts(endpoint)
    loopback = parts.hostname in {"localhost", "127.0.0.1", "::1"}
    if parts.scheme != "https" and not (parts.scheme == "http" and loopback):
        raise EnterpriseOpsError(
            "E_OTEL_ENDPOINT_INVALID",
            "OTLP endpoint must be https, or http on a loopback host",
        )
    if parts.username or parts.password or parts.query or parts.fragment:
        raise EnterpriseOpsError(
            "E_OTEL_ENDPOINT_INVALID",
            "OTLP endpoint must not carry credentials, a query or a fragment",
        )
    base = endpoint.rstrip("/")
    return base if base.endswith("/v1/traces") else base + "/v1/traces"


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    """A redirected POST would become a bodiless GET elsewhere; fail instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Refuse every redirect so urllib raises the 3xx as an HTTP error."""
        return None


def push_otel(root: Path, out: Path, endpoint: str, timeout: float = 10.0) -> dict:
    """Write the export, then POST its spans to an OTLP/HTTP JSON collector.

    Each push sends the whole verified ledger; trace and span IDs come from the
    event hashes, so a collector sees the same IDs for an event on every push.
    """
    url = _otlp_traces_url(endpoint)
    exported = export_otel(root, out)
    body = json.dumps({"resourceSpans": exported["resourceSpans"]}).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, method="POST", headers={"Content-Type": "application/json"}
    )
    # Loopback http must never travel through an environment proxy in cleartext.
    proxies = {} if urllib.parse.urlsplit(url).scheme == "http" else None
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler(proxies), _RefuseRedirect
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            status, reply = int(response.status), response.read(65536)
    except (urllib.error.URLError, http.client.HTTPException, OSError) as error:
        raise EnterpriseOpsError("E_OTEL_PUSH_FAILED", str(error)) from error
    rejected = _otlp_rejected_spans(reply)
    if not 200 <= status < 300 or rejected:
        raise EnterpriseOpsError(
            "E_OTEL_PUSH_FAILED",
            f"collector returned {status}; rejected spans {rejected}",
        )
    return {
        **exported,
        "marker": "OTEL_EXPORT_PUSHED",
        "endpoint": url,
        "status": status,
    }


def _otlp_rejected_spans(reply: bytes) -> int:
    """Rejected span count from an OTLP/JSON partialSuccess reply; 0 when absent."""
    try:
        value = json.loads(reply or b"{}")
    except ValueError:
        return 0
    partial = value.get("partialSuccess") if isinstance(value, dict) else None
    try:
        return int((partial or {}).get("rejectedSpans") or 0)
    except (TypeError, ValueError):
        return 1


def _sla_manifest(manifest: Path | None) -> dict[str, Any]:
    if manifest is None:
        return {}
    supplied = _load_json(Path(manifest), code="E_SLA_MANIFEST_INVALID")
    if not isinstance(supplied, dict):
        raise EnterpriseOpsError(
            "E_SLA_MANIFEST_INVALID", "SLA manifest must be a JSON object"
        )
    gates = supplied.get("gates", supplied)
    if not isinstance(gates, dict):
        raise EnterpriseOpsError(
            "E_SLA_MANIFEST_INVALID", "SLA manifest gates must be an object"
        )
    return gates


def _sla_gate_result(gate: str, value: Any) -> dict[str, Any]:
    verified = (
        isinstance(value, dict)
        and value.get("verified") is True
        and isinstance(value.get("evidence"), str)
        and bool(value["evidence"].strip())
    )
    if gate == "signed_acceptance":
        verified = (
            verified
            and isinstance(value, dict)
            and bool(
                re.fullmatch(r"[0-9a-f]{64}", str(value.get("signature_sha256", "")))
            )
        )
    return {
        "verified": verified,
        "evidence": value.get("evidence") if isinstance(value, dict) else None,
    }


def evaluate_sla(
    root: Path, manifest: Path | None = None, *, out: Path | None = None
) -> dict[str, Any]:
    """Evaluate seven SLA activation gates without activating a contract."""
    _ensure_initialized(root)
    gates = _sla_manifest(manifest)
    results = {
        gate: _sla_gate_result(gate, gates.get(gate)) for gate in KNOWN_SLA_GATES
    }
    missing = [name for name, item in results.items() if not item["verified"]]
    payload = {
        "schema": SLA_SCHEMA,
        "marker": "SLA_READINESS_RECORDED",
        "eops_marker": "EOPS_SLA_READY",
        "status": "READY_FOR_CONTRACT" if not missing else "PROPOSED",
        "active": False,
        "gates": results,
        "missing_gates": missing,
        "authority": {"activate": False, "contract": False, "billing": False},
        "claim_boundary": "readiness evidence is not a live SLA or response-time guarantee",
    }
    if out is not None:
        payload["path"] = str(_atomic_json(Path(out).resolve(), payload))
    return payload


def workspace_status(root: Path) -> dict[str, Any]:
    """Return the compact, novice-friendly golden-path status read model."""
    try:
        config = _ensure_initialized(root)
    except EnterpriseOpsError as exc:
        if exc.code != "E_OPS_NOT_INITIALIZED":
            raise
        return {
            "schema": OPS_SCHEMA,
            "marker": "OPS_NOT_INITIALIZED",
            "eops_marker": "EOPS_GOLDEN_READY",
            "markers": ["EOPS_GOLDEN_READY"],
            "initialized": False,
            "next": "factory ops init --tenant <tenant> --owner <subject>",
            "authority": {
                "merge": False,
                "deploy": False,
                "billing": False,
                "sso_enrollment": False,
                "sla_activation": False,
            },
        }
    identities = _identities(root)
    verification = verify_workspace(root)
    outcome = outcome_summary(root)
    docker_available = shutil.which("docker") is not None
    active = sum(item.get("status") == "active" for item in identities)
    if not verification["valid"]:
        next_action = "factory ops export --out .factory/ops/evidence-export.json (investigate tamper first)"
    elif not active:
        next_action = (
            "factory ops identity provision <subject> --role operator --actor <admin>"
        )
    elif not docker_available:
        next_action = "install Docker for isolated proofs, or explicitly use --allow-process-boundary for local-only checks"
    else:
        next_action = "factory ops checks --changed <path> --proof <receipt.json>"
    status_marker = "EOPS_GOLDEN_READY" if verification["valid"] else "EOPS_FAIL_CLOSED"
    return {
        "schema": OPS_SCHEMA,
        "marker": "OPS_STATUS_READY",
        "eops_marker": status_marker,
        "markers": [
            "EOPS_EVIDENCE_READY" if verification["valid"] else "EOPS_FAIL_CLOSED",
            "EOPS_IDENTITY_READY",
            "EOPS_RUNNER_READY",
            "EOPS_CHECK_READY",
            "EOPS_OUTCOME_READY",
            "EOPS_SLA_READY",
            status_marker,
        ],
        "initialized": True,
        "tenant_id": config["tenant_id"],
        "evidence": verification["evidence"],
        "audit": {
            "events": verification["audit_events"],
            "valid": verification["valid"],
        },
        "identities": {
            "total": len(identities),
            "active": active,
            "suspended": sum(item.get("status") == "suspended" for item in identities),
            "revoked": sum(item.get("status") == "revoked" for item in identities),
        },
        "runner": {
            "docker_available": docker_available,
            "isolated_backend": "docker" if docker_available else None,
            "process_backend": "not-isolated",
            "network_enforcement": "none only in Docker backend",
        },
        "checks": {
            "eops_marker": "EOPS_CHECK_READY",
            "decision": "NOT_EVALUATED",
            "authority": {"merge": False, "deploy": False, "release": False},
        },
        "outcomes": outcome,
        "sla": evaluate_sla(root),
        "golden_path": config["golden_path"],
        "next": next_action,
        "authority": config["authority"],
    }


"""factoryline.commercial_usage - atomic local reservation ledger.

This is the local usage ledger behind the commercial gate. It lives in a
user-level data directory (default ~/.factoryline/commercial, override with
FACTORY_COMMERCIAL_HOME), NOT in any project's resettable .factory folder, so
deleting a workspace does not rewrite history.

Honesty boundary, stated up front: this is a transparent soft counter on the
user's own machine. A determined user can edit or delete it, and it cannot see
other devices. Strong cross-device limits require a separately approved
account/entitlement service; this ledger is the client-side half of that
contract (reserve/finalize/release with idempotency), not a tamper-proof meter.

Semantics:
- reserve -> one workflow admitted; holds a slot until finalize or release.
- finalize(outcome=completed) -> the workflow ran to a terminal result; counts.
- release(outcome=tool_error|rejected) -> internal error or rejected start;
  never counts. A real check finding a defect is a completed workflow, not a
  tool error.
- A retry with the same idempotency key returns the original reservation
  instead of double charging.
- Open reservations older than the TTL (default 6h) are expired on next load,
  so a crashed process cannot hold a slot forever.
- Clock rollback never grants extra allowance: periods and expiry are computed
  from max(now, newest timestamp ever recorded in this ledger).

All mutations happen under a per-home thread lock and an exclusive native
process lock (POSIX flock or a Windows byte-range lock) around a
read-modify-append of a JSONL event log, so concurrent callers cannot both
spend the last slot. Unsupported or failed locking aborts the operation.
"""


class _FcntlBackend(Protocol):
    LOCK_EX: int
    LOCK_UN: int

    def flock(self, descriptor: int, operation: int) -> None: ...


fcntl: _FcntlBackend | None
try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows uses msvcrt locking below
    fcntl = None
else:
    fcntl = cast(_FcntlBackend, _fcntl)

_OS_NAME = os.name
_THREAD_LOCKS: weakref.WeakValueDictionary = weakref.WeakValueDictionary()
_THREAD_LOCKS_GUARD = threading.Lock()

RESERVATION_TTL_SECONDS = 6 * 60 * 60
LEDGER_FILENAME = "usage-ledger.jsonl"
LOCK_FILENAME = "usage-ledger.lock"

RESERVE = "reserve"
FINALIZE = "finalize"
RELEASE = "release"
EXPIRE = "expire"

COMPLETED = "completed"
TOOL_ERROR = "tool_error"
REJECTED = "rejected"
SETTLE_OUTCOMES = frozenset({COMPLETED, TOOL_ERROR, REJECTED})

# Repair-rerun compatibility, defined explicitly: a rerun is the same change
# when scope and plan digests match the original workflow. A new candidate
# digest alone never disqualifies a repair (the repair changes the candidate);
# expanded scope or a different plan is a new workflow, not a rerun.
RERUN_BINDING_FIELDS = ("scope_digest", "plan_digest")


class CommercialUsageError(PrefixedCodedRuntimeError):
    pass


def default_home() -> Path:
    """Resolve the user-local commercial ledger and entitlement directory."""
    override = os.environ.get("FACTORY_COMMERCIAL_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".factoryline" / "commercial"


def _thread_lock_for(path: Path) -> threading.Lock:
    """Share one in-process lock across ledger instances for the same home."""
    key = os.path.normcase(str(path.resolve()))
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


def _acquire_file_lock(lock_file: Any) -> Literal["windows", "posix"]:
    """Acquire a fail-closed process lock and return the backend to release."""
    descriptor = lock_file.fileno()
    if _OS_NAME == "nt":
        try:
            import msvcrt

            lock_file.seek(0)
            msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)
            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.seek(0)
                lock_file.write(b"\0")
                lock_file.flush()
        except (ImportError, OSError) as exc:
            raise CommercialUsageError(
                "E_LEDGER_LOCK_UNAVAILABLE", "could not acquire the ledger lock safely"
            ) from exc
        return "windows"
    if _OS_NAME == "posix" and fcntl is not None:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
        except OSError as exc:
            raise CommercialUsageError(
                "E_LEDGER_LOCK_UNAVAILABLE", "could not acquire the ledger lock safely"
            ) from exc
        return "posix"
    raise CommercialUsageError(
        "E_LEDGER_LOCK_UNAVAILABLE", "no supported process lock is available"
    )


def _release_file_lock(lock_file: Any, backend: Literal["windows", "posix"]) -> None:
    descriptor = lock_file.fileno()
    try:
        if backend == "windows":
            import msvcrt

            lock_file.seek(0)
            msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        elif backend == "posix" and fcntl is not None:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        else:
            raise CommercialUsageError(
                "E_LEDGER_LOCK_UNAVAILABLE", "the ledger lock backend is unavailable"
            )
    except (ImportError, OSError) as exc:
        raise CommercialUsageError(
            "E_LEDGER_LOCK_UNAVAILABLE", "could not release the ledger lock safely"
        ) from exc


def _utc(now: datetime) -> datetime:
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _parse_ts(value: Any) -> datetime:
    if not isinstance(value, str):
        raise CommercialUsageError("E_LEDGER_CORRUPT", "event timestamp missing")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CommercialUsageError(
            "E_LEDGER_CORRUPT", f"bad timestamp {value!r}"
        ) from exc
    return _utc(parsed)


def _iso(now: datetime) -> str:
    return _utc(now).isoformat()


@dataclass
class Reservation:
    reservation_id: str
    subject: str
    period: str
    workflow_id: str
    idempotency_key: str
    binding: dict[str, Any]
    rerun_of: str | None
    status: str = "open"  # open | finalized | released | expired
    outcome: str | None = None
    created_at: str = ""
    closed_at: str | None = None
    replayed: bool = False

    def as_dict(self) -> dict[str, Any]:
        """Return the stable JSON-serializable public representation."""
        return {
            "reservation_id": self.reservation_id,
            "subject": self.subject,
            "period": self.period,
            "workflow_id": self.workflow_id,
            "idempotency_key": self.idempotency_key,
            "binding": self.binding,
            "rerun_of": self.rerun_of,
            "status": self.status,
            "outcome": self.outcome,
            "created_at": self.created_at,
            "closed_at": self.closed_at,
            "replayed": self.replayed,
        }


@dataclass
class LedgerState:
    reservations: dict[str, Reservation] = field(default_factory=dict)
    by_idempotency_key: dict[str, str] = field(default_factory=dict)
    max_seen: datetime = field(
        default_factory=lambda: datetime(1970, 1, 1, tzinfo=timezone.utc)
    )
    clock_rollback_seen: bool = False

    def effective_now(self, now: datetime) -> datetime:
        """Clamp the supplied clock to the newest recorded event timestamp."""
        now = _utc(now)
        return max(now, self.max_seen)

    def counts_toward_allowance(self, reservation: Reservation) -> bool:
        """Count only original workflows with open or finalized reservations."""
        return reservation.rerun_of is None and reservation.status in {
            "open",
            "finalized",
        }

    def used(self, subject: str, period: str) -> int:
        """Count allowance-consuming workflows for one subject and UTC period."""
        return sum(
            1
            for r in self.reservations.values()
            if r.subject == subject
            and r.period == period
            and self.counts_toward_allowance(r)
        )

    def reruns_used(self, subject: str, original_workflow_id: str) -> int:
        """Count open and finalized repair reruns for the original workflow."""
        return sum(
            1
            for r in self.reservations.values()
            if r.subject == subject
            and r.rerun_of == original_workflow_id
            and r.status in {"open", "finalized"}
        )

    def find_original(self, subject: str, workflow_id: str) -> Reservation | None:
        """Find the finalized original workflow for this exact subject."""
        for r in self.reservations.values():
            if (
                r.subject == subject
                and r.workflow_id == workflow_id
                and r.rerun_of is None
                and r.status == "finalized"
            ):
                return r
        return None


def _apply_ledger_event(state: LedgerState, event: dict[str, Any]) -> None:
    """Replay one decoded JSON event into the in-memory ledger state."""
    event_timestamp = _parse_ts(event.get("ts"))
    if event_timestamp > state.max_seen:
        state.max_seen = event_timestamp
    kind = event.get("event")
    rid: Any = event.get("reservation_id")
    if kind == RESERVE:
        new_reservation = Reservation(
            reservation_id=rid,
            subject=event["subject"],
            period=event["period"],
            workflow_id=event["workflow_id"],
            idempotency_key=event["idempotency_key"],
            binding=event.get("binding") or {},
            rerun_of=event.get("rerun_of"),
            created_at=event["ts"],
        )
        state.reservations[rid] = new_reservation
        state.by_idempotency_key[new_reservation.idempotency_key] = rid
    elif kind in {FINALIZE, RELEASE, EXPIRE}:
        existing_reservation = state.reservations.get(rid)
        if existing_reservation is None or existing_reservation.status != "open":
            return
        existing_reservation.status = {
            FINALIZE: "finalized",
            RELEASE: "released",
            EXPIRE: "expired",
        }[kind]
        existing_reservation.outcome = event.get("outcome")
        existing_reservation.closed_at = event["ts"]
    else:
        raise CommercialUsageError("E_LEDGER_CORRUPT", f"unknown event {kind!r}")


class UsageLedger:
    """Append-only JSONL ledger with process- and thread-serialized updates."""

    def __init__(
        self,
        home: str | Path | None = None,
        *,
        ttl_seconds: int = RESERVATION_TTL_SECONDS,
    ):
        self.home = Path(home) if home is not None else default_home()
        self.path = self.home / LEDGER_FILENAME
        self.lock_path = self.home / LOCK_FILENAME
        self.ttl_seconds = ttl_seconds

    @contextmanager
    def _locked(self) -> Iterator[None]:
        thread_lock = _thread_lock_for(self.lock_path)
        with thread_lock:
            self.home.mkdir(parents=True, exist_ok=True)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
            try:
                descriptor = os.open(self.lock_path, flags, 0o600)
            except OSError as exc:
                raise CommercialUsageError(
                    "E_LEDGER_LOCK_UNAVAILABLE", "could not open the ledger lock safely"
                ) from exc
            with os.fdopen(descriptor, "r+b") as lock_file:
                backend = _acquire_file_lock(lock_file)
                try:
                    yield
                finally:
                    _release_file_lock(lock_file, backend)

    def _append(self, event: dict[str, Any]) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, sort_keys=True) + "\n")

    def _expire_stale_reservations(
        self, state: LedgerState, now: datetime, *, persist: bool
    ) -> None:
        effective = state.effective_now(now)
        if effective > _utc(now):
            state.clock_rollback_seen = True
        cutoff = effective - timedelta(seconds=self.ttl_seconds)
        expire_pending = [
            (reservation.reservation_id, _iso(effective))
            for reservation in state.reservations.values()
            if reservation.status == "open"
            and _parse_ts(reservation.created_at) < cutoff
        ]
        for reservation_id, expiration_timestamp in expire_pending:
            if persist:
                self._append(
                    {
                        "event": EXPIRE,
                        "reservation_id": reservation_id,
                        "ts": expiration_timestamp,
                        "outcome": "ttl",
                    }
                )
            reservation = state.reservations[reservation_id]
            reservation.status = "expired"
            reservation.outcome = "ttl"
            reservation.closed_at = expiration_timestamp

    @staticmethod
    def _validate_reservation_fields(
        subject: str, workflow_id: str, idempotency_key: str
    ) -> None:
        if not subject or not workflow_id or not idempotency_key:
            raise CommercialUsageError(
                "E_RESERVATION_FIELDS",
                "subject, workflow_id and idempotency_key required",
            )

    def _load_unlocked(self, now: datetime, *, persist: bool = True) -> LedgerState:
        state = LedgerState()
        if not self.path.exists():
            return state
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise CommercialUsageError(
                        "E_LEDGER_CORRUPT", f"unparseable ledger line: {exc}"
                    ) from exc
                _apply_ledger_event(state, event)
        self._expire_stale_reservations(state, now, persist=persist)
        return state

    def load(self, now: datetime) -> LedgerState:
        """Load and expire ledger reservations under native process locking."""
        with self._locked():
            return self._load_unlocked(now)

    def snapshot(self, now: datetime) -> LedgerState:
        """Read committed usage without creating a ledger or persisting TTL events."""
        if not self.path.exists():
            return LedgerState()
        with self._locked():
            return self._load_unlocked(now, persist=False)

    def try_reserve(
        self,
        *,
        subject: str,
        period: str,
        workflow_id: str,
        idempotency_key: str,
        binding: dict[str, Any] | None = None,
        rerun_of: str | None = None,
        limit: int | None,
        now: datetime,
    ) -> Reservation | None:
        """Atomically reserve one slot, or return None when the limit is reached.

        A retry with a known idempotency key returns the original reservation
        with replayed=True and never consumes another slot.
        """
        self._validate_reservation_fields(subject, workflow_id, idempotency_key)
        with self._locked():
            state = self._load_unlocked(now)
            existing_id = state.by_idempotency_key.get(idempotency_key)
            if existing_id is not None:
                replay = state.reservations[existing_id]
                replay.replayed = True
                return replay
            effective = state.effective_now(now)
            if (
                rerun_of is None
                and limit is not None
                and state.used(subject, period) >= limit
            ):
                return None
            reservation_id = hashlib.sha256(
                f"{subject}|{period}|{workflow_id}|{idempotency_key}".encode("utf-8")
            ).hexdigest()[:32]
            created_at = _iso(effective)
            event = {
                "event": RESERVE,
                "reservation_id": reservation_id,
                "subject": subject,
                "period": period,
                "workflow_id": workflow_id,
                "idempotency_key": idempotency_key,
                "binding": binding or {},
                "rerun_of": rerun_of,
                "ts": created_at,
                "clock_rollback": state.clock_rollback_seen,
            }
            self._append(event)
            reservation = Reservation(
                reservation_id=reservation_id,
                subject=subject,
                period=period,
                workflow_id=workflow_id,
                idempotency_key=idempotency_key,
                binding=binding or {},
                rerun_of=rerun_of,
                created_at=created_at,
            )
            return reservation

    def settle(
        self,
        reservation_id: str,
        *,
        outcome: str,
        now: datetime,
    ) -> Reservation:
        """Finalize (completed) or release (tool_error/rejected) one reservation."""
        if outcome not in SETTLE_OUTCOMES:
            raise CommercialUsageError(
                "E_SETTLE_OUTCOME", f"outcome must be one of {sorted(SETTLE_OUTCOMES)}"
            )
        with self._locked():
            state = self._load_unlocked(now)
            reservation = state.reservations.get(reservation_id)
            if reservation is None:
                raise CommercialUsageError(
                    "E_RESERVATION_UNKNOWN", f"no reservation {reservation_id}"
                )
            if reservation.status != "open":
                return reservation
            effective = state.effective_now(now)
            kind = FINALIZE if outcome == COMPLETED else RELEASE
            self._append(
                {
                    "event": kind,
                    "reservation_id": reservation_id,
                    "ts": _iso(effective),
                    "outcome": outcome,
                }
            )
            reservation.status = "finalized" if outcome == COMPLETED else "released"
            reservation.outcome = outcome
            reservation.closed_at = _iso(effective)
            return reservation

    def export(self, now: datetime) -> dict[str, Any]:
        """Read-only dump. Reading and exporting usage never consumes allowance."""
        state = self.load(now)
        return {
            "ledger": str(self.path),
            "clock_rollback_seen": state.clock_rollback_seen,
            "reservations": [
                r.as_dict()
                for r in sorted(state.reservations.values(), key=lambda r: r.created_at)
            ],
        }

    def reset(self) -> int:
        """Explicitly delete the local ledger; returns the event count removed.

        This is intentionally visible: resetting the soft local counter is the
        documented bypass boundary of offline enforcement, not a hidden path.
        """
        with self._locked():
            if not self.path.exists():
                return 0
            with self.path.open("r", encoding="utf-8") as f:
                count = sum(1 for line in f if line.strip())
            self.path.unlink()
            return count


# Transactional workflow events and human-authorized incident checkpoints.
_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,95}$")
_GIT_SHA = re.compile(r"^[0-9a-f]{40,64}$")


def _id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise AgenticControlError("E_AGENTIC_ID", f"{label} must be a safe identifier")
    return value


def _bounded_text(value: object, label: str, maximum: int = 512) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.strip()) > maximum
        or any(ord(char) < 32 for char in value)
    ):
        raise AgenticControlError(
            "E_AGENTIC_SCHEMA", f"{label} must be a bounded printable string"
        )
    return value.strip()


# This durable runtime stores normalized observations from authenticated host
# adapters. It does not authenticate providers or launch models by itself.
WORKFLOW_RUNTIME_SCHEMA = "factory.workflow-runtime.v1"
_WORKFLOW_SOURCE_FIELDS = {
    "provider",
    "account",
    "repository",
    "kind",
    "external_id",
    "revision",
    "head_sha",
    "state",
    "title",
}


def _runtime_source(value, allowed):
    if not isinstance(value, dict) or set(value) != _WORKFLOW_SOURCE_FIELDS:
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "exact normalized source required"
        )
    source = dict(value)
    for key in (
        "provider",
        "account",
        "repository",
        "kind",
        "external_id",
        "state",
        "title",
    ):
        source[key] = _bounded_text(source[key], key, 512)
    if (source["provider"], source["account"], source["repository"]) not in allowed:
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "source is outside connected scope"
        )
    if type(source["revision"]) is not int or not 0 <= source["revision"] < 2**63:
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "monotonic source revision required"
        )
    if source["provider"] == "factoryline":
        if source != value:
            raise AgenticControlError(
                "E_WORKFLOW_SOURCE", "local mission source must already be normalized"
            )
        _validate_local_mission_source(source)
        return source
    if source["kind"] not in {"issue", "pull_request"} or source["state"] not in {
        "open",
        "closed",
        "merged",
        "missing",
    }:
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "unsupported source state or kind"
        )
    if source["head_sha"] is not None and not _GIT_SHA.fullmatch(
        str(source["head_sha"])
    ):
        raise AgenticControlError("E_WORKFLOW_SOURCE", "source head is invalid")
    if source["state"] == "merged" and (
        source["kind"] != "pull_request" or source["head_sha"] is None
    ):
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "merged observation requires PR head"
        )
    return source


def _validate_local_mission_source(source):
    """Accept a local job identity without inheriting any provider authority."""
    if (
        source["account"] != "local"
        or source["kind"] != "mission"
        or not _SHA.fullmatch(source["external_id"])
        or source["state"] not in {"open", "missing"}
    ):
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "local mission identity is invalid"
        )
    head = source["head_sha"]
    if source["state"] == "missing":
        valid_head = head is None
    else:
        valid_head = (
            isinstance(head, str)
            and len(head) in {40, 64}
            and _GIT_SHA.fullmatch(head) is not None
        )
    if not valid_head:
        raise AgenticControlError("E_WORKFLOW_SOURCE", "local mission head is invalid")


def _runtime_source_key(source):
    return _workflow_sha(
        {
            key: source[key]
            for key in ("provider", "account", "repository", "kind", "external_id")
        }
    )


def _runtime_path(root):
    base = Path(root).resolve(strict=True)
    directory = base / ".factory" / "workflow-runtime"
    for path in (
        base / ".factory",
        directory,
        directory / "runtime.sqlite3",
        directory / "runtime.sqlite3-wal",
        directory / "runtime.sqlite3-shm",
    ):
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
                raise AgenticControlError(
                    "E_WORKFLOW_PATH", "linked runtime storage forbidden"
                )
            if stat.S_ISDIR(info.st_mode) != (path in (base / ".factory", directory)):
                raise AgenticControlError(
                    "E_WORKFLOW_PATH", "runtime storage type differs"
                )
    directory.mkdir(parents=True, exist_ok=True)
    return directory / "runtime.sqlite3"


def _runtime_phase(source):
    return {
        "open": "intake",
        "closed": "closed_external",
        "merged": "merged_external",
        "missing": "source_missing",
    }[source["state"]]


def _runtime_result(item, status, action):
    return {
        "schema": WORKFLOW_RUNTIME_SCHEMA,
        "status": status,
        "summary": action,
        "item": item,
        "next_actions": [action],
        "artifacts": [],
        "authority": dict(_AGENTIC_AUTHORITY),
    }


class WorkflowEventStore:
    """Transactional source events and fenced run ownership, without dispatch authority.

    Provider authentication and live-handle observation belong to registered host
    adapters. Local database hashes detect drift, not a hostile writer who reseals
    the database. External merged/closed states do not certify CF audit completion.
    """

    def __init__(
        self,
        root,
        allowed_sources,
        *,
        clock=None,
        phase_verifiers=None,
        source_observer=None,
    ):
        self.path = _runtime_path(root)
        self.clock = clock or time.time
        self.allowed = self._scope(allowed_sources)
        self.phase_verifiers = _workflow_verifiers(phase_verifiers)
        self.source_observer = source_observer
        with self._connect() as db:
            # executescript committed the pending transaction before running DDL.
            db.commit()
            db.execute(
                "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS items (key TEXT PRIMARY KEY, payload TEXT NOT NULL, sha TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS ingress (id TEXT PRIMARY KEY, sha TEXT NOT NULL, source_key TEXT NOT NULL, outcome TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, source_key TEXT NOT NULL, action TEXT NOT NULL, payload TEXT NOT NULL, sha TEXT NOT NULL)"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS journal_source_sequence ON journal(source_key,seq)"
            )
            scope = _workflow_sha(sorted(self.allowed))
            db.execute("INSERT OR IGNORE INTO settings VALUES ('scope', ?)", (scope,))
            if (
                db.execute("SELECT value FROM settings WHERE key='scope'").fetchone()[0]
                != scope
            ):
                raise AgenticControlError(
                    "E_WORKFLOW_SCOPE",
                    "stored account scope differs; explicit migration required",
                )

    @staticmethod
    def _scope(values):
        if not isinstance(values, (list, tuple)) or not 1 <= len(values) <= 100:
            raise AgenticControlError(
                "E_WORKFLOW_SCOPE", "bounded connected source scope required"
            )
        scope = set()
        for entry in values:
            if not isinstance(entry, (tuple, list)) or len(entry) != 3:
                raise AgenticControlError(
                    "E_WORKFLOW_SCOPE", "provider/account/repository tuple required"
                )
            normalized = tuple(
                _bounded_text(value, "source scope", 512) for value in entry
            )
            if normalized[0] == "factoryline":
                if normalized[1] != "local" or tuple(entry) != normalized:
                    raise AgenticControlError(
                        "E_WORKFLOW_SCOPE", "exact local mission scope required"
                    )
            elif normalized[0] not in {
                "github",
                "gitlab",
                "linear",
                "jira",
                "incidentio",
            }:
                raise AgenticControlError(
                    "E_WORKFLOW_SCOPE", "unsupported source provider"
                )
            scope.add(normalized)
        return scope

    def _open_connection(self) -> sqlite3.Connection:
        _runtime_path(self.path.parents[2])
        return sqlite3.connect(self.path, timeout=5, isolation_level=None)

    @contextmanager
    def _connect(self):
        db = self._open_connection()
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _read(db: sqlite3.Connection, key):
        _agentic_digest(key, "source key")
        row = db.execute("SELECT payload,sha FROM items WHERE key=?", (key,)).fetchone()
        if row is None:
            raise AgenticControlError("E_WORKFLOW_ITEM", "source item not found")
        try:
            item = json.loads(row[0])
        except (ValueError, TypeError) as error:
            raise AgenticControlError(
                "E_WORKFLOW_INTEGRITY", "stored item is not valid JSON"
            ) from error
        if (
            not isinstance(item, dict)
            or _workflow_sha(item) != row[1]
            or item.get("source_key") != key
        ):
            raise AgenticControlError(
                "E_WORKFLOW_INTEGRITY", "stored item hash differs"
            )
        return item

    @staticmethod
    def _write(db: sqlite3.Connection, item, action):
        raw, seal = _workflow_bytes(item).decode(), _workflow_sha(item)
        db.execute(
            "INSERT INTO items VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET payload=excluded.payload,sha=excluded.sha",
            (item["source_key"], raw, seal),
        )
        db.execute(
            "INSERT INTO journal(source_key,action,payload,sha) VALUES (?,?,?,?)",
            (item["source_key"], action, raw, seal),
        )

    def get(self, key):
        """Read the current hash-checked source item across process restarts."""
        with self._connect() as db:
            return self._read(db, key)

    def history(self, key, *, after=0, limit=50):
        """Page recorded transitions without replaying their side effects."""
        if type(after) is not int or not 0 <= after < 2**63:
            raise AgenticControlError("E_WORKFLOW_CURSOR", "invalid event cursor")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise AgenticControlError("E_WORKFLOW_CURSOR", "event limit must be 1-100")
        with self._connect() as db:
            current = self._read(db, key)
            _runtime_source(current["source"], self.allowed)
            rows = db.execute(
                "SELECT seq,action,payload,sha FROM journal WHERE source_key=? AND seq>? ORDER BY seq LIMIT ?",
                (key, after, limit + 1),
            ).fetchall()
            events = [self._history_event(key, row) for row in rows[:limit]]
        return dict(
            schema="factory.workflow-history.v1",
            source_key=key,
            events=events,
            next_cursor=events[-1]["sequence"] if events else after,
            has_more=len(rows) > limit,
            integrity_scope="Snapshot hashes and source binding; not signed chronology or protection against a hostile database writer",
            authority=dict(_AGENTIC_AUTHORITY),
            next_actions=[
                "Inspect recorded transitions; live recovery requires a registered observer"
            ],
        )

    def _history_event(self, key, row):
        try:
            item = json.loads(row[2])
            source = _runtime_source(item["source"], self.allowed)
            valid = (
                _workflow_sha(item) == row[3]
                and item["source_key"] == key
                and _runtime_source_key(source) == key
            )
        except (ValueError, KeyError, TypeError) as error:
            raise AgenticControlError(
                "E_WORKFLOW_INTEGRITY", "invalid recorded event"
            ) from error
        if not valid:
            raise AgenticControlError(
                "E_WORKFLOW_INTEGRITY", "recorded event hash differs"
            )
        return dict(sequence=row[0], action=row[1], item=item)

    def intake(self, event_id, source):
        """Atomically deduplicate a scoped adapter event without launching an agent."""
        event_id = _id(event_id, "event id")
        source = _runtime_source(source, self.allowed)
        key, seal = _runtime_source_key(source), _workflow_sha(source)
        with self._connect() as db:
            prior = db.execute(
                "SELECT sha,source_key,outcome FROM ingress WHERE id=?", (event_id,)
            ).fetchone()
            if prior is not None:
                if prior[:2] != (seal, key):
                    raise AgenticControlError(
                        "E_WORKFLOW_EVENT_REUSE",
                        "event identity reused with different bytes",
                    )
                return _runtime_result(
                    self._read(db, key),
                    "duplicate",
                    "No duplicate task or agent launch",
                )
            item, outcome = self._apply_source(db, key, source)
            db.execute(
                "INSERT INTO ingress VALUES (?,?,?,?)", (event_id, seal, key, outcome)
            )
            return _runtime_result(
                item,
                outcome,
                "Reconcile source before selecting the next guarded phase",
            )

    def _apply_source(self, db: sqlite3.Connection, key, source):
        exists = db.execute("SELECT 1 FROM items WHERE key=?", (key,)).fetchone()
        item = self._read(db, key) if exists else None
        if item is not None and source["revision"] < item["source"]["revision"]:
            return item, "stale"
        if item is not None and source["revision"] == item["source"]["revision"]:
            if source != item["source"]:
                raise AgenticControlError(
                    "E_WORKFLOW_REVISION",
                    "one revision cannot have different source bytes",
                )
            return item, "unchanged"
        epoch = item["epoch"] + 1 if item is not None else 1
        run = item["run"] if item is not None else None
        if run is not None:
            run["invalidated"] = True
        item = {
            "source_key": key,
            "source": source,
            "epoch": epoch,
            "phase": "retirement_required"
            if run is not None
            else _runtime_phase(source),
            "run": run,
            "attempts": 0,
        }
        self._write(db, item, "source_observed")
        return item, "updated" if exists else "created"

    @staticmethod
    def _ttl(value):
        if type(value) is not int or not 1 <= value <= 3600:
            raise AgenticControlError(
                "E_WORKFLOW_LEASE", "lease duration must be 1-3600 seconds"
            )
        return value

    @staticmethod
    def _validate_claim_item(item, expected_epoch, expected_source_sha256):
        if expected_epoch is not None and item["epoch"] != expected_epoch:
            raise AgenticControlError(
                "E_WORKFLOW_FENCED", "source owner epoch changed before claim"
            )
        if expected_source_sha256 is not None and _workflow_sha(item["source"]) != (
            expected_source_sha256
        ):
            raise AgenticControlError(
                "E_WORKFLOW_FENCED", "source changed before claim"
            )
        if item["run"] is not None:
            raise AgenticControlError(
                "E_WORKFLOW_RECOVERY_REQUIRED",
                "observe the existing live handle before retiring ownership",
            )
        if item["phase"] not in {
            "intake",
            "triage",
            "planning",
            "building",
            "auditing",
            "reviewing",
        }:
            raise AgenticControlError(
                "E_WORKFLOW_PHASE", "phase does not admit agent work"
            )
        if item["attempts"] >= 3:
            raise AgenticControlError(
                "E_WORKFLOW_RETRY",
                "retry budget exhausted; explicit remediation required",
            )

    def _prepare_claim_item(self, item, key, owner, ttl, driver_binding):
        if driver_binding is not None:
            driver_binding = _incident_driver_binding(
                driver_binding, key, _workflow_sha(item["source"])
            )
        item["epoch"] += 1
        item["attempts"] += 1
        item["run"] = {
            "id": _workflow_sha([key, item["epoch"]]),
            "source_sha256": _workflow_sha(item["source"]),
            "owner": owner,
            "epoch": item["epoch"],
            "expires_at": self.clock() + ttl,
            "handle": None,
            "invalidated": False,
        }
        if driver_binding is not None:
            item["run"]["driver_binding"] = driver_binding
        item["phase"] = "triage" if item["phase"] == "intake" else item["phase"]
        return item

    def claim(
        self,
        key,
        owner,
        *,
        ttl=30,
        driver_binding=None,
        expected_epoch=None,
        expected_source_sha256=None,
    ):
        """Fence one owner; expired or unknown existing runs require observation."""
        owner, ttl = _id(owner, "owner"), self._ttl(ttl)
        with self._connect() as db:
            item = self._read(db, key)
            self._validate_claim_item(item, expected_epoch, expected_source_sha256)
            item = self._prepare_claim_item(item, key, owner, ttl, driver_binding)
            self._write(db, item, "run_claimed")
            return _runtime_result(
                item,
                "claimed",
                "Launch only through the registered isolated agent driver using run.id as idempotency key",
            )

    @staticmethod
    def _owned(item, owner, epoch):
        run = item["run"]
        if (
            run is None
            or run["owner"] != owner
            or run["epoch"] != epoch
            or item["epoch"] != epoch
            or run["invalidated"]
        ):
            raise AgenticControlError(
                "E_WORKFLOW_FENCED", "stale owner cannot change this run"
            )
        return run

    def reserve_factory_proof_dispatch(self, key, owner, run_id, action_intent_sha256):
        """Let the trusted host reserve one verify dispatch for this local mission."""
        return self.reserve_factory_dispatch(
            key, owner, run_id, action_intent_sha256, "verify"
        )

    def reserve_factory_dispatch(self, key, owner, run_id, action_intent_sha256, phase):
        """Persist one native repair or proof dispatch before the host runs it."""
        marker = {
            "repair": "forge_dispatch_reserved",
            "verify": "proof_dispatch_reserved",
        }.get(phase)
        if marker is None:
            raise AgenticControlError(
                "E_WORKFLOW_PROOF_DISPATCH", "invalid native phase"
            )
        owner = _id(owner, "owner")
        _agentic_digest(run_id, "run id")
        _agentic_digest(action_intent_sha256, "action intent")
        with self._connect() as db:
            item = self._read(db, key)
            run = self._owned(item, owner, item["epoch"])
            if run["expires_at"] <= self.clock():
                raise AgenticControlError(
                    "E_WORKFLOW_RECOVERY_REQUIRED", "expired lease requires observation"
                )
            source = _runtime_source(item["source"], self.allowed)
            binding = run.get("driver_binding", {})
            if (
                (source["provider"], source["state"]) != ("factoryline", "open")
                or run["id"] != run_id
                or (binding.get("phase"), binding.get("action_intent_sha256"))
                != (phase, action_intent_sha256)
                or binding.get("source_sha256") != _workflow_sha(source)
            ):
                raise AgenticControlError(
                    "E_WORKFLOW_PROOF_DISPATCH",
                    "current local native phase binding required",
                )
            prior = db.execute(
                "SELECT 1 FROM journal WHERE source_key=? AND action=? LIMIT 1",
                (key, marker),
            ).fetchone()
            if run.get(marker) or prior is not None:
                raise AgenticControlError(
                    "E_WORKFLOW_PROOF_DISPATCH_RESERVED",
                    "phase dispatch was already reserved; reconcile retained evidence",
                )
            run[marker] = True
            self._write(db, item, marker)
            return _runtime_result(item, "reserved", "Dispatch this bound phase once")

    def heartbeat(self, key, owner, epoch, *, ttl=30, handle=None):
        """Renew the current live owner and bind its immutable driver handle."""
        ttl = self._ttl(ttl)
        with self._connect() as db:
            item = self._read(db, key)
            run = self._owned(item, owner, epoch)
            if run["expires_at"] <= self.clock():
                raise AgenticControlError(
                    "E_WORKFLOW_RECOVERY_REQUIRED",
                    "expired lease requires live-handle observation",
                )
            if handle is not None:
                handle = _bounded_text(handle, "live handle", 512)
                if run["handle"] is not None and run["handle"] != handle:
                    raise AgenticControlError(
                        "E_WORKFLOW_HANDLE", "run cannot change its live handle"
                    )
                run["handle"] = handle
            run["expires_at"] = self.clock() + ttl
            self._write(db, item, "run_heartbeat")
            return _runtime_result(item, "live", "Observe the same registered handle")

    def reconcile_run(self, key, observer):
        """Retire ownership only after a trusted driver observes termination or absence."""
        snapshot = self.get(key)
        run = snapshot["run"]
        if run is None:
            return _runtime_result(snapshot, "idle", "No owned run to reconcile")
        # Probe outside the DB lock; atomic epoch comparison fences source changes
        # that occur while the trusted driver is checking its authoritative handle.
        observation = observer(dict(run))
        if not isinstance(observation, dict) or set(observation) != {
            "run_id",
            "handle",
            "state",
        }:
            raise AgenticControlError(
                "E_WORKFLOW_OBSERVATION",
                "exact authoritative handle observation required",
            )
        if (
            observation["run_id"] != run["id"]
            or (
                observation["handle"] != run["handle"]
                and not (
                    run["handle"] is None
                    and observation["state"] in {"live", "terminal"}
                    and isinstance(observation["handle"], str)
                )
            )
            or observation["state"] not in {"live", "terminal", "missing", "unknown"}
        ):
            raise AgenticControlError(
                "E_WORKFLOW_OBSERVATION", "observation identity or state differs"
            )
        return self._reconcile_observation(key, snapshot, observation)

    def _reconcile_observation(self, key, snapshot, observation):
        with self._connect() as db:
            item = self._read(db, key)
            if item != snapshot:
                raise AgenticControlError(
                    "E_WORKFLOW_FENCED",
                    "source or ownership changed during observation",
                )
            run = item["run"]
            if run["handle"] is None and observation["handle"] is not None:
                run["handle"] = _bounded_text(
                    observation["handle"], "observed live handle", 512
                )
            state = observation["state"]
            if state in {"live", "unknown"}:
                if run["handle"] != snapshot["run"]["handle"]:
                    self._write(db, item, "run_handle_reconciled")
                return _runtime_result(
                    item,
                    state,
                    "Keep the same run; observation timeout is not termination",
                )
            item["last_run"] = {**item["run"], "terminal_state": state}
            item["run"] = None
            item["epoch"] += 1
            if item["phase"] == "retirement_required":
                item["phase"] = _runtime_phase(item["source"])
            self._write(db, item, "run_retired_" + state)
            return _runtime_result(
                item,
                "retired",
                "Verify retained result evidence before phase advancement or bounded retry",
            )

    def advance(self, key, target, evidence):
        """Advance only with current-source evidence verified by a trusted host adapter.

        Host-registered verifiers must authenticate approvals and inspect retained
        artifacts. A dictionary supplied by a model is not a trusted verifier.
        This gate does not dispatch work, publish, merge or certify remote results.
        """
        snapshot = self.get(key)
        expected = _workflow_phase_evidence(snapshot, target, evidence)
        verifier = self.phase_verifiers.get(expected["verifier_id"])
        if verifier is None or not callable(self.source_observer):
            raise AgenticControlError(
                "E_WORKFLOW_TRUST",
                "registered verifier and fresh source observer required",
            )
        current_source = _runtime_source(
            self.source_observer(dict(snapshot["source"])), self.allowed
        )
        if current_source != snapshot["source"]:
            self.intake("observed-" + _workflow_sha(current_source), current_source)
            raise AgenticControlError(
                "E_WORKFLOW_FENCED",
                "provider source changed; reconcile before advancement",
            )
        verified = verifier(dict(expected))
        if not isinstance(verified, dict) or verified != expected:
            raise AgenticControlError(
                "E_WORKFLOW_EVIDENCE", "host did not verify exact phase evidence"
            )
        with self._connect() as db:
            item = self._read(db, key)
            if item != snapshot:
                raise AgenticControlError(
                    "E_WORKFLOW_FENCED", "source or run changed during verification"
                )
            item["phase"] = target
            item["phase_evidence"] = expected
            item["last_run"] = None
            item["attempts"] = 0
            self._write(db, item, "phase_advanced_" + target)
            return _runtime_result(
                item,
                "advanced",
                "Run the next registered phase; merge remains external",
            )


def _workflow_verifiers(values):
    if values is None:
        return {}
    if not isinstance(values, dict) or not 1 <= len(values) <= 32:
        raise AgenticControlError(
            "E_WORKFLOW_TRUST", "bounded host verifier registry required"
        )
    for name, callback in values.items():
        _id(name, "verifier_id")
        if not callable(callback):
            raise AgenticControlError(
                "E_WORKFLOW_TRUST", "host verifier must be callable"
            )
    return dict(values)


def _workflow_phase_evidence(item, target, evidence):
    transitions = {
        "triage": ("planning", "triage"),
        "planning": ("building", "approved_plan"),
        "building": ("auditing", "isolated_build"),
        "auditing": ("reviewing", "six_lane_audit"),
        "reviewing": ("ready_for_merge", "independent_review"),
    }
    if item["phase"] not in transitions or transitions[item["phase"]][0] != target:
        raise AgenticControlError("E_WORKFLOW_PHASE", "phase transition is not allowed")
    run = item.get("last_run")
    if (
        item["run"] is not None
        or not run
        or run.get("terminal_state") != "terminal"
        or run.get("handle") is None
    ):
        raise AgenticControlError(
            "E_WORKFLOW_EVIDENCE",
            "observed terminal run required; absence is insufficient",
        )
    required = {
        "source_sha256",
        "run_id",
        "phase",
        "kind",
        "artifact_sha256",
        "verifier_id",
    }
    if not isinstance(evidence, dict) or set(evidence) != required:
        raise AgenticControlError(
            "E_WORKFLOW_EVIDENCE", "exact phase evidence required"
        )
    expected = dict(evidence)
    for name in ("source_sha256", "artifact_sha256"):
        _agentic_digest(expected[name], name)
    _id(expected["verifier_id"], "verifier_id")
    if (
        expected["source_sha256"] != _workflow_sha(item["source"])
        or expected["run_id"] != run["id"]
        or expected["phase"] != item["phase"]
        or expected["kind"] != transitions[item["phase"]][1]
        or run.get("source_sha256") != expected["source_sha256"]
        or run["invalidated"]
    ):
        raise AgenticControlError(
            "E_WORKFLOW_EVIDENCE", "phase evidence is stale or mismatched"
        )
    return expected


INCIDENT_PHASES = ("detect", "investigate", "reproduce", "repair", "verify", "review")


class RegisteredIncidentDriver(Protocol):
    """Host-registered idempotent launch and authoritative action lookup port."""

    def lookup(self, action_intent_id: str, intent: dict[str, Any]) -> dict[str, Any]:
        """Return an authoritative observation for this exact action intent."""
        ...

    def launch(self, run_id: str, action_intent_id: str, intent: dict[str, Any]) -> str:
        """Start an action only when its intent and caller scope are authorized."""
        ...

    # The registered implementation must enforce caller scope at the external
    # effect boundary; the orchestration checks are admission and race guards.


def _incident_driver_binding(value, source_key, source_sha256):
    if not isinstance(value, dict) or set(value) != {
        "driver_id",
        "phase",
        "source_sha256",
        "policy_sha256",
        "action_sha256",
        "action_intent_sha256",
    }:
        raise AgenticControlError(
            "E_INCIDENT_INTENT", "exact driver action intent required"
        )
    binding = dict(value)
    _id(binding["driver_id"], "driver_id")
    if binding["phase"] not in INCIDENT_PHASES:
        raise AgenticControlError("E_INCIDENT_PHASE", "unsupported incident phase")
    if binding["source_sha256"] != source_sha256:
        raise AgenticControlError("E_INCIDENT_SOURCE", "driver source binding differs")
    _agentic_digest(binding["policy_sha256"], "policy_sha256")
    _agentic_digest(binding["action_sha256"], "action_sha256")
    expected = _workflow_sha(
        {
            "schema": "factory.incident-action-intent.v1",
            "source_key": source_key,
            "source_sha256": source_sha256,
            "phase": binding["phase"],
            "driver_id": binding["driver_id"],
            "policy_sha256": binding["policy_sha256"],
            "action_sha256": binding["action_sha256"],
        }
    )
    if binding["action_intent_sha256"] != expected:
        raise AgenticControlError("E_INCIDENT_INTENT", "action intent binding differs")
    return binding


def _incident_drivers(values):
    if not isinstance(values, dict) or not 1 <= len(values) <= 32:
        raise AgenticControlError(
            "E_INCIDENT_DRIVER", "bounded registered driver map required"
        )
    result = {}
    for key, driver in values.items():
        _id(key, "driver_id")
        if not callable(getattr(driver, "lookup", None)) or not callable(
            getattr(driver, "launch", None)
        ):
            raise AgenticControlError(
                "E_INCIDENT_DRIVER", "driver lookup and launch required"
            )
        result[key] = driver
    return result


class DurableIncidentDriver:
    """Explicit incident steps over the existing fenced workflow event store.

    This is an opt-in adapter contract, not a watcher, scheduler, sandbox, or
    source of production telemetry. Unknown driver outcomes never authorize retry.
    """

    def __init__(self, store, drivers, *, authorizer, phase_verifiers, source_observer):
        if not isinstance(store, WorkflowEventStore):
            raise AgenticControlError("E_INCIDENT_STORE", "WorkflowEventStore required")
        self.store = store
        self.drivers = _incident_drivers(drivers)
        if not callable(authorizer) or not callable(source_observer):
            raise AgenticControlError(
                "E_INCIDENT_TRUST", "caller authorizer and source observer required"
            )
        self.authorizer = authorizer
        self.source_observer = source_observer
        if (
            not isinstance(phase_verifiers, dict)
            or set(phase_verifiers) != set(INCIDENT_PHASES)
            or any(
                not isinstance(registry, dict)
                or not registry
                or any(not callable(verifier) for verifier in registry.values())
                for registry in phase_verifiers.values()
            )
        ):
            raise AgenticControlError(
                "E_INCIDENT_TRUST",
                "registered verifier map required for every incident phase",
            )
        self.phase_verifiers = {
            phase: dict(registry) for phase, registry in phase_verifiers.items()
        }

    def _authorized(self, owner, intent):
        try:
            permitted = self.authorizer(owner, dict(intent))
        except Exception as error:
            raise AgenticControlError(
                "E_INCIDENT_AUTHORITY", "caller authorization could not be verified"
            ) from error
        if permitted is not True:
            raise AgenticControlError(
                "E_INCIDENT_AUTHORITY", "caller lacks current driver permission"
            )

    @staticmethod
    def _observation(driver, binding, intent):
        try:
            value = driver.lookup(binding["action_intent_sha256"], dict(intent))
        except Exception:
            return {"state": "unknown", "handle": None, "authoritative": False}
        if (
            not isinstance(value, dict)
            or set(value)
            != {"action_intent_sha256", "state", "handle", "authoritative"}
            or value["action_intent_sha256"] != binding["action_intent_sha256"]
            or value["state"] not in {"live", "terminal", "missing", "unknown"}
            or type(value["authoritative"]) is not bool
            or (value["state"] == "missing" and value["handle"] is not None)
            or (
                value["state"] in {"live", "terminal"}
                and not isinstance(value["handle"], str)
            )
        ):
            return {"state": "unknown", "handle": None, "authoritative": False}
        if value["state"] == "missing" and value["authoritative"] is not True:
            return {"state": "unknown", "handle": None, "authoritative": False}
        if value["state"] in {"live", "terminal"} and not value["authoritative"]:
            return {"state": "unknown", "handle": None, "authoritative": False}
        return value

    @staticmethod
    def _intent(item, phase, policy_sha256, action_sha256, driver_id):
        source_sha256 = _workflow_sha(item["source"])
        registered_driver_id = _id(driver_id, "driver_id")
        payload = {
            "schema": "factory.incident-action-intent.v1",
            "source_key": item["source_key"],
            "source_sha256": source_sha256,
            "phase": phase,
            "driver_id": registered_driver_id,
            "policy_sha256": _agentic_digest(policy_sha256, "policy_sha256"),
            "action_sha256": _agentic_digest(action_sha256, "action_sha256"),
        }
        binding = {
            "driver_id": registered_driver_id,
            "phase": phase,
            "source_sha256": source_sha256,
            "policy_sha256": payload["policy_sha256"],
            "action_sha256": payload["action_sha256"],
            "action_intent_sha256": _workflow_sha(payload),
        }
        return payload, binding

    @staticmethod
    def _phase_allowed(item, phase):
        checkpoints = item.get("incident", {}).get("checkpoints", [])
        if not isinstance(checkpoints, list) or len(checkpoints) >= len(
            INCIDENT_PHASES
        ):
            raise AgenticControlError(
                "E_INCIDENT_PHASE", "incident has no pending phase"
            )
        expected = INCIDENT_PHASES[len(checkpoints)]
        if phase != expected:
            raise AgenticControlError(
                "E_INCIDENT_PHASE", "incident phase order differs"
            )
        if checkpoints and checkpoints[-1]["source_sha256"] != _workflow_sha(
            item["source"]
        ):
            raise AgenticControlError(
                "E_INCIDENT_SOURCE", "source changed after checkpoint"
            )

    @staticmethod
    def _result(item, status, summary):
        run = item.get("run") or item.get("last_run") or {}
        return {
            "schema": "factory.durable-incident.v1",
            "status": status,
            "phase": run.get("driver_binding", {}).get("phase"),
            "item": item,
            "summary": summary,
            "next_actions": [summary],
            "authority": dict(_AGENTIC_AUTHORITY),
        }

    def _prepare_launch_phase(
        self, key, owner, phase, driver_id, policy_sha256, action_sha256
    ):
        item = self.store.get(key)
        self._phase_allowed(item, phase)
        payload, binding = self._intent(
            item, phase, policy_sha256, action_sha256, driver_id
        )
        driver = self.drivers.get(driver_id)
        if driver is None:
            raise AgenticControlError("E_INCIDENT_DRIVER", "driver is not registered")
        self._authorized(owner, payload)
        return item, payload, binding, driver, item.get("run")

    @staticmethod
    def _validate_active_launch_run(run, owner, binding):
        if run.get("driver_binding") != binding:
            raise AgenticControlError("E_INCIDENT_INTENT", "active run intent differs")
        if run.get("owner") != owner:
            raise AgenticControlError(
                "E_WORKFLOW_FENCED", "active run belongs to another owner"
            )

    @staticmethod
    def _validate_previous_launch(item, phase, binding, previous):
        previous_binding = previous.get("driver_binding")
        if previous_binding and previous_binding.get("phase") == phase:
            if previous.get("terminal_state") != "missing":
                return True
            if previous_binding != binding:
                raise AgenticControlError(
                    "E_INCIDENT_INTENT", "retry intent differs from retired run"
                )
        elif previous_binding is None and not item.get("incident"):
            raise AgenticControlError(
                "E_INCIDENT_INTENT", "prior non-incident run must be resolved"
            )
        return False

    def _validate_launch_run(self, item, owner, phase, binding, run):
        if run is not None:
            self._validate_active_launch_run(run, owner, binding)
            return False
        previous = item.get("last_run")
        if previous is None:
            return False
        return self._validate_previous_launch(item, phase, binding, previous)

    def _observe_launch_phase(self, key, owner, item, payload, binding, driver, run):
        observation = self._observation(driver, binding, payload)
        if self.store.get(key) != item:
            raise AgenticControlError(
                "E_WORKFLOW_FENCED",
                "source or owner epoch changed during driver lookup",
            )
        self._authorized(owner, payload)
        if observation["state"] == "unknown":
            return self._result(
                item, "unknown", "Resolve driver lookup uncertainty before retry"
            )
        if run is not None:
            event = {
                "run_id": run["id"],
                "handle": observation["handle"]
                if observation["handle"] is not None
                else run["handle"],
                "state": observation["state"],
            }
            reconciled = self.store.reconcile_run(key, lambda _run: event)
            return self._result(
                reconciled["item"],
                reconciled["status"],
                "Checkpoint terminal evidence or retain the same live run",
            )
        if observation["state"] != "missing":
            return self._result(
                item, observation["state"], "Observe the existing action; do not launch"
            )
        return None

    def _launch_claimed_phase(self, key, owner, item, payload, binding, driver, ttl):
        claimed = self.store.claim(
            key,
            owner,
            ttl=ttl,
            driver_binding=binding,
            expected_epoch=item["epoch"],
            expected_source_sha256=payload["source_sha256"],
        )["item"]
        try:
            self._authorized(owner, payload)
            if self.store.get(key) != claimed:
                raise AgenticControlError(
                    "E_WORKFLOW_FENCED",
                    "source or owner epoch changed before driver launch",
                )
            if claimed["run"]["expires_at"] <= self.store.clock():
                raise AgenticControlError(
                    "E_WORKFLOW_RECOVERY_REQUIRED", "claim expired before driver launch"
                )
            handle = _bounded_text(
                driver.launch(
                    claimed["run"]["id"],
                    binding["action_intent_sha256"],
                    dict(payload),
                ),
                "driver handle",
                512,
            )
            live = self.store.heartbeat(
                key, owner, claimed["run"]["epoch"], ttl=ttl, handle=handle
            )
        except Exception:
            return self._result(
                self.store.get(key),
                "unknown",
                "Reconcile the persisted action intent before retry",
            )
        return self._result(
            live["item"],
            "launched",
            "Observe the registered handle before checkpointing",
        )

    def launch_phase(
        self, key, owner, phase, *, driver_id, policy_sha256, action_sha256, ttl=30
    ):
        """Launch one explicitly requested phase after an action-intent lookup."""
        item, payload, binding, driver, run = self._prepare_launch_phase(
            key, owner, phase, driver_id, policy_sha256, action_sha256
        )
        if self._validate_launch_run(item, owner, phase, binding, run):
            return self._result(
                item,
                "checkpoint_required",
                "Record evidence for the terminal phase",
            )
        observed = self._observe_launch_phase(
            key, owner, item, payload, binding, driver, run
        )
        if observed is not None:
            return observed
        return self._launch_claimed_phase(
            key, owner, item, payload, binding, driver, ttl
        )

    def _checkpoint_run_context(self, snapshot, owner, phase):
        self._phase_allowed(snapshot, phase)
        run = snapshot.get("last_run")
        binding = run.get("driver_binding") if run else None
        if (
            snapshot["run"] is not None
            or not run
            or run.get("terminal_state") != "terminal"
            or run.get("owner") != owner
            or not binding
            or binding.get("phase") != phase
            or run.get("source_sha256") != _workflow_sha(snapshot["source"])
        ):
            raise AgenticControlError(
                "E_INCIDENT_EVIDENCE", "matching terminal run required"
            )
        return run, binding

    @staticmethod
    def _checkpoint_expected(snapshot, run, binding, evidence):
        required = {
            "run_id",
            "action_intent_sha256",
            "source_sha256",
            "policy_sha256",
            "outcome",
            "result_sha256",
            "verifier_id",
        }
        if not isinstance(evidence, dict) or set(evidence) != required:
            raise AgenticControlError(
                "E_INCIDENT_EVIDENCE", "exact verified phase outcome required"
            )
        for digest_name in (
            "action_intent_sha256",
            "source_sha256",
            "policy_sha256",
            "result_sha256",
        ):
            _agentic_digest(evidence[digest_name], digest_name)
        verifier_id = _id(evidence["verifier_id"], "verifier_id")
        expected = {
            "run_id": run["id"],
            "action_intent_sha256": binding["action_intent_sha256"],
            "source_sha256": _workflow_sha(snapshot["source"]),
            "policy_sha256": binding["policy_sha256"],
            "outcome": "succeeded",
            "result_sha256": evidence["result_sha256"],
            "verifier_id": verifier_id,
        }
        if evidence != expected:
            raise AgenticControlError(
                "E_INCIDENT_EVIDENCE", "phase outcome binding differs"
            )
        return expected, verifier_id

    @staticmethod
    def _checkpoint_authorization(expected, binding, owner, run):
        return {
            "schema": "factory.incident-checkpoint-authorization.v1",
            **expected,
            "driver_id": binding["driver_id"],
            "owner": owner,
            "owner_epoch": run["epoch"],
        }

    def _verify_checkpoint_source_and_result(
        self, snapshot, phase, expected, verifier_id, owner, authorization
    ):
        self._authorized(owner, authorization)
        current_source = _runtime_source(
            self.source_observer(dict(snapshot["source"])), self.store.allowed
        )
        if current_source != snapshot["source"]:
            raise AgenticControlError(
                "E_INCIDENT_SOURCE", "fresh source differs from checkpoint source"
            )
        verifier = self.phase_verifiers.get(phase, {}).get(verifier_id)
        if verifier is None:
            raise AgenticControlError(
                "E_INCIDENT_TRUST", "phase verifier is not registered"
            )
        try:
            verified = verifier(dict(expected))
        except Exception as error:
            raise AgenticControlError(
                "E_INCIDENT_EVIDENCE", "registered phase verifier failed"
            ) from error
        if not isinstance(verified, dict) or verified != expected:
            raise AgenticControlError(
                "E_INCIDENT_EVIDENCE", "registered verifier did not confirm success"
            )

    @staticmethod
    def _checkpoint_record(phase, run, binding, expected, verifier_id):
        checkpoint = {
            "phase": phase,
            "source_sha256": run["source_sha256"],
            "policy_sha256": binding["policy_sha256"],
            "action_sha256": binding["action_sha256"],
            "action_intent_sha256": binding["action_intent_sha256"],
            "result_sha256": expected["result_sha256"],
            "verifier_id": verifier_id,
            "driver_id": binding["driver_id"],
            "run_id": run["id"],
            "owner_epoch": run["epoch"],
        }
        checkpoint["checkpoint_sha256"] = _workflow_sha(checkpoint)
        return checkpoint

    def _persist_checkpoint(
        self, key, owner, snapshot, authorization, checkpoint, phase
    ):
        with self.store._connect() as db:
            item = self.store._read(db, key)
            if item != snapshot:
                raise AgenticControlError(
                    "E_WORKFLOW_FENCED", "incident changed before checkpoint"
                )
            self._authorized(owner, authorization)
            item.setdefault("incident", {"checkpoints": []})["checkpoints"].append(
                checkpoint
            )
            item["attempts"] = 0
            self.store._write(db, item, "incident_checkpoint_" + phase)
        return item

    def checkpoint(self, key, owner, phase, evidence):
        """Persist evidence only after a registered host verifier confirms success."""
        snapshot = self.store.get(key)
        run, binding = self._checkpoint_run_context(snapshot, owner, phase)
        expected, verifier_id = self._checkpoint_expected(
            snapshot, run, binding, evidence
        )
        authorization = self._checkpoint_authorization(expected, binding, owner, run)
        self._verify_checkpoint_source_and_result(
            snapshot, phase, expected, verifier_id, owner, authorization
        )
        checkpoint = self._checkpoint_record(phase, run, binding, expected, verifier_id)
        item = self._persist_checkpoint(
            key, owner, snapshot, authorization, checkpoint, phase
        )
        status = "pending_review" if phase == "review" else "checkpointed"
        return self._result(
            item,
            status,
            "Human review is required"
            if phase == "review"
            else "Explicitly request the next phase",
        )
