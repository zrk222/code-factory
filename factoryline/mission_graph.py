"""Durable, receipt-governed Product Mission graph runtime.

The stdlib SQLite store is authoritative.  LangGraph is an optional adapter
that checkpoints calls into the same transition validator; a framework
checkpoint never proves that a Code Factory transition is valid.
"""

from __future__ import annotations

from . import canonical_json_bytes as _canonical_encode
from contextlib import ExitStack
from pathlib import Path
from typing import Any, TypedDict
import importlib.util
import json
import math
import re
import sqlite3
import weakref

from .failure_guidance import explain_failure
from .migration import verify_repository_context
from .product_missions import verify_mission, verify_mission_completion
from .proof_delta import ProofDeltaError, verify_proof_delta
from . import utc_iso as _now
from . import sha256_hex as _sha_bytes
from .product_missions import verify_mission_candidate


GRAPH_SCHEMA = "factory.mission.graph.v1"
EVENT_SCHEMA = "factory.mission.graph.event.v1"
VERIFICATION_SCHEMA = "factory.mission.graph.verification.v1"
USAGE_SCHEMA = "factory.mission.usage.v1"
MAX_EVENT_BYTES = 65536
MAX_TEXT = 120
QUALITY_TIERS = ("economy", "balanced", "frontier")
ACTIVE_STATES = frozenset(
    {
        "planned",
        "deferred",
        "creator_running",
        "independent_verification",
        "correction_required",
        "paused_for_review",
        "completion_receipted",
        "awaiting_release_authority",
        "release_decided",
    }
)
TERMINAL_STATES = frozenset({"rejected", "budget_exhausted", "outcome_observed"})


class MissionGraphError(ValueError):
    """Closed, machine-readable mission graph failure."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.guidance = explain_failure(code, message)


class LangGraphState(TypedDict, total=False):
    """JSON-safe input and result state used by the optional adapter."""

    mission_path: str
    root: str
    event: str
    actor: str
    role: str
    idempotency_key: str
    receipt_path: str | None
    payload: dict[str, Any]
    result: dict[str, Any]


def _canonical(value: object) -> bytes:
    try:
        return _canonical_encode(value)
    except (TypeError, ValueError) as exc:
        raise MissionGraphError(
            "MISSION_GRAPH_EVENT_INVALID", f"event must be canonical JSON: {exc}"
        ) from exc


def _sha_path(path: Path) -> str:
    return _sha_bytes(path.read_bytes())


def _load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MissionGraphError(
            "MISSION_GRAPH_RECEIPT_INVALID", f"cannot read JSON receipt {path}: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise MissionGraphError(
            "MISSION_GRAPH_RECEIPT_INVALID", f"receipt must be a JSON object: {path}"
        )
    return value


def _bounded_text(value: str, field: str) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not text or len(text) > MAX_TEXT:
        raise MissionGraphError(
            "MISSION_GRAPH_EVENT_INVALID",
            f"{field} must contain 1-{MAX_TEXT} characters",
        )
    return text


_SENSITIVE_FIELD_RE = re.compile(
    r"(?:api[_-]?key|secret|token|credential|password)", re.I
)


def _reject_sensitive_payload(value: Any, path: str = "payload") -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if _SENSITIVE_FIELD_RE.search(str(key)):
                raise MissionGraphError(
                    "MISSION_GRAPH_SENSITIVE_PAYLOAD",
                    f"sensitive field is forbidden: {path}.{key}",
                )
            _reject_sensitive_payload(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _reject_sensitive_payload(item, f"{path}[{index}]")


def _resolve_under(root: Path, value: Path, code: str) -> Path:
    root = Path(root).resolve()
    path = Path(value).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise MissionGraphError(code, f"path must be beneath {root}: {path}") from exc
    return path


def _mission(root: Path, mission_path: Path) -> tuple[Path, dict[str, Any]]:
    path = _resolve_under(root, mission_path, "MISSION_GRAPH_MISSION_OUTSIDE_ROOT")
    verification = verify_mission(path)
    if not verification["valid"]:
        raise MissionGraphError(
            "MISSION_GRAPH_MISSION_INVALID", "; ".join(verification["errors"])
        )
    mission = _load_json(path)
    return path, mission


def _db_path(root: Path, mission_path: Path) -> Path:
    path = _resolve_under(root, mission_path, "MISSION_GRAPH_MISSION_OUTSIDE_ROOT")
    return path.parent / "mission-graph.sqlite3"


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=30.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS graph_threads (
            thread_id TEXT PRIMARY KEY,
            schema_name TEXT NOT NULL,
            mission_path TEXT NOT NULL,
            mission_file_sha TEXT NOT NULL,
            mission_sha TEXT NOT NULL,
            state TEXT NOT NULL,
            version INTEGER NOT NULL,
            attempts INTEGER NOT NULL,
            creator_id TEXT,
            verifier_id TEXT,
            paused_from TEXT,
            usage_json TEXT NOT NULL,
            milestones_json TEXT NOT NULL,
            plan_receipt_json TEXT,
            context_receipt_json TEXT,
            event_tip TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS graph_events (
            thread_id TEXT NOT NULL,
            version INTEGER NOT NULL,
            idempotency_key TEXT NOT NULL,
            intent_sha TEXT NOT NULL,
            event_json TEXT NOT NULL,
            event_sha TEXT NOT NULL,
            receipt_path TEXT,
            receipt_sha TEXT,
            PRIMARY KEY (thread_id, version),
            UNIQUE (thread_id, idempotency_key),
            FOREIGN KEY (thread_id) REFERENCES graph_threads(thread_id)
        );
        """)
    return connection


def _milestones(mission: dict[str, Any]) -> list[dict[str, Any]]:
    hypotheses = {
        item.get("criterion_id"): item.get("id")
        for item in mission.get("completion_contract", {}).get("hypotheses", [])
        if isinstance(item, dict)
    }
    return [
        {
            "id": criterion["id"],
            "verification_kind": criterion.get("verification_kind", "deterministic"),
            "hypothesis_id": hypotheses.get(criterion["id"]),
            "status": "pending",
        }
        for criterion in mission.get("completion_contract", {}).get("criteria", [])
    ]


def _readiness(mission: dict[str, Any]) -> dict[str, Any]:
    gates = {
        str(item).lower() for item in mission.get("slice", {}).get("required_gates", [])
    }
    criteria = mission.get("completion_contract", {}).get("criteria", [])
    joined = " ".join([*gates, *(str(item.get("id", "")) for item in criteria)]).lower()
    checks = {
        "tests": any(
            word in joined for word in ("test", "unit", "integration", "browser")
        ),
        "lint_or_static_analysis": any(
            word in joined for word in ("lint", "static", "type", "architecture")
        ),
        "acceptance_validators": bool(criteria),
    }
    ready = all(checks.values())
    return {
        "ready_for_autonomous": ready,
        "governance": "supervised" if ready else "human_controlled",
        "checks": checks,
        "marker": "MISSION_GRAPH_READINESS_GATED",
    }


def _row_state(row: sqlite3.Row, mission: dict[str, Any]) -> dict[str, Any]:
    usage = json.loads(row["usage_json"])
    milestones = json.loads(row["milestones_json"])
    return {
        "schema": GRAPH_SCHEMA,
        "mission_id": row["thread_id"],
        "mission_sha256": row["mission_sha"],
        "state": row["state"],
        "version": row["version"],
        "attempts": row["attempts"],
        "max_iterations": mission["budgets"]["max_iterations"],
        "creator_id": row["creator_id"],
        "verifier_id": row["verifier_id"],
        "usage": usage,
        "budgets": mission["budgets"],
        "milestones": milestones,
        "milestone_progress": {
            "passed": sum(item["status"] == "passed" for item in milestones),
            "failed": sum(item["status"] == "failed" for item in milestones),
            "total": len(milestones),
        },
        "plan_receipt": json.loads(row["plan_receipt_json"])
        if row["plan_receipt_json"]
        else None,
        "context_receipt": json.loads(row["context_receipt_json"])
        if row["context_receipt_json"]
        else None,
        "event_tip": row["event_tip"],
        "readiness": _readiness(mission),
        "authority": {
            "execute_external_effect": False,
            "merge": False,
            "publish": False,
            "deploy": False,
            "external_message": False,
        },
        "markers": [
            "MISSION_GRAPH_RESUMABLE",
            "MISSION_GRAPH_MILESTONES_BOUND",
            "MISSION_GRAPH_RELEASE_AUTHORITY_SEPARATE",
            "MISSION_GRAPH_READINESS_GATED",
        ],
    }


def _thread(connection: sqlite3.Connection, mission_id: str) -> sqlite3.Row:
    row = connection.execute(
        "SELECT * FROM graph_threads WHERE thread_id=?", (mission_id,)
    ).fetchone()
    if row is None:
        raise MissionGraphError(
            "MISSION_GRAPH_NOT_INITIALIZED", "run `factory langgraph init` first"
        )
    return row


def init_mission_graph(mission_path: Path, root: Path) -> dict:
    """Initialize or reopen the canonical durable graph for one verified mission."""
    mission_path, mission = _mission(root, mission_path)
    database = _db_path(root, mission_path)
    connection = _connect(database)
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute(
            "SELECT * FROM graph_threads WHERE thread_id=?",
            (mission["id"],),
        ).fetchone()
        if existing is not None:
            if existing["mission_sha"] != mission["mission_sha256"] or existing[
                "mission_file_sha"
            ] != _sha_path(mission_path):
                raise MissionGraphError(
                    "MISSION_GRAPH_DRIFT",
                    "stored mission binding differs from the current mission",
                )
            connection.commit()
            result = _row_state(existing, mission)
            return {
                **result,
                "database": str(database),
                "idempotent": True,
                "marker": "MISSION_GRAPH_IDEMPOTENT",
            }
        timestamp = _now()
        usage = {
            "tokens": None,
            "cost_usd": None,
            "wall_seconds": None,
            "evidence_class": "unknown",
        }
        thread_values = (
            mission["id"],
            GRAPH_SCHEMA,
            str(mission_path),
            _sha_path(mission_path),
            mission["mission_sha256"],
            json.dumps(usage, sort_keys=True),
            json.dumps(_milestones(mission), sort_keys=True),
            timestamp,
            timestamp,
        )
        connection.execute(
            """INSERT INTO graph_threads
               (thread_id,schema_name,mission_path,mission_file_sha,mission_sha,state,version,attempts,
                creator_id,verifier_id,paused_from,usage_json,milestones_json,plan_receipt_json,
                context_receipt_json,event_tip,created_at,updated_at)
               VALUES (?,?,?,?,?,'planned',0,0,NULL,NULL,NULL,?,?,NULL,NULL,'',?,?)""",
            thread_values,
        )
        connection.commit()
        mission_id = mission["id"]
        row = _thread(connection, mission_id)
        result = _row_state(row, mission)
        return {
            **result,
            "database": str(database),
            "idempotent": False,
            "marker": "MISSION_GRAPH_INITIALIZED",
            "markers": result["markers"]
            + ["MISSION_GRAPH_INITIALIZED", "MISSION_GRAPH_HASH_CHAIN_BOUND"],
        }
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _bound_receipt(
    root: Path, receipt_path: Path | None, mission_id: str
) -> tuple[Path, dict[str, Any], str]:
    if receipt_path is None:
        raise MissionGraphError(
            "MISSION_GRAPH_RECEIPT_REQUIRED", "this transition requires a local receipt"
        )
    path = _resolve_under(root, receipt_path, "MISSION_GRAPH_RECEIPT_OUTSIDE_ROOT")
    if not path.is_file() or path.stat().st_size > MAX_EVENT_BYTES:
        raise MissionGraphError(
            "MISSION_GRAPH_RECEIPT_INVALID",
            f"receipt must be a file of at most {MAX_EVENT_BYTES} bytes",
        )
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_EVENT_BYTES + 1)
        receipt = json.loads(raw.decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MissionGraphError(
            "MISSION_GRAPH_RECEIPT_INVALID", "cannot read transition receipt"
        ) from exc
    if not isinstance(receipt, dict) or len(raw) > MAX_EVENT_BYTES:
        raise MissionGraphError(
            "MISSION_GRAPH_RECEIPT_INVALID", "one bounded JSON object is required"
        )
    if not isinstance(receipt.get("schema"), str) or not receipt["schema"]:
        raise MissionGraphError(
            "MISSION_GRAPH_RECEIPT_INVALID", "receipt schema is required"
        )
    receipt_mission = receipt.get("mission_id")
    if receipt_mission is not None and receipt_mission != mission_id:
        raise MissionGraphError(
            "MISSION_GRAPH_RECEIPT_INVALID", "receipt mission_id mismatch"
        )
    return path, receipt, _sha_bytes(raw)


def _decision_receipt(
    receipt: dict[str, Any], mission: dict[str, Any], event: str, actor: str
) -> None:
    expected = {
        "approve": "approved_execution",
        "defer": "deferred",
        "reject": "rejected",
    }[event]
    core = {
        key: value
        for key, value in receipt.items()
        if key not in {"decision_sha256", "generated_at", "path"}
    }
    if (
        receipt.get("schema") != "factory.mission.decision.v1"
        or receipt.get("mission_id") != mission["id"]
        or receipt.get("owner") != actor
        or receipt.get("decision") != expected
        or _sha_bytes(_canonical(core)) != receipt.get("decision_sha256")
        or receipt.get("mission", {}).get("mission_sha256") != mission["mission_sha256"]
    ):
        raise MissionGraphError(
            "MISSION_GRAPH_OWNER_DECISION_INVALID",
            "owner decision receipt does not verify for this event",
        )


def _completion_receipt(
    path: Path,
    receipt: dict[str, Any],
    mission: dict[str, Any],
    actor: str,
    creator_id: str | None,
) -> None:
    verification = verify_mission_completion(path)
    if not verification["valid"]:
        raise MissionGraphError(
            "MISSION_GRAPH_COMPLETION_INVALID", "; ".join(verification["errors"])
        )
    if verification.get("complete") is not True:
        raise MissionGraphError(
            "MISSION_GRAPH_COMPLETION_INVALID",
            "; ".join(verification["errors"])
            or "completion receipt is integrity-valid but incomplete",
        )
    if (
        receipt.get("mission", {}).get("mission_sha256") != mission["mission_sha256"]
        or receipt.get("verifier_id") != actor
        or receipt.get("creator_id") != creator_id
        or receipt.get("creator_id") == receipt.get("verifier_id")
    ):
        raise MissionGraphError(
            "MISSION_GRAPH_COMPLETION_INVALID",
            "completion identities or mission binding do not match the graph",
        )


def _usage(receipt: dict[str, Any], mission_id: str) -> dict[str, Any]:
    if receipt.get("schema") != USAGE_SCHEMA or receipt.get("mission_id") != mission_id:
        raise MissionGraphError(
            "MISSION_GRAPH_USAGE_INVALID",
            f"usage receipt must use {USAGE_SCHEMA} and the current mission_id",
        )
    evidence_class = receipt.get("evidence_class")
    if evidence_class not in {"measured", "modeled", "unknown"}:
        raise MissionGraphError(
            "MISSION_GRAPH_USAGE_INVALID",
            "usage evidence_class must be measured, modeled, or unknown",
        )
    values: dict[str, Any] = {"evidence_class": evidence_class}
    for name in ("tokens", "cost_usd", "wall_seconds"):
        value = receipt.get(name)
        if value is not None and (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
        ):
            raise MissionGraphError(
                "MISSION_GRAPH_USAGE_INVALID",
                f"{name} must be a finite non-negative number or null",
            )
        values[name] = value
    return values


def _allowed_events(state: str) -> list[str]:
    fixed = {
        "planned": ["approve", "defer", "reject"],
        "deferred": ["approve", "reject"],
        "creator_running": ["candidate_ready", "factory_job_bound", "pause"],
        "independent_verification": ["validation_failed", "validation_passed", "pause"],
        "correction_required": ["retry", "pause"],
        "paused_for_review": ["plan_revised", "resume", "reject"],
        "completion_receipted": ["release_requested"],
        "awaiting_release_authority": ["release_decided"],
        "release_decided": ["outcome_recorded"],
    }.get(state, [])
    if state in ACTIVE_STATES:
        fixed = [*fixed, "usage_recorded", "context_refreshed"]
    return sorted(set(fixed))


def _transition(state: str, event: str) -> tuple[str, frozenset[str]]:
    rules = {
        ("planned", "approve"): ("creator_running", frozenset({"owner"})),
        ("planned", "defer"): ("deferred", frozenset({"owner"})),
        ("planned", "reject"): ("rejected", frozenset({"owner"})),
        ("deferred", "approve"): ("creator_running", frozenset({"owner"})),
        ("deferred", "reject"): ("rejected", frozenset({"owner"})),
        ("creator_running", "candidate_ready"): (
            "independent_verification",
            frozenset({"worker"}),
        ),
        ("creator_running", "factory_job_bound"): (
            "creator_running",
            frozenset({"owner"}),
        ),
        ("creator_running", "pause"): ("paused_for_review", frozenset({"owner"})),
        ("independent_verification", "validation_failed"): (
            "correction_required",
            frozenset({"validator"}),
        ),
        ("independent_verification", "validation_passed"): (
            "completion_receipted",
            frozenset({"validator"}),
        ),
        ("independent_verification", "pause"): (
            "paused_for_review",
            frozenset({"owner"}),
        ),
        ("correction_required", "retry"): ("creator_running", frozenset({"owner"})),
        ("correction_required", "pause"): ("paused_for_review", frozenset({"owner"})),
        ("paused_for_review", "plan_revised"): (
            "paused_for_review",
            frozenset({"owner"}),
        ),
        ("paused_for_review", "resume"): ("creator_running", frozenset({"owner"})),
        ("paused_for_review", "reject"): ("rejected", frozenset({"owner"})),
        ("completion_receipted", "release_requested"): (
            "awaiting_release_authority",
            frozenset({"owner"}),
        ),
        ("awaiting_release_authority", "release_decided"): (
            "release_decided",
            frozenset({"owner"}),
        ),
        ("release_decided", "outcome_recorded"): (
            "outcome_observed",
            frozenset({"owner"}),
        ),
    }
    if event in {"usage_recorded", "context_refreshed"} and state in ACTIVE_STATES:
        return state, frozenset({"owner", "worker", "validator", "operator"})
    try:
        return rules[(state, event)]
    except KeyError as exc:
        raise MissionGraphError(
            "MISSION_GRAPH_TRANSITION_INVALID",
            f"event {event!r} is not allowed from {state!r}; allowed: {', '.join(_allowed_events(state)) or 'none'}",
        ) from exc


def _verify_chain(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    mission_path: Path,
    mission: dict[str, Any],
) -> tuple[list[str], list[sqlite3.Row]]:
    errors: list[str] = []
    if (
        row["mission_path"] != str(mission_path)
        or row["mission_file_sha"] != _sha_path(mission_path)
        or row["mission_sha"] != mission["mission_sha256"]
    ):
        errors.append("mission binding drift")
    previous = ""
    expected_version = 1
    last_state = "planned"
    events = connection.execute(
        "SELECT * FROM graph_events WHERE thread_id=? ORDER BY version",
        (mission["id"],),
    ).fetchall()
    for stored in events:
        verified = _verify_stored_event(
            stored, expected_version, previous, last_state, errors
        )
        if verified is None:
            break
        previous, last_state = verified
        expected_version += 1
    if (
        row["version"] != len(events)
        or row["event_tip"] != previous
        or row["state"] != last_state
    ):
        errors.append("thread head differs from event chain")
    return errors, events


def _verify_stored_event(
    stored: sqlite3.Row,
    expected_version: int,
    previous: str,
    last_state: str,
    errors: list[str],
) -> tuple[str, Any] | None:
    try:
        core = json.loads(stored["event_json"])
    except json.JSONDecodeError:
        errors.append(f"event {expected_version} JSON invalid")
        return None
    calculated = _sha_bytes(_canonical(core))
    _verify_event_bindings(
        stored, core, calculated, expected_version, previous, last_state, errors
    )
    return calculated, core.get("target_state", "")


def _verify_event_bindings(
    stored: sqlite3.Row,
    core: dict[str, Any],
    calculated: str,
    expected_version: int,
    previous: str,
    last_state: str,
    errors: list[str],
) -> None:
    if stored["version"] != expected_version or core.get("version") != expected_version:
        errors.append(f"event version discontinuity at {expected_version}")
    if core.get("previous_sha256") != previous or stored["event_sha"] != calculated:
        errors.append(f"event hash-chain drift at {expected_version}")
    if core.get("source_state") != last_state:
        errors.append(f"event source-state drift at {expected_version}")
    receipt_ref = core.get("receipt") if isinstance(core.get("receipt"), dict) else {}
    calculated_intent = _intent(
        core.get("event", ""),
        core.get("actor", ""),
        core.get("role", ""),
        core.get("payload", {}),
        receipt_ref.get("sha256"),
    )
    if stored["intent_sha"] != calculated_intent:
        errors.append(f"event intent drift at {expected_version}")
    _verify_event_receipt(stored, expected_version, errors)


def _verify_event_receipt(
    stored: sqlite3.Row, expected_version: int, errors: list[str]
) -> None:
    if stored["receipt_path"]:
        path = Path(stored["receipt_path"])
        if not path.is_file() or _sha_path(path) != stored["receipt_sha"]:
            errors.append(f"receipt drift at event {expected_version}")


def _intent(
    event: str, actor: str, role: str, payload: dict[str, Any], receipt_sha: str | None
) -> str:
    return _sha_bytes(
        _canonical(
            {
                "event": event,
                "actor": actor,
                "role": role,
                "payload": payload,
                "receipt_sha256": receipt_sha,
            }
        )
    )


def _guard_actor(
    row: sqlite3.Row,
    mission: dict[str, Any],
    event: str,
    actor: str,
    role: str,
    roles: frozenset[str],
) -> None:
    if role not in roles:
        raise MissionGraphError(
            "MISSION_GRAPH_ROLE_INVALID", f"role {role!r} cannot submit {event!r}"
        )
    if role == "owner" and actor != mission["owner"]:
        raise MissionGraphError(
            "MISSION_GRAPH_OWNER_MISMATCH", "owner actor must match the mission owner"
        )
    if (
        event in {"validation_failed", "validation_passed"}
        and actor == row["creator_id"]
    ):
        raise MissionGraphError(
            "MISSION_GRAPH_VERIFIER_NOT_DISTINCT",
            "worker and validator identities must differ",
        )


def _guard_decision_candidate(
    receipt: dict[str, Any],
    mission: dict[str, Any],
    event: str,
    actor: str,
    *,
    factory_candidate: bool = False,
) -> None:
    if event in {"approve", "defer", "reject"}:
        _decision_receipt(receipt, mission, event, actor)
    if (
        event == "candidate_ready"
        and receipt.get("schema") != "factory.mission.candidate.v1"
        and not factory_candidate
    ):
        raise MissionGraphError(
            "MISSION_GRAPH_CANDIDATE_INVALID",
            "candidate receipt schema must be factory.mission.candidate.v1",
        )


def _verified_factory_candidate(
    connection: sqlite3.Connection,
    root,
    mission,
    event,
    receipt,
    receipt_file,
    key,
    payload,
):
    if (
        event != "candidate_ready"
        or receipt.get("schema") != "factory.mission.candidate-binding.v1"
    ):
        return False
    row = connection.execute(
        "SELECT event_json FROM graph_events WHERE thread_id=? AND idempotency_key=?",
        (mission["id"], "factory-job"),
    ).fetchone()
    if row is None:
        return False
    recorded = json.loads(row["event_json"])
    if recorded["event"] != "factory_job_bound":
        return False
    job = recorded["payload"]["job_sha256"]
    if key != "factory-candidate-" + job or payload != {"factory_job_sha256": job}:
        return False
    if receipt.get("mission", {}).get("mission_sha256") != mission["mission_sha256"]:
        return False

    return (
        verify_mission_candidate(receipt_file, root, owner=mission["owner"])["valid"]
        is True
    )


def _guard_validation(
    row: sqlite3.Row,
    receipt_file: Path,
    receipt: dict[str, Any],
    mission: dict[str, Any],
    event: str,
    actor: str,
    payload: dict[str, Any],
) -> None:
    if event == "validation_passed":
        _completion_receipt(receipt_file, receipt, mission, actor, row["creator_id"])
    if event != "validation_failed":
        return
    criterion_id = payload.get("criterion_id")
    if (
        receipt.get("schema") != "factory.mission.validation-failure.v1"
        or not criterion_id
    ):
        raise MissionGraphError(
            "MISSION_GRAPH_VALIDATION_INVALID",
            "failed validation requires its schema and criterion_id",
        )
    if criterion_id not in {item["id"] for item in json.loads(row["milestones_json"])}:
        raise MissionGraphError(
            "MISSION_GRAPH_VALIDATION_INVALID",
            "criterion_id is not a mission milestone",
        )


def _latest_correction_binding(
    connection: sqlite3.Connection, mission_id: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the candidate and failure events that bind the current correction."""
    events = [
        json.loads(item["event_json"])
        for item in connection.execute(
            "SELECT event_json FROM graph_events WHERE thread_id=? ORDER BY version",
            (mission_id,),
        ).fetchall()
    ]
    failure_index = next(
        (
            index
            for index in range(len(events) - 1, -1, -1)
            if events[index].get("event") == "validation_failed"
        ),
        None,
    )
    if failure_index is None:
        raise MissionGraphError(
            "MISSION_GRAPH_PROOF_DELTA_INVALID",
            "retry has no preceding validation failure",
        )
    candidate = next(
        (
            item
            for item in reversed(events[:failure_index])
            if item.get("event") == "candidate_ready"
        ),
        None,
    )
    if candidate is None:
        raise MissionGraphError(
            "MISSION_GRAPH_PROOF_DELTA_INVALID",
            "retry has no candidate bound before the validation failure",
        )
    return candidate, events[failure_index]


def _guard_retry_review(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    root: Path,
    receipt_file: Path,
    receipt: dict[str, Any],
    event: str,
    payload: dict[str, Any],
) -> None:
    if event == "retry":
        _guard_retry_proof_delta(connection, row, root, receipt_file, receipt, payload)
    _guard_review_receipt_schema(event, receipt)
    if event == "resume" and payload.get("fresh_context") is not True:
        raise MissionGraphError(
            "MISSION_GRAPH_FRESH_CONTEXT_REQUIRED",
            "resume must attest fresh_context=true",
        )


def _guard_retry_proof_delta(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    root: Path,
    receipt_file: Path,
    receipt: dict[str, Any],
    payload: dict[str, Any],
) -> None:
    if payload.get("fresh_context") is not True:
        raise MissionGraphError(
            "MISSION_GRAPH_FRESH_CONTEXT_REQUIRED",
            "retry must attest fresh_context=true",
        )
    if receipt.get("schema") != "factory.mission.proof-delta.v1":
        raise MissionGraphError(
            "MISSION_GRAPH_PROOF_DELTA_REQUIRED",
            "retry requires a factory.mission.proof-delta.v1 receipt",
        )
    try:
        proof_delta = verify_proof_delta(root, receipt_file)
    except ProofDeltaError as exc:
        raise MissionGraphError(
            "MISSION_GRAPH_PROOF_DELTA_INVALID", exc.message
        ) from exc
    if not proof_delta["eligible"]:
        raise MissionGraphError(
            "MISSION_GRAPH_NO_EVIDENCE_GAIN",
            "retry is blocked because the repair packet adds no new hash-bound evidence",
        )
    thread_id = row["thread_id"]
    candidate_event, failure_event = _latest_correction_binding(connection, thread_id)
    _validate_retry_binding(proof_delta, candidate_event, failure_event)


def _validate_retry_binding(
    proof_delta: dict[str, Any],
    candidate_event: dict[str, Any],
    failure_event: dict[str, Any],
) -> None:
    candidate_ref = candidate_event.get("receipt", {})
    failure_ref = failure_event.get("receipt", {})
    if (
        proof_delta["prior_candidate"]["sha256"] != candidate_ref.get("sha256")
        or proof_delta["failure"]["sha256"] != failure_ref.get("sha256")
        or proof_delta["criterion_id"]
        != failure_event.get("payload", {}).get("criterion_id")
    ):
        raise MissionGraphError(
            "MISSION_GRAPH_PROOF_DELTA_INVALID",
            "proof delta must bind the current candidate, failed criterion, and validation failure",
        )


def _guard_review_receipt_schema(event: str, receipt: dict[str, Any]) -> None:
    if (
        event == "pause"
        and receipt.get("schema") != "factory.mission.human-interrupt.v1"
    ):
        raise MissionGraphError(
            "MISSION_GRAPH_INTERRUPT_INVALID",
            "pause requires factory.mission.human-interrupt.v1",
        )
    if (
        event in {"plan_revised", "resume"}
        and receipt.get("schema") != "factory.mission.plan-revision.v1"
    ):
        raise MissionGraphError(
            "MISSION_GRAPH_PLAN_INVALID", "plan revision receipt schema is required"
        )


def _guard_context(receipt_file: Path, event: str) -> None:
    if event != "context_refreshed":
        return
    context_check = verify_repository_context(receipt_file)
    if not context_check["valid"]:
        raise MissionGraphError(
            "MISSION_GRAPH_CONTEXT_INVALID", "; ".join(context_check["errors"])
        )


_JOB_SCHEMA = "factory.specforge.mission-job.v1"
_JOB_FIELDS = frozenset(
    {
        "schema",
        "mission_id",
        "mission_sha256",
        "intent_sha256",
        "intent_file_sha256",
        "source_commit",
        "repository",
        "store_path",
        "phase_plan",
        "job_sha256",
    }
)


def _hex_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _valid_phase_action(action):
    return (
        isinstance(action, dict)
        and set(action) == {"driver_id", "policy_sha256", "action_sha256"}
        and isinstance(action["driver_id"], str)
        and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", action["driver_id"])
        is not None
        and all(_hex_digest(action[key]) for key in ("policy_sha256", "action_sha256"))
    )


def _valid_phase_plan(plan):
    from .agentic_control import INCIDENT_PHASES

    return (
        isinstance(plan, dict)
        and set(plan) == set(INCIDENT_PHASES)
        and all(_valid_phase_action(action) for action in plan.values())
    )


def _job_digest(binding):
    return _sha_bytes(
        _canonical(
            {key: value for key, value in binding.items() if key != "job_sha256"}
        )
    )


def _job_store_path(root, value):
    if not isinstance(value, str) or not value:
        return None
    path = Path(value)
    expected = (".factory", "workflow-runtime", "runtime.sqlite3")
    if path.is_absolute() or ".." in path.parts or path.parts[-3:] != expected:
        return None
    return path if (root / path).resolve() == root / path else None


def _same_mission_and_source(root, mission, binding):
    from .release_candidate import _git_head

    repository = binding["repository"]
    return (
        binding["mission_id"] == mission["id"]
        and binding["mission_sha256"] == mission["mission_sha256"]
        and isinstance(repository, str)
        and re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", repository)
        is not None
        and len(repository) <= 255
        and _job_store_path(root, binding["store_path"]) is not None
        and isinstance(binding["source_commit"], str)
        and _git_head(root) == binding["source_commit"]
    )


def _validate_factory_job_binding(root, mission, binding, envelope, envelope_file_sha):
    """Revalidate the native intent and exact job payload before ledger admission."""
    from .assembly import _validated_forge_acceptance

    if not isinstance(binding, dict) or set(binding) != _JOB_FIELDS:
        return False
    if not all(
        (
            binding["schema"] == _JOB_SCHEMA,
            _valid_phase_plan(binding["phase_plan"]),
            _hex_digest(binding["intent_sha256"]),
            binding["intent_file_sha256"] == envelope_file_sha,
            binding["job_sha256"] == _job_digest(binding),
        )
    ):
        return False
    feature = envelope.get("feature")
    return (
        envelope.get("schema") == "specline.intent-envelope.v1"
        and isinstance(feature, str)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", feature) is not None
        and _same_mission_and_source(root, mission, binding)
        and _validated_forge_acceptance(
            root, feature, envelope, binding["intent_sha256"]
        )
    )


def _guard_factory_job(root, mission, event, key, payload, receipt, receipt_sha):
    if event != "factory_job_bound":
        return
    if key != "factory-job" or not _validate_factory_job_binding(
        root, mission, payload, receipt, receipt_sha
    ):
        raise MissionGraphError(
            "MISSION_GRAPH_FACTORY_JOB_INVALID",
            "an approved mission requires one current intent and phase plan",
        )


def _reduce_usage(
    row: sqlite3.Row,
    receipt: dict[str, Any],
    mission: dict[str, Any],
    event: str,
    target: str,
) -> tuple[dict[str, Any], str, str]:
    usage = json.loads(row["usage_json"])
    if event != "usage_recorded":
        return usage, target, "MISSION_GRAPH_TRANSITION_GUARDED"
    sample = _usage(receipt, mission["id"])
    if sample["evidence_class"] == "measured":
        for name in ("tokens", "cost_usd", "wall_seconds"):
            if sample[name] is not None:
                usage[name] = (usage[name] or 0) + sample[name]
        usage["evidence_class"] = "measured"
    elif usage["evidence_class"] == "unknown":
        usage = sample
    limits = (
        ("tokens", "max_tokens"),
        ("cost_usd", "max_cost_usd"),
        ("wall_seconds", "max_wall_seconds"),
    )
    exhausted = any(
        usage[name] is not None and usage[name] >= mission["budgets"][budget]
        for name, budget in limits
    )
    return (
        (usage, "budget_exhausted", "MISSION_GRAPH_BUDGET_ENFORCED")
        if exhausted
        else (usage, target, "MISSION_GRAPH_USAGE_RECEIPT_BOUND")
    )


def _reduce_milestones(
    row: sqlite3.Row, receipt: dict[str, Any], event: str, payload: dict[str, Any]
) -> list[dict[str, Any]]:
    milestones = json.loads(row["milestones_json"])
    if event == "validation_failed":
        for item in milestones:
            if item["id"] == payload["criterion_id"]:
                item["status"] = "failed"
    if event == "retry":
        for item in milestones:
            if item["status"] == "failed":
                item["status"] = "pending"
    if event == "validation_passed":
        passed = {
            item["id"]
            for item in receipt.get("criteria", [])
            if item.get("passed") is True
        }
        if passed != {item["id"] for item in milestones}:
            raise MissionGraphError(
                "MISSION_GRAPH_COMPLETION_INVALID",
                "completion receipt must pass every milestone",
            )
        for item in milestones:
            item["status"] = "passed"
    return milestones


def _reduce_thread(
    row: sqlite3.Row,
    event: str,
    actor: str,
    target: str,
    receipt_file: Path,
    receipt_sha: str,
    marker: str,
) -> dict[str, Any]:
    state = {
        "attempts": row["attempts"],
        "creator_id": row["creator_id"],
        "verifier_id": row["verifier_id"],
        "paused_from": row["paused_from"],
        "plan_json": row["plan_receipt_json"],
        "context_json": row["context_receipt_json"],
        "marker": marker,
    }
    event_markers = {
        "defer": "MISSION_GRAPH_OWNER_DECISION_BOUND",
        "reject": "MISSION_GRAPH_OWNER_DECISION_BOUND",
        "candidate_ready": "MISSION_GRAPH_CANDIDATE_BOUND",
        "factory_job_bound": "MISSION_GRAPH_FACTORY_JOB_BOUND",
        "validation_failed": "MISSION_GRAPH_VALIDATION_FAILED_BOUND",
        "validation_passed": "MISSION_GRAPH_COMPLETION_BOUND",
        "pause": "MISSION_GRAPH_HUMAN_INTERRUPT",
        "plan_revised": "MISSION_GRAPH_PLAN_REVISION_BOUND",
        "resume": "MISSION_GRAPH_PLAN_REVISION_BOUND",
        "context_refreshed": "MISSION_GRAPH_CONTEXT_REFRESH_BOUND",
        "release_requested": "MISSION_GRAPH_RELEASE_AUTHORITY_SEPARATE",
        "release_decided": "MISSION_GRAPH_RELEASE_AUTHORITY_SEPARATE",
    }
    state["marker"] = event_markers.get(event, state["marker"])
    _reduce_thread_progress(state, row, event, actor, target)
    _reduce_thread_receipts(state, event, receipt_file, receipt_sha)
    return state


def _reduce_thread_progress(
    state: dict[str, Any],
    row: sqlite3.Row,
    event: str,
    actor: str,
    target: str,
) -> None:
    if event == "approve" and state["attempts"] == 0:
        state.update(attempts=1, marker="MISSION_GRAPH_OWNER_DECISION_BOUND")
    if event == "candidate_ready":
        state.update(creator_id=actor, verifier_id=None)
    if event in {"validation_failed", "validation_passed"}:
        state["verifier_id"] = actor
    if event == "retry":
        state.update(
            marker="MISSION_GRAPH_BUDGET_ENFORCED"
            if target == "budget_exhausted"
            else "MISSION_GRAPH_PROOF_DELTA_BOUND"
        )
        if target != "budget_exhausted":
            state.update(
                attempts=state["attempts"] + 1, creator_id=None, verifier_id=None
            )
    if event == "pause":
        state["paused_from"] = row["state"]


def _reduce_thread_receipts(
    state: dict[str, Any], event: str, receipt_file: Path, receipt_sha: str
) -> None:
    receipt_ref = json.dumps(
        {"path": str(receipt_file), "sha256": receipt_sha}, sort_keys=True
    )
    if event in {"plan_revised", "resume"}:
        state["plan_json"] = receipt_ref
    if event == "resume":
        state.update(creator_id=None, verifier_id=None)
    if event == "context_refreshed":
        state["context_json"] = receipt_ref


def _guard_receipt_pin(path, observed, expected):
    if expected is not None and (observed != expected or _sha_path(path) != expected):
        raise MissionGraphError(
            "MISSION_GRAPH_RECEIPT_DRIFT",
            "submitted receipt changed after verification",
        )


def apply_mission_event(
    mission_path: Path,
    root: Path,
    event: str,
    actor: str,
    role: str,
    idempotency_key: str,
    receipt_path: Path | None = None,
    payload: dict[str, Any] | None = None,
    *,
    expected_receipt_sha256: str | None = None,
) -> dict:
    """Validate and atomically append one governed mission transition."""
    root = Path(root).resolve()
    mission_path, mission = _mission(root, mission_path)
    actor = _bounded_text(actor, "actor")
    role = _bounded_text(role, "role")
    event = _bounded_text(event, "event")
    idempotency_key = _bounded_text(idempotency_key, "idempotency_key")
    payload = dict(payload or {})
    _reject_sensitive_payload(payload)
    if len(_canonical(payload)) > MAX_EVENT_BYTES:
        raise MissionGraphError(
            "MISSION_GRAPH_EVENT_INVALID",
            f"payload exceeds {MAX_EVENT_BYTES} canonical UTF-8 bytes",
        )
    receipt_file, receipt, receipt_sha = _bound_receipt(
        root, receipt_path, mission["id"]
    )
    intent_sha = _intent(event, actor, role, payload, receipt_sha)
    database = _db_path(root, mission_path)
    if not database.exists():
        init_mission_graph(mission_path, root)
    connection = _connect(database)
    try:
        connection.execute("BEGIN IMMEDIATE")
        mission_id = mission["id"]
        row = _thread(connection, mission_id)
        errors, _ = _verify_chain(connection, row, mission_path, mission)
        if errors:
            raise MissionGraphError("MISSION_GRAPH_DRIFT", "; ".join(errors))
        _guard_receipt_pin(receipt_file, receipt_sha, expected_receipt_sha256)
        duplicate = connection.execute(
            "SELECT * FROM graph_events WHERE thread_id=? AND idempotency_key=?",
            (mission["id"], idempotency_key),
        ).fetchone()
        if duplicate is not None:
            if duplicate["intent_sha"] != intent_sha:
                raise MissionGraphError(
                    "MISSION_GRAPH_IDEMPOTENCY_CONFLICT",
                    "idempotency key was already used for different event bytes",
                )
            connection.commit()
            current = _row_state(row, mission)
            return {
                **current,
                "event": json.loads(duplicate["event_json"]),
                "marker": "MISSION_GRAPH_IDEMPOTENT",
            }
        target, roles = _transition(row["state"], event)
        _guard_actor(row, mission, event, actor, role, roles)
        _guard_decision_candidate(
            receipt,
            mission,
            event,
            actor,
            factory_candidate=_verified_factory_candidate(
                connection,
                root,
                mission,
                event,
                receipt,
                receipt_file,
                idempotency_key,
                payload,
            ),
        )
        _guard_validation(row, receipt_file, receipt, mission, event, actor, payload)
        _guard_retry_review(
            connection, row, root, receipt_file, receipt, event, payload
        )
        _guard_context(receipt_file, event)
        _guard_factory_job(
            root, mission, event, idempotency_key, payload, receipt, receipt_sha
        )
        if (
            event == "retry"
            and row["attempts"] + 1 > mission["budgets"]["max_iterations"]
        ):
            target = "budget_exhausted"
        usage, target, marker = _reduce_usage(row, receipt, mission, event, target)
        milestones = _reduce_milestones(row, receipt, event, payload)
        version = row["version"] + 1
        event_core = {
            "schema": EVENT_SCHEMA,
            "mission_id": mission["id"],
            "mission_sha256": mission["mission_sha256"],
            "version": version,
            "idempotency_key": idempotency_key,
            "event": event,
            "actor": actor,
            "role": role,
            "source_state": row["state"],
            "target_state": target,
            "payload": payload,
            "receipt": {
                "path": str(receipt_file),
                "sha256": receipt_sha,
                "schema": receipt["schema"],
            },
            "previous_sha256": row["event_tip"],
            "authority": {
                "merge": False,
                "publish": False,
                "deploy": False,
                "external_message": False,
            },
            "created_at": _now(),
        }
        event_sha = _sha_bytes(_canonical(event_core))
        reduced = _reduce_thread(
            row, event, actor, target, receipt_file, receipt_sha, marker
        )
        marker = reduced["marker"]
        event_values = (
            mission["id"],
            version,
            idempotency_key,
            intent_sha,
            json.dumps(event_core, sort_keys=True),
            event_sha,
            str(receipt_file),
            receipt_sha,
        )
        connection.execute(
            """INSERT INTO graph_events
               (thread_id,version,idempotency_key,intent_sha,event_json,event_sha,receipt_path,receipt_sha)
               VALUES (?,?,?,?,?,?,?,?)""",
            event_values,
        )
        state_values = (
            target,
            version,
            reduced["attempts"],
            reduced["creator_id"],
            reduced["verifier_id"],
            reduced["paused_from"],
            json.dumps(usage, sort_keys=True),
            json.dumps(milestones, sort_keys=True),
            reduced["plan_json"],
            reduced["context_json"],
            event_sha,
            _now(),
            mission["id"],
        )
        connection.execute(
            """UPDATE graph_threads SET state=?,version=?,attempts=?,creator_id=?,verifier_id=?,
               paused_from=?,usage_json=?,milestones_json=?,plan_receipt_json=?,context_receipt_json=?,
               event_tip=?,updated_at=? WHERE thread_id=?""",
            state_values,
        )
        connection.commit()
        mission_id = mission["id"]
        current = _row_state(_thread(connection, mission_id), mission)
        return {
            **current,
            "event": {**event_core, "event_sha256": event_sha},
            "marker": marker,
            "markers": current["markers"]
            + [
                marker,
                "MISSION_GRAPH_HASH_CHAIN_BOUND",
                "MISSION_GRAPH_TRANSITION_GUARDED",
            ],
        }
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def mission_graph_status(mission_path: Path, root: Path) -> dict:
    """Return current durable graph state, budgets, milestones, and next events."""
    mission_path, mission = _mission(root, mission_path)
    database = _db_path(root, mission_path)
    if not database.exists():
        return init_mission_graph(mission_path, root)
    connection = _connect(database)
    try:
        connection.execute("BEGIN")
        mission_id = mission["id"]
        row = _thread(connection, mission_id)
        errors, _ = _verify_chain(connection, row, mission_path, mission)
        if errors:
            raise MissionGraphError("MISSION_GRAPH_DRIFT", "; ".join(errors))
        result = _row_state(row, mission)
        return {
            **result,
            "database": str(database),
            "allowed_events": _allowed_events(row["state"]),
            "marker": "MISSION_GRAPH_RESUMABLE",
        }
    finally:
        connection.close()


def mission_graph_history(mission_path: Path, root: Path) -> dict:
    """Read the verified thread head and ordered events from one snapshot."""
    mission_path, mission = _mission(root, mission_path)
    database = _db_path(root, mission_path)
    if not database.exists():
        init_mission_graph(mission_path, root)
    connection = _connect(database)
    try:
        connection.execute("BEGIN")
        mission_id = mission["id"]
        thread = _thread(connection, mission_id)
        errors, events = _verify_chain(connection, thread, mission_path, mission)
        if errors:
            raise MissionGraphError("MISSION_GRAPH_DRIFT", "; ".join(errors))
    finally:
        connection.close()
    return {
        "schema": "factory.mission.graph.history.v1",
        "mission_id": mission["id"],
        "state": thread["state"],
        "version": thread["version"],
        "events": [
            {**json.loads(row["event_json"]), "event_sha256": row["event_sha"]}
            for row in events
        ],
        "chain_head": thread["event_tip"],
        "marker": "MISSION_GRAPH_HASH_CHAIN_BOUND",
    }


def verify_mission_graph(mission_path: Path, root: Path) -> dict:
    """Verify the mission binding, event hash chain, and every receipt file hash."""
    try:
        mission_path, mission = _mission(root, mission_path)
        database = _db_path(root, mission_path)
        if not database.exists():
            raise MissionGraphError(
                "MISSION_GRAPH_NOT_INITIALIZED", "mission graph database is missing"
            )
        connection = _connect(database)
        try:
            connection.execute("BEGIN")
            mission_id = mission["id"]
            row = _thread(connection, mission_id)
            errors, _ = _verify_chain(connection, row, mission_path, mission)
        finally:
            connection.close()
    except MissionGraphError as exc:
        errors = [exc.message]
        mission = {"id": None}
    result = {
        "schema": VERIFICATION_SCHEMA,
        "mission_id": mission.get("id"),
        "valid": not errors,
        "status": "verified" if not errors else "invalid",
        "marker": "MISSION_GRAPH_HASH_CHAIN_BOUND"
        if not errors
        else "MISSION_GRAPH_DRIFT",
        "errors": errors,
        "authority": "verification only; no execution or release authority",
    }
    if errors:
        result["failure"] = explain_failure(
            "MISSION_GRAPH_DRIFT", "; ".join(errors), errors=errors
        )
    return result


def export_mission_graph(mission_path: Path, root: Path) -> dict:
    """Export the declared topology and highlight the current state as Mermaid."""
    status = mission_graph_status(mission_path, root)
    mission_path = _resolve_under(
        root, mission_path, "MISSION_GRAPH_MISSION_OUTSIDE_ROOT"
    )
    states = [
        "planned",
        "creator_running",
        "independent_verification",
        "correction_required",
        "paused_for_review",
        "completion_receipted",
        "awaiting_release_authority",
        "release_decided",
        "outcome_observed",
        "deferred",
        "rejected",
        "budget_exhausted",
    ]
    lines = ["stateDiagram-v2", "    [*] --> planned"]
    edges = [
        ("planned", "creator_running", "approve"),
        ("planned", "deferred", "defer"),
        ("planned", "rejected", "reject"),
        ("creator_running", "independent_verification", "candidate_ready"),
        ("independent_verification", "correction_required", "validation_failed"),
        ("correction_required", "creator_running", "retry + fresh context"),
        ("independent_verification", "completion_receipted", "validation_passed"),
        ("creator_running", "paused_for_review", "owner pause"),
        ("independent_verification", "paused_for_review", "owner pause"),
        ("paused_for_review", "creator_running", "revised plan + resume"),
        ("completion_receipted", "awaiting_release_authority", "release_requested"),
        ("awaiting_release_authority", "release_decided", "human decision only"),
        ("release_decided", "outcome_observed", "outcome_recorded"),
    ]
    lines.extend(
        f"    {source} --> {target}: {label}" for source, target, label in edges
    )
    lines.extend(
        f"    {state} --> budget_exhausted: hard budget reached"
        for state in states
        if state in ACTIVE_STATES
    )
    lines.append("    classDef current fill:#fef3c7,stroke:#d97706,color:#451a03")
    lines.append(f"    class {status['state']} current")
    output = mission_path.parent / "mission-graph.mmd"
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "schema": "factory.mission.graph.export.v1",
        "mission_id": status["mission_id"],
        "state": status["state"],
        "path": str(output),
        "sha256": _sha_path(output),
        "marker": "MISSION_GRAPH_MERMAID_EXPORTED",
    }


def langgraph_doctor() -> dict:
    """Report optional LangGraph readiness without importing unavailable packages."""
    available = importlib.util.find_spec("langgraph") is not None
    sqlite_available = (
        importlib.util.find_spec("langgraph.checkpoint.sqlite") is not None
        if available
        else False
    )
    ready = available and sqlite_available
    return {
        "schema": "factory.langgraph.doctor.v1",
        "available": available,
        "sqlite_checkpointer_available": sqlite_available,
        "ready": ready,
        "install": 'python -m pip install "factoryline-code-factory[langgraph]"',
        "native_runtime_available": True,
        "marker": "LANGGRAPH_ADAPTER_BOUND" if ready else "LANGGRAPH_OPTIONAL_FALLBACK",
        "authority": "LangGraph checkpoints are secondary; Code Factory receipts remain authoritative",
        "markers": ["LANGGRAPH_CHECKPOINT_SECONDARY", "LANGGRAPH_OPERATOR_COMMANDS"],
    }


def _remaining_budget_ratio(status: dict[str, Any]) -> float | None:
    remaining = []
    for usage_name, budget_name in (
        ("tokens", "max_tokens"),
        ("cost_usd", "max_cost_usd"),
        ("wall_seconds", "max_wall_seconds"),
    ):
        used, maximum = status["usage"][usage_name], status["budgets"][budget_name]
        if used is not None and maximum:
            remaining.append(max(0.0, 1.0 - (used / maximum)))
    return min(remaining) if remaining else None


def _route_reasons(
    risk: str,
    floor: str,
    failures: int,
    economize: bool,
    remaining: float | None,
    cache_continuity: bool,
) -> list[str]:
    reasons = [f"declared risk={risk}", f"quality floor={floor}"]
    if failures:
        reasons.append("failed milestone requires stronger reasoning")
    if economize:
        reasons.append(
            "completion is near; lower-cost tier is permitted above the quality floor"
        )
    if remaining is not None:
        reasons.append(f"minimum remaining measured budget ratio={remaining:.3f}")
    if cache_continuity:
        reasons.append(
            "preserve model family when switching would break a useful prompt cache"
        )
    return reasons


def _validate_route_request(risk: str, quality_floor: str) -> None:
    if risk not in {"low", "medium", "high"}:
        raise MissionGraphError(
            "MISSION_GRAPH_ROUTE_INVALID", "risk must be low, medium, or high"
        )
    if quality_floor not in QUALITY_TIERS:
        raise MissionGraphError(
            "MISSION_GRAPH_ROUTE_INVALID",
            "quality_floor must be economy, balanced, or frontier",
        )


def recommend_mission_route(
    mission_path: Path,
    root: Path,
    risk: str,
    quality_floor: str = "balanced",
    cache_continuity: bool = True,
) -> dict:
    """Recommend an abstract model tier from verified state and budget facts."""
    _validate_route_request(risk, quality_floor)
    return _recommend_from_snapshot(
        mission_graph_status(mission_path, root), risk, quality_floor, cache_continuity
    )


def _recommend_from_snapshot(
    status: dict, risk: str, quality_floor: str, cache_continuity: bool
) -> dict:
    """Use one verified snapshot for quality, recovery and spend decisions."""
    floor = QUALITY_TIERS.index(quality_floor)
    tier = max(floor, {"low": 0, "medium": 1, "high": 2}[risk])
    failures = status["milestone_progress"]["failed"]
    recovery = failures > 0 or status["attempts"] >= 2
    if recovery:
        tier = 2
    progress = (
        status["milestone_progress"]["passed"] / status["milestone_progress"]["total"]
        if status["milestone_progress"]["total"]
        else 0.0
    )
    economize = progress >= 0.8 and not recovery and risk != "high" and tier > floor
    if economize:
        tier -= 1
    remaining_ratio = _remaining_budget_ratio(status)
    reasons = _route_reasons(
        risk, quality_floor, failures, economize, remaining_ratio, cache_continuity
    )
    if recovery and not failures:
        reasons.append("repeat attempts require the strongest tier")
    return {
        "schema": "factory.mission.route-recommendation.v1",
        "mission_id": status["mission_id"],
        "tier": QUALITY_TIERS[tier],
        "quality_floor": quality_floor,
        "risk": risk,
        "progress_ratio": progress,
        "remaining_measured_budget_ratio": remaining_ratio,
        "cache_policy": "preserve_family" if cache_continuity else "switch_allowed",
        "reasons": reasons,
        "provider_or_model": None,
        "marker": "MISSION_GRAPH_ROUTING_EXPLAINED",
        "authority": "recommendation only; provider selection and spend authorization remain external",
    }


def build_langgraph_adapter(
    mission_path: Path, root: Path, checkpointer: Any | None = None
) -> Any:
    """Compile an optional resumable LangGraph adapter over the native transition guard."""
    doctor = langgraph_doctor()
    if not doctor["available"]:
        raise MissionGraphError("LANGGRAPH_NOT_INSTALLED", doctor["install"])
    from langgraph.graph import END, START, StateGraph

    init_mission_graph(mission_path, root)
    if checkpointer is None and not doctor["sqlite_checkpointer_available"]:
        raise MissionGraphError("LANGGRAPH_SQLITE_NOT_INSTALLED", doctor["install"])
    bound_mission = str(Path(mission_path).resolve())
    bound_root = str(Path(root).resolve())

    def validate_transition(state: LangGraphState) -> LangGraphState:
        result = apply_mission_event(
            Path(state.get("mission_path", bound_mission)),
            Path(state.get("root", bound_root)),
            state["event"],
            state["actor"],
            state["role"],
            state["idempotency_key"],
            Path(state["receipt_path"]) if state.get("receipt_path") else None,
            state.get("payload", {}),
        )
        return {"result": {**result, "adapter_marker": "LANGGRAPH_ADAPTER_BOUND"}}

    builder = StateGraph(LangGraphState)
    builder.add_node("code_factory_transition", validate_transition)
    builder.add_edge(START, "code_factory_transition")
    builder.add_edge("code_factory_transition", END)
    if checkpointer is not None:
        return builder.compile(checkpointer=checkpointer)
    from langgraph.checkpoint.sqlite import SqliteSaver

    checkpoint_path = _db_path(Path(root), Path(mission_path)).with_name(
        "langgraph-checkpoints.sqlite3"
    )
    # Copies of the compiled graph can share the saver. Keep the context open
    # until its last user releases it, and close immediately if compilation fails.
    stack = ExitStack()
    try:
        saver = stack.enter_context(SqliteSaver.from_conn_string(str(checkpoint_path)))
        graph = builder.compile(checkpointer=saver)
        weakref.finalize(saver, stack.close)
        return graph
    except BaseException:
        stack.close()
        raise
