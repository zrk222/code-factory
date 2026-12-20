"""CLI commands for governance, and the deterministic one-question intent grill.

The grill resolves facts from the supplied source, requires a named human answer
for decisions, and ends with an explicit confirmation stop-gate.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from . import utc_iso as _now


def add_parser(sub) -> None:
    """Register human-intent, judgment, and compact memory CLI commands."""
    intent = sub.add_parser(
        "intent",
        help="capture or inspect a human-confirmed, local Change List behavioral contract",
    )
    intent_sub = intent.add_subparsers(required=True, dest="intent_cmd")
    intent_capture = intent_sub.add_parser(
        "capture",
        help="write one explicitly confirmed local Intent Ledger record; no source or Change List change",
    )
    intent_capture.add_argument("--root", default=".")
    intent_capture.add_argument(
        "--change-list",
        required=True,
        help="native Change List label supplied by the IDE",
    )
    intent_capture.add_argument(
        "--changed",
        action="append",
        required=True,
        help="explicit workspace-relative Change List path; repeat as needed",
    )
    intent_capture.add_argument(
        "--confirmed-by",
        required=True,
        help="named human confirming the behavioral contract",
    )
    intent_capture.add_argument(
        "--promise",
        required=True,
        help="observable behavior this Change List must provide",
    )
    intent_capture.add_argument(
        "--non-goal",
        required=True,
        help="explicit behavior excluded from this Change List",
    )
    intent_capture.add_argument(
        "--failure-case",
        required=True,
        help="negative behavior the eventual proof must be able to detect",
    )
    intent_capture.add_argument(
        "--confirmation", required=True, help="must exactly equal CAPTURE <change-list>"
    )
    intent_capture.add_argument("--json", action="store_true")
    intent_inspect = intent_sub.add_parser(
        "inspect",
        help="read the current scope, stale-proof, and coverage state without writing or executing",
    )
    intent_inspect.add_argument("--root", default=".")
    intent_inspect.add_argument(
        "--change-list",
        required=True,
        help="native Change List label supplied by the IDE",
    )
    intent_inspect.add_argument(
        "--changed",
        action="append",
        default=[],
        help="explicit workspace-relative Change List path; repeat as needed",
    )
    intent_inspect.add_argument("--base", default="main")
    intent_inspect.add_argument("--json", action="store_true")

    judgment = sub.add_parser(
        "judgment",
        help="record human-promoted engineering decisions and compile read-only Change Safety Cases",
    )
    judgment_sub = judgment.add_subparsers(required=True, dest="judgment_cmd")
    judgment_propose = judgment_sub.add_parser(
        "propose",
        help="store one named human Capsule proposal; no safety-case authority until independent promotion",
    )
    judgment_propose.add_argument(
        "capsule", help="candidate factory.judgment.capsule.v1 JSON path"
    )
    judgment_propose.add_argument("--root", default=".")
    judgment_propose.add_argument("--proposed-by", required=True)
    judgment_propose.add_argument("--json", action="store_true")
    judgment_promote = judgment_sub.add_parser(
        "promote", help="independently promote one proposed Capsule"
    )
    judgment_promote.add_argument("capsule_id")
    judgment_promote.add_argument("--root", default=".")
    judgment_promote.add_argument("--promoted-by", required=True)
    judgment_promote.add_argument("--reason", required=True)
    judgment_promote.add_argument("--json", action="store_true")
    judgment_reconsider = judgment_sub.add_parser(
        "reconsider",
        help="record a successor proposal while retaining an active Capsule",
    )
    judgment_reconsider.add_argument("capsule_id")
    judgment_reconsider.add_argument("--successor", required=True)
    judgment_reconsider.add_argument("--root", default=".")
    judgment_reconsider.add_argument("--requested-by", required=True)
    judgment_reconsider.add_argument("--reason", required=True)
    judgment_reconsider.add_argument("--json", action="store_true")
    judgment_status_parser = judgment_sub.add_parser(
        "status", help="read tracked Capsule state without writes"
    )
    judgment_status_parser.add_argument("--root", default=".")
    judgment_status_parser.add_argument("--json", action="store_true")
    judgment_safety = judgment_sub.add_parser(
        "safety-case", help="compile a deterministic, no-execution Change Safety Case"
    )
    judgment_safety.add_argument("--root", default=".")
    judgment_safety.add_argument(
        "--changed",
        action="append",
        required=True,
        help="explicit workspace-relative changed path; repeat as needed",
    )
    judgment_safety.add_argument(
        "--proof-receipt",
        action="append",
        default=[],
        help="workspace-contained hash-bound obligation receipt; repeat as needed",
    )
    judgment_safety.add_argument(
        "--change-profile",
        help="optional workspace-contained, hash-bound declared change profile JSON",
    )
    judgment_safety.add_argument("--json", action="store_true")

    memory = sub.add_parser(
        "memory",
        help="read a compact next-proof brief with redacted continuity and observed local Git attribution",
    )
    memory_sub = memory.add_subparsers(required=True, dest="memory_cmd")
    memory_brief = memory_sub.add_parser(
        "brief",
        help="inspect current change evidence without running a proof or recalling memory bodies",
    )
    memory_brief.add_argument("--root", default=".")
    memory_brief.add_argument("--base", default="main")
    memory_brief.add_argument(
        "--changed",
        action="append",
        default=[],
        help="workspace-relative changed path; repeat as needed",
    )
    memory_brief.add_argument("--json", action="store_true")


def _run_memory(a) -> int:
    from .developer_memory import developer_memory_brief

    brief = developer_memory_brief(Path(a.root), base=a.base, changed=a.changed or None)
    if a.json:
        print(json.dumps(brief, indent=2, sort_keys=True))
    else:
        next_action = brief["next_action"]
        team = brief["team"]
        print("factory memory brief (read-only)")
        print("=" * 44)
        print(f"next action : {next_action['action']}")
        print(f"actions     : {len(brief['actions'])}")
        print(
            f"team source : {team['source']['kind']} ({team['source']['roster_completeness']})"
        )
        print(
            "authority   : no proof execution, approval, memory recall, publication, deployment, or credential access"
        )
    return 0


def _intent_payload(a) -> dict:
    from .intent_ledger import capture_intent_ledger, inspect_intent_ledger

    root = Path(a.root)
    if a.intent_cmd == "capture":
        return capture_intent_ledger(
            root,
            change_list=a.change_list,
            changed=a.changed,
            confirmed_by=a.confirmed_by,
            promise=a.promise,
            non_goal=a.non_goal,
            failure_case=a.failure_case,
            confirmation=a.confirmation,
        )
    return inspect_intent_ledger(
        root,
        change_list=a.change_list,
        changed=a.changed or None,
        base=a.base,
    )


def _intent_error(a, exc: Exception) -> int:
    code = getattr(exc, "code", "INTENT_LEDGER_INPUT_UNAVAILABLE")
    error = {
        "schema": "factory.intent-ledger.error.v1",
        "marker": "INTENT_LEDGER_REFUSED",
        "code": code,
        "message": str(exc),
    }
    print(
        json.dumps(error, indent=2, sort_keys=True)
        if a.json
        else f"intent {a.intent_cmd} refused: {code}: {exc}",
        file=sys.stderr,
    )
    return 2


def _print_intent(a, payload: dict) -> None:
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif a.intent_cmd == "capture":
        print(f"INTENT_LEDGER_CAPTURED {payload['path']}")
        print(
            "authority : local record only; no source, test, agent, approval, repair, merge, publication, deployment, signing, messaging, credential, connector, or memory-recall action ran"
        )
    else:
        print("factory intent inspect (local, read-only)")
        print("=" * 44)
        print(f"change list : {payload['change_list']}")
        print(f"state       : {payload['state']}")
        print(f"next action : {payload['next_action']['action']}")
        print(
            "authority   : no record write, source write, execution, agent start, approval, repair, merge, publication, deployment, signing, messaging, credential, connector, or memory recall"
        )


def _run_intent(a) -> int:
    from .change_review import ChangeReviewError
    from .intent_ledger import IntentLedgerError

    try:
        payload = _intent_payload(a)
    except (IntentLedgerError, ChangeReviewError, OSError) as exc:
        return _intent_error(a, exc)
    _print_intent(a, payload)
    if a.intent_cmd == "inspect" and payload["state"] in {
        "intent_ledger_invalid",
        "change_review_unavailable",
    }:
        return 2
    return 0


def _judgment_payload(a) -> dict:
    from .judgment import (
        judgment_status,
        promote_capsule,
        propose_capsule,
        reconsider_capsule,
        safety_case,
    )

    if a.judgment_cmd == "propose":
        candidate = json.loads(Path(a.capsule).read_text(encoding="utf-8"))
        return propose_capsule(Path(a.root), candidate, proposed_by=a.proposed_by)
    if a.judgment_cmd == "promote":
        return promote_capsule(
            Path(a.root),
            a.capsule_id,
            promoted_by=a.promoted_by,
            reason=a.reason,
        )
    if a.judgment_cmd == "reconsider":
        return reconsider_capsule(
            Path(a.root),
            a.capsule_id,
            a.successor,
            requested_by=a.requested_by,
            reason=a.reason,
        )
    if a.judgment_cmd == "safety-case":
        return safety_case(
            Path(a.root),
            changed=a.changed,
            proof_receipts=[Path(item) for item in a.proof_receipt],
            change_profile=Path(a.change_profile) if a.change_profile else None,
        )
    return judgment_status(Path(a.root))


def _judgment_error(a, exc: Exception) -> int:
    code = getattr(exc, "code", "JUDGMENT_INPUT_INVALID")
    error = {
        "schema": "factory.judgment.error.v1",
        "marker": "JUDGMENT_REFUSED",
        "code": code,
        "message": str(exc),
    }
    print(
        json.dumps(error, indent=2, sort_keys=True)
        if a.json
        else f"judgment {a.judgment_cmd} refused: {code}: {exc}",
        file=sys.stderr,
    )
    return 2


def _print_judgment(a, payload: dict) -> None:
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif a.judgment_cmd == "status":
        print("factory judgment status (read-only)")
        print("=" * 44)
        print(f"state    : {payload['state']}")
        print(f"active   : {payload.get('counts', {}).get('active', 0)}")
        print(f"proposed : {payload.get('counts', {}).get('proposed', 0)}")
        print(
            "authority: no model, source write, execution, approval, repair, merge, publication, deployment, signing, messaging, or credential access"
        )
    elif a.judgment_cmd == "safety-case":
        print("factory judgment safety-case (read-only)")
        print("=" * 44)
        print(f"route         : {payload['route']}")
        print(f"capsules      : {len(payload['matching_capsules'])}")
        print(f"missing proofs: {len(payload['missing_obligations'])}")
        print(f"unclassified  : {len(payload['unclassified_changed_paths'])}")
        print(
            "authority     : no execution, approval, repair, merge, publication, deployment, signing, messaging, or credential access"
        )
    else:
        print(f"{payload['marker']} {payload['path']}")
        print(
            "authority: tracked human-decision metadata only; no source, proof, approval, repair, merge, publication, deployment, signing, messaging, credential, connector, or model action ran"
        )


def _judgment_exit_code(a, payload: dict) -> int:
    if a.judgment_cmd == "safety-case" and payload["route"] in {"BLACK", "RED"}:
        return 1
    return 0


def _run_judgment(a) -> int:
    from .judgment import JudgmentError

    try:
        payload = _judgment_payload(a)
    except (JudgmentError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _judgment_error(a, exc)
    _print_judgment(a, payload)
    return _judgment_exit_code(a, payload)


_COMMAND_RUNNERS = {
    "memory": _run_memory,
    "intent": _run_intent,
    "judgment": _run_judgment,
}


def run(a) -> int:
    """Dispatch governance commands with human-owned authority boundaries."""
    handler = _COMMAND_RUNNERS.get(a.cmd)
    if handler is None:
        raise ValueError(f"unsupported governance command: {a.cmd}")
    return handler(a)


def add_grill_parser(sub: Any) -> None:
    """Register the ``factory grill`` command family."""
    grill = sub.add_parser(
        "grill", help="run a deterministic one-question-at-a-time intent grill"
    )
    grill_sub = grill.add_subparsers(dest="grill_cmd", required=True)
    grill_start = grill_sub.add_parser(
        "start", help="start a source-bound grill session"
    )
    grill_start.add_argument("session_id")
    grill_start.add_argument("--root", default=".")
    grill_start.add_argument("--source")
    grill_start.add_argument("--json", action="store_true")
    grill_next = grill_sub.add_parser(
        "next", help="show only the next unresolved question"
    )
    grill_next.add_argument("session_id")
    grill_next.add_argument("--root", default=".")
    grill_next.add_argument("--json", action="store_true")
    grill_answer = grill_sub.add_parser(
        "answer", help="record one human answer and advance the frontier"
    )
    grill_answer.add_argument("session_id")
    grill_answer.add_argument("question_id")
    grill_answer.add_argument("answer")
    grill_answer.add_argument("--answered-by", required=True)
    grill_answer.add_argument("--root", default=".")
    grill_answer.add_argument("--json", action="store_true")
    grill_confirm = grill_sub.add_parser(
        "confirm", help="confirm shared understanding before implementation"
    )
    grill_confirm.add_argument("session_id")
    grill_confirm.add_argument("--approved-by", required=True)
    grill_confirm.add_argument("--root", default=".")
    grill_confirm.add_argument("--json", action="store_true")


def run_grill(args: Any) -> int:
    """Execute a grill operation after the parser has selected the command."""

    root = Path(args.root).resolve()
    try:
        if args.grill_cmd == "start":
            result = start_grill(
                root, args.session_id, Path(args.source) if args.source else None
            )
        elif args.grill_cmd == "next":
            result = next_question(root, args.session_id)
        elif args.grill_cmd == "answer":
            result = answer_question(
                root,
                args.session_id,
                args.question_id,
                args.answer,
                answered_by=args.answered_by,
            )
        else:
            result = confirm_grill(root, args.session_id, approved_by=args.approved_by)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        result = {
            "schema": "factory.grill.error.v1",
            "status": "BLOCKED",
            "code": "GRILL_INPUT_INVALID",
            "message": str(exc),
        }
        print(json.dumps(result, indent=2, sort_keys=True), file=sys.stderr)
        return 2
    print(
        json.dumps(result, indent=2, sort_keys=True)
        if getattr(args, "json", False)
        else f"grill {args.grill_cmd}: {result.get('status', 'READY')}"
    )
    return 0


# Intent grill engine (folded from grill_engine; used only by these commands).

SCHEMA = "factory.grill-session.v1"
_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,79}$")


def _sha(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()


def _session_path(root: Path, session_id: str) -> Path:
    if not isinstance(session_id, str) or not _ID.fullmatch(session_id):
        raise ValueError(
            "session_id must use lowercase letters, digits, hyphens, or underscores"
        )
    return Path(root).resolve() / ".factory" / "grill-sessions" / f"{session_id}.json"


def _questions() -> list[dict[str, Any]]:
    return [
        {
            "id": "intent",
            "kind": "decision",
            "prompt": "What exact user or operator outcome must this change create?",
            "required": True,
        },
        {
            "id": "actors",
            "kind": "fact",
            "prompt": "Who is the primary actor and who owns the consequential decision?",
            "required": True,
        },
        {
            "id": "scope",
            "kind": "decision",
            "prompt": "What is explicitly in scope, and what is out of scope for this slice?",
            "required": True,
        },
        {
            "id": "acceptance",
            "kind": "decision",
            "prompt": "What observable evidence proves the outcome, and where will it be checked?",
            "required": True,
        },
        {
            "id": "forbidden",
            "kind": "decision",
            "prompt": "What must never happen even if the happy path succeeds?",
            "required": True,
        },
        {
            "id": "negative_case",
            "kind": "decision",
            "prompt": "Which counterexample must fail or be refused to prove the boundary?",
            "required": True,
        },
        {
            "id": "reconsideration",
            "kind": "decision",
            "prompt": "What fact would force this decision to be revisited?",
            "required": False,
        },
    ]


def _write(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _read(root: Path, session_id: str) -> dict[str, Any]:
    path = _session_path(root, session_id)
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema") != SCHEMA:
        raise ValueError("invalid grill session")
    return value


def start_grill(
    root: Path, session_id: str, source: Path | None = None
) -> dict[str, Any]:
    """Create or idempotently reopen a source-bound, human-owned grill session."""
    workspace = Path(root).resolve()
    if source is not None:
        source_path = source if source.is_absolute() else workspace / source
        source_path = source_path.resolve()
        source_path.relative_to(workspace)
        raw = source_path.read_bytes()
        if len(raw) > 65_536:
            raise ValueError("source exceeds 65536 bytes")
        source_meta = {
            "path": source_path.relative_to(workspace).as_posix(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }
    else:
        source_meta = None
    questions = _questions()
    core = {
        "schema": SCHEMA,
        "session_id": session_id,
        "status": "questioning",
        "source": source_meta,
        "questions": questions,
        "answers": {},
        "facts": [],
        "decisions": [],
        "confirmed_by": None,
    }
    path = _session_path(workspace, session_id)
    if path.exists():
        existing = _read(workspace, session_id)
        if existing.get("session_sha256") == _sha(core):
            return {
                **existing,
                "path": path.relative_to(workspace).as_posix(),
                "idempotent": True,
            }
        raise ValueError(
            "session already exists with different source; choose a new session_id"
        )
    session = {
        **core,
        "session_sha256": _sha(core),
        "created_at": _now(),
        "updated_at": _now(),
        "authority": {"execute": False, "approve": False, "publish": False},
    }
    _write(path, session)
    return {
        **session,
        "path": path.relative_to(workspace).as_posix(),
        "next": questions[0],
        "idempotent": False,
    }


def next_question(root: Path, session_id: str) -> dict[str, Any]:
    """Return the next required question or the explicit confirmation frontier."""
    session = _read(root, session_id)
    answers = session.get("answers", {})
    for question in session.get("questions", []):
        # Optional prompts are useful during a live grill but never hold the
        # deterministic confirmation gate open. Required intent, scope,
        # acceptance, forbidden, and negative-case answers are the contract.
        if question["id"] not in answers and question.get("required", False):
            return {
                "schema": "factory.grill-next.v1",
                "session_id": session_id,
                "status": "QUESTION_REQUIRED",
                "question": question,
                "answered": len(answers),
                "total": len(session["questions"]),
                "claim_boundary": "One question only; no implementation or approval authority.",
            }
    if session.get("status") != "confirmed":
        return {
            "schema": "factory.grill-next.v1",
            "session_id": session_id,
            "status": "CONFIRMATION_REQUIRED",
            "question": None,
            "answered": len(answers),
            "total": len(session["questions"]),
            "claim_boundary": "Shared understanding is complete but still requires named human confirmation.",
        }
    return {
        "schema": "factory.grill-next.v1",
        "session_id": session_id,
        "status": "COMPLETE",
        "question": None,
        "answered": len(answers),
        "total": len(session["questions"]),
        "claim_boundary": "Confirmed intent worksheet only; no execution or release authority.",
    }


def answer_question(
    root: Path, session_id: str, question_id: str, answer: str, *, answered_by: str
) -> dict[str, Any]:
    """Record one immutable human answer and return the next bounded frontier."""
    session = _read(root, session_id)
    if not isinstance(answer, str) or not 2 <= len(answer.strip()) <= 2_000:
        raise ValueError("answer must contain 2-2000 characters")
    if not isinstance(answered_by, str) or not answered_by.strip():
        raise ValueError("answered_by is required")
    question = next(
        (item for item in session["questions"] if item["id"] == question_id), None
    )
    if question is None:
        raise ValueError("unknown question_id")
    if question_id in session["answers"]:
        raise ValueError("question already answered; use a new session to change it")
    session["answers"][question_id] = {
        "answer": answer.strip(),
        "answered_by": answered_by.strip(),
        "answered_at": _now(),
        "kind": question["kind"],
    }
    bucket = "facts" if question["kind"] == "fact" else "decisions"
    session[bucket].append({"id": question_id, "answer": answer.strip()})
    session["updated_at"] = _now()
    _write(_session_path(root, session_id), session)
    return {**session, "next": next_question(root, session_id)}


def confirm_grill(root: Path, session_id: str, *, approved_by: str) -> dict[str, Any]:
    """Seal a fully answered grill with a named human confirmation digest."""
    session = _read(root, session_id)
    missing = [
        item["id"]
        for item in session["questions"]
        if item.get("required") and item["id"] not in session["answers"]
    ]
    if missing:
        raise ValueError(f"required questions unanswered: {', '.join(missing)}")
    if not isinstance(approved_by, str) or not approved_by.strip():
        raise ValueError("approved_by is required")
    session["status"] = "confirmed"
    session["confirmed_by"] = approved_by.strip()
    session["confirmed_at"] = _now()
    session["updated_at"] = session["confirmed_at"]
    session["confirmation_sha256"] = _sha(
        {
            key: value
            for key, value in session.items()
            if key not in {"confirmation_sha256", "updated_at"}
        }
    )
    _write(_session_path(root, session_id), session)
    return {**session, "next": next_question(root, session_id)}
