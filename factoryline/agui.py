"""Deterministic AGUI-style review events for Code Factory.

This module is a provider-neutral presentation adapter.  It does not claim to
implement the complete external AGUI transport or an open-ended generative UI.
It converts existing local, read-only proof projections and MCP2 MRT payloads
into a small controlled/declarative event vocabulary that an IDE or dashboard
can render with its own component catalog.
"""

from __future__ import annotations

from . import canonical_json_bytes as _canonical

from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from hmac import compare_digest
from importlib import import_module
import json
import os
from pathlib import Path
import re
from secrets import token_urlsafe
import subprocess
from typing import Any, Iterable
from . import canonical_or_bytes_sha as _sha
from . import CodedError
from .security_sensors.core import EXT_LANG, _scan_text
from .security_sensors.fast_checks import check_staged_text
from .the_janitor_core import _scan_lines_for_leads


SCHEMA = "factory.agui.events.v1"
MAX_EVENTS = 32
MAX_PAYLOAD_BYTES = 32_768
EVENT_TYPES = frozenset(
    {"RUN_STARTED", "STATE_SNAPSHOT", "REVIEW_CARD", "INTERRUPT", "RUN_FINISHED"}
)
_FORBIDDEN_KEYS = frozenset(
    {
        "credential",
        "credentials",
        "secret",
        "password",
        "pat",
        "token",
        "raw_prompt",
        "transcript",
    }
)
_RUN_ID = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,95}$")


class AguiError(CodedError):
    """Fail-closed error at the controlled AGUI event boundary."""


def _run_id(value: object) -> str:
    if not isinstance(value, str) or not _RUN_ID.fullmatch(value):
        raise AguiError(
            "E_AGUI_RUN_ID",
            "run_id must be lowercase and contain at most 96 safe characters",
        )
    return value


def _safe_object(value: dict[str, Any], depth: int) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, item in value.items():
        if not isinstance(key, str) or key.lower() in _FORBIDDEN_KEYS:
            raise AguiError(
                "E_AGUI_SENSITIVE",
                "event payload contains a forbidden sensitive field",
            )
        result[key] = _safe_value(item, depth=depth + 1)
    return result


def _safe_array(value: list[Any], depth: int) -> list[Any]:
    if len(value) > 64:
        raise AguiError("E_AGUI_BOUNDS", "event arrays may contain at most 64 items")
    return [_safe_value(item, depth=depth + 1) for item in value]


def _safe_value(value: Any, *, depth: int = 0) -> Any:
    """Copy only bounded JSON values and reject sensitive field names."""
    if depth > 5:
        raise AguiError("E_AGUI_DEPTH", "event payload nesting is too deep")
    if isinstance(value, dict):
        return _safe_object(value, depth)
    if isinstance(value, list):
        return _safe_array(value, depth)
    if isinstance(value, (str, int, float, bool)) or value is None:
        if isinstance(value, str) and len(value) > 4096:
            raise AguiError(
                "E_AGUI_BOUNDS", "event strings may contain at most 4096 characters"
            )
        return value
    raise AguiError("E_AGUI_PAYLOAD", "event payload must be JSON-compatible")


def _event(
    run_id: str, sequence: int, event_type: str, payload: dict[str, Any]
) -> dict[str, Any]:
    safe_payload = _safe_value(payload)
    core = {
        "schema": SCHEMA,
        "runId": run_id,
        "sequence": sequence,
        "type": event_type,
        "payload": safe_payload,
    }
    return {
        **core,
        "eventId": "agui:" + _sha(core)[:32],
        "payloadSha256": _sha(safe_payload),
    }


def _projection_payload(status: dict[str, Any]) -> dict[str, Any]:
    """Keep the card small while preserving the source-to-next-action path."""
    allowed = (
        "state",
        "marker",
        "receipt_path",
        "receipt_sha256",
        "stale_paths",
        "next_actions",
        "claim_boundary",
    )
    result = {key: status[key] for key in allowed if key in status}
    result["authority"] = status.get("authority", "none")
    return result


def build_review_events(
    status: dict[str, Any],
    *,
    run_id: str = "local-review",
    surface: str = "mission_control",
) -> list[dict[str, Any]]:
    """Build controlled/declarative review events from a local status projection."""
    rid = _run_id(run_id)
    if not isinstance(status, dict):
        raise AguiError("E_AGUI_STATUS", "status projection must be an object")
    if not isinstance(surface, str) or not surface.strip() or len(surface) > 64:
        raise AguiError("E_AGUI_SURFACE", "surface must be a bounded non-empty string")
    projection = _projection_payload(status)
    state = str(status.get("state", "UNKNOWN"))
    events = [
        _event(
            rid,
            0,
            "RUN_STARTED",
            {
                "surface": surface,
                "mode": "controlled_review",
                "authority": {"execution": False, "approval": False, "release": False},
            },
        ),
        _event(rid, 1, "STATE_SNAPSHOT", projection),
        _event(
            rid,
            2,
            "REVIEW_CARD",
            {
                "title": "Code Factory review",
                "state": state,
                "actionSummary": "Show the current evidence, blockers, and one next safe action.",
                "component": "ReviewCard",
                "humanDecisionRequired": state in {"BLOCKED", "READY"},
            },
        ),
        _event(
            rid,
            3,
            "RUN_FINISHED",
            {
                "state": state,
                "authority": {"execution": False, "approval": False, "release": False},
            },
        ),
    ]
    return validate_agui_events(events)


def build_release_interrupt_event(
    envelope: dict[str, Any], *, run_id: str = "release-gate"
) -> dict[str, Any]:
    """Map an MCP2 ``input_required`` payload to a human-owned AGUI interrupt."""
    rid = _run_id(run_id)
    if not isinstance(envelope, dict) or envelope.get("type") != "input_required":
        raise AguiError(
            "E_AGUI_INTERRUPT", "an MCP2 input_required envelope is required"
        )
    context = envelope.get("context")
    schema = envelope.get("inputSchema")
    if not isinstance(context, dict) or not isinstance(schema, dict):
        raise AguiError(
            "E_AGUI_INTERRUPT", "input_required must include context and inputSchema"
        )
    payload = {
        "toolCallId": envelope.get("toolCallId"),
        "message": envelope.get("prompt", "Human review is required."),
        "inputSchema": schema,
        "proofCardHash": context.get("proofCardHash"),
        "failedLanes": context.get("failedLanes", []),
        "proofDebt": context.get("proofDebt", []),
        "nextFactDerivedAction": context.get("nextFactDerivedAction"),
        "humanOwned": True,
        "authority": {"execution": False, "approval": False, "release": False},
    }
    event = _event(rid, 1, "INTERRUPT", payload)
    finish = _event(
        rid,
        2,
        "RUN_FINISHED",
        {
            "state": "WAITING_FOR_HUMAN",
            "authority": {"execution": False, "approval": False, "release": False},
        },
    )
    return validate_agui_events(
        [
            _event(
                rid,
                0,
                "RUN_STARTED",
                {"surface": "release_gate", "mode": "controlled_review"},
            ),
            event,
            finish,
        ]
    )[1]


def build_release_completed_event(
    envelope: dict[str, Any], *, run_id: str = "release-gate"
) -> dict[str, Any]:
    """Map an MCP2 ``completed`` payload to a bounded review event."""
    rid = _run_id(run_id)
    if not isinstance(envelope, dict) or envelope.get("type") != "completed":
        raise AguiError("E_AGUI_COMPLETED", "an MCP2 completed envelope is required")
    payload = {
        "toolCallId": envelope.get("toolCallId"),
        "status": envelope.get("status"),
        "receiptHash": envelope.get("receiptHash"),
        "summary": envelope.get("summary", ""),
        "humanOwned": True,
        "authority": {"execution": False, "approval": False, "release": False},
    }
    return _event(rid, 0, "RUN_FINISHED", payload)


def _validate_event(index: int, row: dict[str, Any]) -> None:
    """Check one event's schema, sequence, content binding, and size."""
    if not isinstance(row, dict) or row.get("schema") != SCHEMA:
        raise AguiError(
            "E_AGUI_SCHEMA", "every event must use the Code Factory AGUI schema"
        )
    if row.get("sequence") != index or row.get("type") not in EVENT_TYPES:
        raise AguiError(
            "E_AGUI_SEQUENCE",
            "event sequences must be contiguous and use known types",
        )
    rid = _run_id(row.get("runId"))
    payload = row.get("payload")
    if not isinstance(payload, dict) or row.get("payloadSha256") != _sha(payload):
        raise AguiError("E_AGUI_HASH", "payload hash does not match the event payload")
    core = {
        "schema": SCHEMA,
        "runId": rid,
        "sequence": index,
        "type": row["type"],
        "payload": payload,
    }
    if row.get("eventId") != "agui:" + _sha(core)[:32]:
        raise AguiError("E_AGUI_HASH", "event id does not match the event contents")
    if len(_canonical(row)) > MAX_PAYLOAD_BYTES:
        raise AguiError("E_AGUI_BOUNDS", "event exceeds the maximum encoded size")


def validate_agui_events(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate ordering, hashes, bounds, and the no-authority boundary."""
    rows = list(events)
    if not 1 <= len(rows) <= MAX_EVENTS:
        raise AguiError(
            "E_AGUI_BOUNDS", f"event stream must contain 1-{MAX_EVENTS} events"
        )
    for index, row in enumerate(rows):
        _validate_event(index, row)
    if rows[0]["type"] != "RUN_STARTED" or rows[-1]["type"] != "RUN_FINISHED":
        raise AguiError(
            "E_AGUI_SEQUENCE",
            "event stream must start with RUN_STARTED and end with RUN_FINISHED",
        )
    if (
        sum(row["type"] == "RUN_STARTED" for row in rows) != 1
        or sum(row["type"] == "RUN_FINISHED" for row in rows) != 1
    ):
        raise AguiError(
            "E_AGUI_SEQUENCE", "event stream must contain exactly one start and finish"
        )
    return rows


# Antigravity: audit each agent edit, report it once, and feed the Live pane.
ANTIGRAVITY_APP_URI = "ui://code-factory/live.html"
ANTIGRAVITY_APP_MIME = "text/html;profile=mcp-app"
ANTIGRAVITY_INSTRUCTIONS = (
    " In Antigravity, Code Factory audits every file the agent edits and reports "
    "new findings back into the conversation. Call factory.audit_file on the "
    "files you changed before calling work done; open factory.live_panel to show "
    "the Code Factory pane."
)
_AGY_STORE = Path(".factory/agy-findings.json")
_AGY_PLUGIN = Path(".agents/plugins/code-factory/plugin.json")
_AGY_STORE_SCHEMA = "factory.agy.findings.v1"
_AGY_MAX_CONVERSATIONS = 20
_AGY_MAX_FILE_BYTES = 1_048_576
_AGY_MAX_STOP_FILES = 25
_AGY_MAX_LINES = 8
_AGY_EDIT_KEYS = ("Path", "TargetFile", "AbsolutePath", "FilePath", "file_path")
_AGY_PATHS_SCHEMA = {
    "type": "object",
    "properties": {
        "paths": {
            "type": "array",
            "items": {"type": "string", "minLength": 1, "maxLength": 1024},
            "minItems": 1,
            "maxItems": _AGY_MAX_STOP_FILES,
        }
    },
    "required": ["paths"],
    "additionalProperties": False,
}


def _agy_tool(name: str, title: str, description: str, **options) -> dict[str, object]:
    app_only = options.get("app_only", False)
    ui: dict[str, object] = {"resourceUri": ANTIGRAVITY_APP_URI}
    meta: dict[str, object] = {"ui": {"visibility": ["app"]} if app_only else ui}
    if options.get("entrypoints"):
        meta["com.google.antigravity/ui"] = {
            "entrypoints": [
                {"type": kind, "title": "Code Factory"}
                for kind in ("aux_pane", "global")
            ]
        }
    writes = options.get("writes", False)
    tool: dict[str, object] = {
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": options.get("schema")
        or {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {
            "readOnlyHint": not writes,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    }
    return tool | ({"_meta": meta} if options.get("ui", True) else {})


def antigravity_tools() -> list[dict[str, object]]:
    """Tools added only by the antigravity MCP profile."""
    token = {
        "type": "object",
        "properties": {"panel_token": {"type": "string", "maxLength": 128}},
        "required": ["panel_token"],
        "additionalProperties": False,
    }
    return [
        _agy_tool(
            "factory.live_panel",
            "Code Factory",
            "Open the Code Factory pane: findings in files the agent edited, which are new since the last commit, and the next step. Read-only.",
            entrypoints=True,
        ),
        _agy_tool(
            "factory.audit_file",
            "Audit files with Code Factory",
            "Check workspace files now (syntax, security patterns, credential leads) and mark each finding new or already in the last commit. Read-only.",
            schema=_AGY_PATHS_SCHEMA,
            ui=False,
        ),
        _agy_tool(
            "factory.app_refresh",
            "Refresh the pane",
            "Re-audit the files shown in the Code Factory pane. For the pane only.",
            schema=token,
            app_only=True,
        ),
        _agy_tool(
            "factory.app_optimize_cpu",
            "Optimize CPU",
            "Apply the Windows CPU plan after the user clicks the pane's button. For the pane only.",
            schema=token,
            app_only=True,
            writes=True,
        ),
    ]


def _agy_relative(root: Path, raw: object) -> str | None:
    if not isinstance(raw, str) or not raw.strip() or "\0" in raw:
        return None
    try:
        resolved = (root / raw).resolve()
        relative = resolved.relative_to(root)
    except (OSError, ValueError):
        return None
    if not relative.parts or relative.parts[0] in {".git", ".factory"}:
        return None
    return relative.as_posix()


def _agy_head_text(root: Path, relative: str) -> str | None:
    try:
        completed = subprocess.run(
            ["git", "show", f"HEAD:./{relative}"],
            cwd=root,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout.decode("utf-8-sig", errors="replace")


def _agy_row(lane, rule, severity, line, message, evidence) -> dict[str, object]:
    digest = sha256(f"{lane}\0{rule}\0{evidence.strip()}".encode()).hexdigest()
    return {
        "lane": lane,
        "rule": rule,
        "severity": severity,
        "line": line,
        "message": message,
        "fingerprint": digest[:20],
        "new": True,
    }


def _agy_text_findings(relative: str, text: str) -> list[dict[str, object]]:
    """Run the content lanes that can be compared across revisions."""
    lang = EXT_LANG.get(Path(relative).suffix.lower())
    rows = [
        _agy_row(
            "security_sensor",
            found.rule_id,
            found.level,
            found.line,
            f"{found.message} ({found.cwe})",
            found.snippet,
        )
        for found in (_scan_text(text, lang, relative) if lang else ())
    ]
    lines = text.splitlines()
    for lead in _scan_lines_for_leads(text, relative, True):
        rows.append(
            _agy_row(
                "secret_lead",
                str(lead["kind"]),
                "error",
                lead["line"],
                "Looks like a credential. Move it to an environment variable or secret store.",
                lines[lead["line"] - 1],
            )
        )
    return rows


def _agy_syntax_findings(root: Path, relative: str) -> list[dict[str, object]]:
    return [
        _agy_row(
            "syntax",
            f"{problem['category']}_syntax",
            "error",
            problem["line"],
            str(problem["message"]).replace(" Restage the correction.", ""),
            f"{relative}:{problem['line']}",
        )
        for problem in check_staged_text(root, [relative], 1)["findings"]
    ]


def antigravity_audit(root: Path, raw_path: object) -> dict[str, object]:
    """Audit one workspace file and mark findings the last commit already had."""
    relative = _agy_relative(root, raw_path)
    if relative is None:
        return {"path": str(raw_path), "state": "outside_workspace", "findings": []}
    target = root / relative
    if not target.is_file():
        return {"path": relative, "state": "missing", "findings": []}
    if target.stat().st_size > _AGY_MAX_FILE_BYTES:
        return {"path": relative, "state": "skipped_large", "findings": []}
    raw = target.read_bytes()
    if b"\0" in raw:
        return {"path": relative, "state": "skipped_binary", "findings": []}
    findings = _agy_text_findings(relative, raw.decode("utf-8-sig", errors="replace"))
    head = _agy_head_text(root, relative)
    known = Counter(
        row["fingerprint"] for row in _agy_text_findings(relative, head or "")
    )
    for row in findings:
        row["new"] = known[row["fingerprint"]] < 1
        known[row["fingerprint"]] -= 1
    findings += _agy_syntax_findings(root, relative)
    findings.sort(key=lambda row: (not row["new"], int(row["line"] or 0)))
    return {
        "path": relative,
        "state": "audited",
        "source_sha256": sha256(raw).hexdigest(),
        "baseline": "HEAD" if head is not None else "untracked",
        "findings": findings,
    }


def _agy_blocking(row: dict[str, object]) -> bool:
    return bool(row.get("new")) and row.get("severity") == "error"


def _agy_load(root: Path) -> dict[str, Any]:
    empty = {"schema": _AGY_STORE_SCHEMA, "conversations": {}}
    try:
        data = json.loads((root / _AGY_STORE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return empty
    valid = isinstance(data, dict) and isinstance(data.get("conversations"), dict)
    return data if valid and data.get("schema") == _AGY_STORE_SCHEMA else empty


def _agy_save(root: Path, data: dict[str, Any], conversation: dict[str, Any]) -> None:
    conversation["updated"] = datetime.now(timezone.utc).isoformat()
    conversation["pending"] = bool(_agy_fresh(conversation))
    rows = data["conversations"]
    newest = sorted(rows, key=lambda key: rows[key].get("updated", ""), reverse=True)
    kept = {key: rows[key] for key in newest[:_AGY_MAX_CONVERSATIONS]}
    path = root / _AGY_STORE
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(
        json.dumps({**data, "conversations": kept}, sort_keys=True), encoding="utf-8"
    )
    os.replace(temporary, path)


def _agy_root(payload: dict[str, Any], hint: str | None = None) -> Path | None:
    """Pick the Code Factory workspace that owns the hint, else the first one."""
    roots = [
        Path(item).resolve()
        for item in payload.get("workspacePaths") or []
        if isinstance(item, str) and item
    ]
    enabled = [
        item
        for item in roots
        if (item / ".factory").is_dir() or (item / _AGY_PLUGIN).is_file()
    ]
    if hint is None or not Path(hint).is_absolute():
        return enabled[0] if enabled else None
    target = Path(hint).resolve()
    owners = [item for item in enabled if target.is_relative_to(item)]
    return max(owners, key=lambda item: len(item.parts), default=None)


def _agy_conversation(data: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    key = str(payload.get("conversationId") or "unknown")[:80]
    blank = {"files": {}, "delivered": [], "gated": [], "turn": []}
    data["conversations"][key] = blank | data["conversations"].get(key, {})
    return data["conversations"][key]


def _agy_keys(path: str, rows: list[dict[str, object]]) -> set[str]:
    return {f"{path}#{row['fingerprint']}" for row in rows}


def _agy_fresh(conversation: dict[str, Any]) -> list[tuple[str, dict[str, object]]]:
    """New findings this conversation has not been told about yet."""
    delivered = set(conversation["delivered"])
    return [
        (path, row)
        for path, entry in sorted(conversation["files"].items())
        for row in entry["findings"]
        if row["new"] and not _agy_keys(path, [row]) <= delivered
    ]


def _agy_record(conversation: dict[str, Any], report: dict[str, Any]) -> None:
    """Store one audit. A fixed finding is forgotten, so its return is reported."""
    path = report["path"]
    conversation["files"][path] = {
        key: report.get(key) for key in ("state", "baseline", "findings")
    }
    current = _agy_keys(path, report["findings"])
    for ledger in ("delivered", "gated"):
        conversation[ledger] = [
            key
            for key in conversation[ledger]
            if key.rpartition("#")[0] != path or key in current
        ]


def _agy_line(path: str, row: dict[str, object]) -> str:
    shown = " ".join(path.split())
    return f"- {shown}:{row['line']} [{row['lane']}/{row['rule']}] {row['message']}"


def _agy_post_tool_use(payload: dict[str, Any]) -> dict[str, object]:
    call = payload.get("toolCall")
    args = call.get("args") if isinstance(call, dict) else None
    if payload.get("error") or not isinstance(args, dict):
        return {}
    raw = next((args[k] for k in _AGY_EDIT_KEYS if isinstance(args.get(k), str)), None)
    root = _agy_root(payload, raw) if raw else None
    if root is None:
        return {}
    report = antigravity_audit(root, raw)
    if report["state"] not in {"audited", "missing"}:
        return {}
    data = _agy_load(root)
    conversation = _agy_conversation(data, payload)
    _agy_record(conversation, report)
    conversation["turn"] = sorted({*conversation["turn"], report["path"]})
    _agy_save(root, data, conversation)
    return {}


def _agy_pre_invocation(payload: dict[str, Any]) -> dict[str, object]:
    root = _agy_root(payload)
    if root is None:
        return {}
    data = _agy_load(root)
    conversation = _agy_conversation(data, payload)
    fresh = _agy_fresh(conversation)
    if not fresh:
        return {}
    told = {key for path, row in fresh for key in _agy_keys(path, [row])}
    conversation["delivered"] = sorted({*conversation["delivered"], *told})
    _agy_save(root, data, conversation)
    lines = [_agy_line(path, row) for path, row in fresh[:_AGY_MAX_LINES]]
    if len(fresh) > _AGY_MAX_LINES:
        lines.append(f"- and {len(fresh) - _AGY_MAX_LINES} more in factory.live_panel")
    blocking = sum(_agy_blocking(row) for _path, row in fresh)
    listing = "\n".join(lines)
    message = {
        "systemMessage": f"Code Factory found {len(fresh)} new finding(s) in files you "
        f"edited ({blocking} blocking). Fix them, or explain why they are safe, before "
        f"calling the work done:\n{listing}",
        "metadata": {
            "user_markdown": f"**Code Factory** · {len(fresh)} new finding(s), "
            f"{blocking} blocking\n\n{listing}"
        },
    }
    return {"injectSteps": [{"systemMessage": message}]}


def _agy_gate_applies(payload: dict[str, Any]) -> bool:
    if os.environ.get("FACTORY_AGY_GATE", "").strip().lower() == "off":
        return False
    finished = payload.get("terminationReason") in (None, "", "NO_TOOL_CALL")
    return finished and not payload.get("continuationActive")


def _agy_stop(payload: dict[str, Any]) -> dict[str, object]:
    """Ask once per new blocking finding. The agent may fix it or explain it."""
    allow: dict[str, object] = {"decision": "allow"}
    root = _agy_root(payload) if _agy_gate_applies(payload) else None
    if root is None:
        return allow
    data = _agy_load(root)
    conversation = _agy_conversation(data, payload)
    if not conversation["turn"]:
        return allow
    blockers: dict[str, str] = {}
    for path in conversation["turn"][:_AGY_MAX_STOP_FILES]:
        report = antigravity_audit(root, path)
        _agy_record(conversation, report)
        for row in filter(_agy_blocking, report["findings"]):
            blockers[f"{path}#{row['fingerprint']}"] = _agy_line(path, row)
    unseen = [key for key in blockers if key not in conversation["gated"]]
    conversation["turn"] = conversation["turn"][_AGY_MAX_STOP_FILES:]
    conversation["gated"] = sorted({*conversation["gated"], *unseen})
    conversation["delivered"] = sorted({*conversation["delivered"], *unseen})
    _agy_save(root, data, conversation)
    if not unseen:
        return allow
    listing = "\n".join(blockers[key] for key in unseen[:_AGY_MAX_LINES])
    return {
        "decision": "continue",
        "reason": f"Code Factory found {len(unseen)} blocking finding(s) in files you "
        "edited that are not in the last commit. Fix them, or tell the user why each "
        f"is a false positive, then finish:\n{listing}",
    }


_AGY_HOOKS = {
    "post-tool-use": _agy_post_tool_use,
    "pre-invocation": _agy_pre_invocation,
    "stop": _agy_stop,
}


def antigravity_hook(event: str, payload: object) -> dict[str, object]:
    """Answer one Antigravity lifecycle hook. Callers must fail open on error."""
    if event not in _AGY_HOOKS:
        raise AguiError("AGY_HOOK_EVENT_REJECTED", "unknown Antigravity hook event")
    return _AGY_HOOKS[event](payload if isinstance(payload, dict) else {})


def run_antigravity_hook(event: str, stdin, stdout, stderr) -> int:
    """Hook process entry point: log any failure and give a neutral answer."""
    try:
        answer = antigravity_hook(event, json.loads(stdin.read() or b"{}"))
    except Exception as exc:  # noqa: BLE001 - a broken hook must never stop the agent
        print(f"Code Factory {event} hook skipped: {exc!r}", file=stderr)
        answer = {"decision": "allow"} if event == "stop" else {}
    print(json.dumps(answer), file=stdout)
    return 0


def antigravity_panel(root: Path, *, refresh: bool = False) -> dict[str, object]:
    """Describe the newest audited conversation for the pane."""
    data = _agy_load(root)
    rows = data["conversations"]
    newest = max(rows, key=lambda key: rows[key].get("updated", ""), default=None)
    conversation = _agy_conversation(
        {"conversations": dict(rows)}, {"conversationId": newest}
    )
    if refresh and newest:
        for path in sorted(conversation["files"])[:_AGY_MAX_STOP_FILES]:
            _agy_record(conversation, antigravity_audit(root, path))
        data["conversations"][newest] = conversation
        _agy_save(root, data, conversation)
    files = [
        {"path": path, "uri": (root / path).as_uri(), **entry}
        for path, entry in sorted(conversation["files"].items())
    ]
    found = [row for entry in files for row in entry["findings"]]
    return {
        "schema": "factory.agy.panel.v1",
        "workspace": root.name,
        "updated": conversation.get("updated"),
        "files": files,
        "totals": {
            "files": len(files),
            "findings": len(found),
            "new": sum(bool(row["new"]) for row in found),
            "blocking": sum(map(_agy_blocking, found)),
        },
    }


def _agy_cpu(root: Path, *, apply: bool = False) -> dict[str, object]:
    module = import_module(".policy_compiler", __package__)
    return module.cpu_panel_state(root, apply=apply)


def _agy_panel_result(root: Path, *, refresh: bool = False) -> dict[str, object]:
    state = {**antigravity_panel(root, refresh=refresh), "cpu": _agy_cpu(root)}
    totals = state["totals"]
    text = (
        f"Code Factory audited {totals['files']} edited file(s): {totals['new']} new "
        f"finding(s), {totals['blocking']} blocking."
        if totals["files"]
        else "Code Factory pane open. No agent edits audited in this workspace yet."
    )
    return {"content": [{"type": "text", "text": text}], "structuredContent": state}


def _agy_audit_result(root: Path, arguments: dict[str, Any]) -> dict[str, object]:
    paths = arguments.get("paths")
    if (
        set(arguments) != {"paths"}
        or not isinstance(paths, list)
        or not 0 < len(paths) <= _AGY_MAX_STOP_FILES
        or not all(isinstance(item, str) and 0 < len(item) <= 1024 for item in paths)
    ):
        raise AguiError(
            "AGY_AUDIT_PATHS_REJECTED",
            f"factory.audit_file requires 1-{_AGY_MAX_STOP_FILES} workspace paths",
        )
    reports = [antigravity_audit(root, item) for item in paths]
    payload = {
        "marker": "AGY_AUDIT_READ_ONLY",
        "reports": reports,
        "blocking": sum(_agy_blocking(r) for rep in reports for r in rep["findings"]),
        "scope": "Syntax, line-pattern security rules and credential leads only. No findings is not proof the change is correct.",
    }
    return {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
        "structuredContent": payload,
    }


# Only the pane's own HTML carries this value, so a model cannot call app tools.
_AGY_PANEL_TOKEN = token_urlsafe(32)


def antigravity_tool_call(
    root: Path, name: str, arguments: object
) -> dict[str, object]:
    """Run one tool of the antigravity profile."""
    if not isinstance(arguments, dict):
        raise AguiError("AGY_ARGUMENTS_REJECTED", "arguments must be an object")
    if name == "factory.audit_file":
        return _agy_audit_result(root, arguments)
    if name == "factory.live_panel":
        if arguments:
            raise AguiError("AGY_ARGUMENTS_REJECTED", f"{name} takes no arguments")
        return _agy_panel_result(root)
    token = arguments.get("panel_token")
    if set(arguments) != {"panel_token"} or not (
        isinstance(token, str)
        and compare_digest(token.encode(), _AGY_PANEL_TOKEN.encode())
    ):
        raise AguiError("AGY_APP_ONLY", f"{name} can only be used by the pane")
    if name == "factory.app_refresh":
        return _agy_panel_result(root, refresh=True)
    cpu = _agy_cpu(root, apply=True)
    return {
        "content": [{"type": "text", "text": str(cpu["summary"])}],
        "structuredContent": {"cpu": cpu},
    }


def antigravity_app_resource() -> dict[str, object]:
    """Return the pane HTML with this server's private pane token."""
    html = Path(__file__).with_name("antigravity_live.html").read_text(encoding="utf-8")
    return {
        "uri": ANTIGRAVITY_APP_URI,
        "mimeType": ANTIGRAVITY_APP_MIME,
        "text": html.replace("__CF_PANEL_TOKEN__", _AGY_PANEL_TOKEN),
        "_meta": {"ui": {"prefersBorder": False}},
    }


def antigravity_note(root: Path, home: Path | None = None) -> str | None:
    """One doctor line when Antigravity is installed without the plugin."""
    config = (home or Path.home()) / ".gemini"
    if not (config / "antigravity").is_dir():
        return None
    plugin = _AGY_PLUGIN.parent.name
    shared = config / "config/plugins" / plugin / "plugin.json"
    if (root / _AGY_PLUGIN).is_file() or shared.is_file():
        return None
    return (
        "Antigravity found without the Code Factory plugin. Run factory mcp install "
        '--client antigravity --confirmation "INSTALL Antigravity MCP"'
    )
