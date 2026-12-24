"""Deterministic AGUI-style review events for Code Factory.

This module is a provider-neutral presentation adapter.  It does not claim to
implement the complete external AGUI transport or an open-ended generative UI.
It converts existing local, read-only proof projections and MCP2 MRT payloads
into a small controlled/declarative event vocabulary that an IDE or dashboard
can render with its own component catalog.
"""

from __future__ import annotations

from . import canonical_json_bytes as _canonical

import ast
from collections import Counter, OrderedDict
from contextlib import contextmanager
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
from tempfile import TemporaryDirectory, mkstemp
from threading import RLock
import time
from typing import Any, Iterable
import warnings
from . import canonical_or_bytes_sha as _sha
from . import CodedError
from .security_sensors.core import EXT_LANG, _scan_text
from .security_sensors.fast_checks import check_staged_text
from .the_janitor_core import _scan_lines_for_leads

try:
    import msvcrt
except ImportError:
    msvcrt = None
    import fcntl


SCHEMA = "factory.agui.events.v1"
MAX_EVENTS = 32
MAX_PAYLOAD_BYTES = 32_768
EVENT_TYPES = frozenset(
    {"RUN_STARTED", "STATE_SNAPSHOT", "REVIEW_CARD", "INTERRUPT", "RUN_FINISHED"}
)
_FORBIDDEN_KEYS = frozenset(
    {"credential", "credentials", "secret", "password", "pat", "token", "raw_prompt", "transcript"}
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
    finish = _event(rid, 2, "RUN_FINISHED", {"state": "WAITING_FOR_HUMAN", "authority": {"execution": False, "approval": False, "release": False}})
    start = _event(rid, 0, "RUN_STARTED", {"surface": "release_gate", "mode": "controlled_review"})
    return validate_agui_events([start, event, finish])[1]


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
_AGY_STORE = Path(".factory/agy-findings.json")
_AGY_PLUGIN = Path(".agents/plugins/code-factory/plugin.json")
_AGY_STORE_SCHEMA = "factory.agy.findings.v1"
_AGY_MAX_CONVERSATIONS = 20
_AGY_MAX_FILE_BYTES = 1_048_576
_AGY_MAX_STOP_FILES = 25
_AGY_MAX_LINES = 8
_AGY_MAX_ROWS = 25
_AGY_MAX_PANEL_FILES = 100
_AGY_LOCK_SECONDS = 5.0
_AGY_STOP_SECONDS = 12.0  # the plugin gives the Stop hook 20 seconds
_AGY_JSONC = re.compile(
    r"(?:^|/)(?:[tj]sconfig[^/]*\.json|\.(?:vscode|devcontainer)/[^/]+\.json)$"
)
_AGY_EDIT_KEYS = ("Path", "TargetFile", "AbsolutePath", "FilePath", "file_path")


def _agy_remote(raw: str, root: Path) -> bool:
    """True for a network path. Resolving one would contact that host."""
    path, home = (str(item).replace("/", "\\").lower() for item in (raw, root))
    return path.startswith(("\\\\", "\\??")) and not path.startswith(home + "\\")


def _agy_relative(root: Path, raw: object) -> str | None:
    if not isinstance(raw, str) or not raw.strip() or "\0" in raw:
        return None
    if _agy_remote(raw, root):
        return None
    try:
        resolved = (root / raw).resolve()
        relative = resolved.relative_to(root)
    except (OSError, ValueError):
        return None
    if not relative.parts or relative.parts[0] in {".git", ".factory"}:
        return None
    return relative.as_posix()


def _agy_head_bytes(root: Path, relative: str) -> bytes | None:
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
    return completed.stdout if completed.returncode == 0 else None


def _agy_row(lane, rule, severity, line, message, evidence) -> dict[str, object]:
    digest = sha256(f"{lane}\0{rule}\0{evidence.strip()}".encode()).hexdigest()
    return {
        "lane": lane, "rule": rule, "severity": severity, "line": line,
        "message": message, "fingerprint": digest[:20], "new": True,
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
            f"{found.message} (CWE-{str(found.cwe).removeprefix('CWE-')})",
            found.snippet,
        )
        for found in (_scan_text(text, lang, relative) if lang else ())
    ]
    lines = text.splitlines()
    for lead in _scan_lines_for_leads(text, relative, True):
        rows.append(_agy_row(
            "secret_lead", str(lead["kind"]), "error", lead["line"],
            "Looks like a credential. Move it to an environment variable or secret store.",
            lines[lead["line"] - 1],
        ))
    return rows


def _agy_python_problem(raw: bytes) -> tuple[int, str] | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast.parse(raw)
    except SyntaxError as exc:
        return exc.lineno or 1, f"Python cannot parse this file: {exc.msg}."
    except (ValueError, RecursionError, MemoryError):
        return 1, "Python cannot parse this file."
    return None


def _agy_syntax_findings(relative: str, raw: bytes) -> list[dict[str, object]]:
    """Check syntax in a private copy, so the last commit gets the same check."""
    with TemporaryDirectory(prefix="cf-agy-") as folder:
        copy = "file" + Path(relative).suffix
        (Path(folder) / copy).write_bytes(raw)
        problems = check_staged_text(Path(folder), [copy], 1)["findings"]
    if _AGY_JSONC.search(relative):
        problems = [item for item in problems if item["category"] != "json"]
    if not problems and relative.lower().endswith((".py", ".pyi")):
        if problem := _agy_python_problem(raw):
            line, message = problem
            problems = [{"category": "python", "line": line, "message": message}]
    return [
        _agy_row(
            "syntax", f"{p['category']}_syntax", "error", p["line"],
            str(p["message"]).replace(" Restage the correction.", ""), "",
        )
        for p in problems
    ]


def _agy_findings(relative: str, raw: bytes) -> list[dict[str, object]]:
    """All findings for one version. Repeats of a line get their own identity."""
    text = raw.decode("utf-8-sig", errors="replace")
    rows = _agy_text_findings(relative, text) + _agy_syntax_findings(relative, raw)
    seen: Counter[str] = Counter()
    for row in rows:
        base = str(row["fingerprint"])
        row["fingerprint"] = f"{base}.{seen[base]}"
        seen[base] += 1
    return rows


_ORIG_AGY_HEAD_BYTES = _agy_head_bytes
_AGY_AUDIT_CACHE_LIMIT = 256
_AGY_AUDIT_CACHE_LOCK = RLock()
_AGY_AUDIT_CACHE: OrderedDict[tuple[str, str, str | None], dict[str, object]] = OrderedDict()


def _agy_head_oid(root: Path) -> str | None:
    try:
        git = root / ".git"
        if git.is_file():
            line = git.read_text(encoding="utf-8").strip()
            git = (root / line[7:].strip()) if line.startswith("gitdir:") else None
        if not git or not git.is_dir():
            return None
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref:"):
            rel_ref = head[4:].strip()
            ref = git / rel_ref
            if not ref.is_file() and (git / "commondir").is_file():
                ref = git / (git / "commondir").read_text(encoding="utf-8").strip() / rel_ref
            head = ref.read_text(encoding="utf-8").strip() if ref.is_file() else ""
        return head if len(head) == 40 and not (set(head) - set("0123456789abcdef")) else None
    except OSError:
        return None


def _agy_clone_report(report: dict[str, object]) -> dict[str, object]:
    return {**report, "findings": [dict(row) for row in report["findings"]]}


def _agy_cache_get(key: tuple[str, str, str | None]) -> dict[str, object] | None:
    with _AGY_AUDIT_CACHE_LOCK:
        if (cached := _AGY_AUDIT_CACHE.get(key)) is not None:
            _AGY_AUDIT_CACHE.move_to_end(key)
            return _agy_clone_report(cached)
    return None


def antigravity_audit(root: Path, raw_path: object) -> dict[str, object]:
    """Audit one workspace file and mark findings the last commit already had."""
    relative = _agy_relative(root, raw_path)
    if relative is None:
        return {
            "path": str(raw_path), "state": "outside_workspace",
            "reason": f"This server checks the {root.name} workspace only.", "findings": [],
        }
    target = root / relative
    if not target.is_file():
        return {"path": relative, "state": "missing", "findings": []}
    if target.stat().st_size > _AGY_MAX_FILE_BYTES:
        return {"path": relative, "state": "skipped_large", "findings": []}
    raw = target.read_bytes()
    if b"\0" in raw:
        return {"path": relative, "state": "skipped_binary", "findings": []}
    source_sha = sha256(raw).hexdigest()
    head_oid = _agy_head_oid(root) if _agy_head_bytes is _ORIG_AGY_HEAD_BYTES else None
    if head_oid is not None:
        cache_key = (relative, source_sha, f"oid:{head_oid}")
        if (cached := _agy_cache_get(cache_key)) is not None:
            return cached
    head = _agy_head_bytes(root, relative)
    if head_oid is None:
        cache_key = (relative, source_sha, sha256(head).hexdigest() if head is not None else None)
        if (cached := _agy_cache_get(cache_key)) is not None:
            return cached
    findings = _agy_findings(relative, raw)
    known = {row["fingerprint"] for row in _agy_findings(relative, head or b"")}
    for row in findings:
        row["new"] = row["fingerprint"] not in known
    findings.sort(key=lambda row: (not row["new"], row["severity"] != "error"))
    report: dict[str, object] = {
        "path": relative, "state": "audited", "source_sha256": source_sha,
        "baseline": "HEAD" if head is not None else "untracked",
        "findings": findings[:_AGY_MAX_ROWS], "omitted": max(0, len(findings) - _AGY_MAX_ROWS),
    }
    with _AGY_AUDIT_CACHE_LOCK:
        _AGY_AUDIT_CACHE[cache_key] = report
        _AGY_AUDIT_CACHE.move_to_end(cache_key)
        if len(_AGY_AUDIT_CACHE) > _AGY_AUDIT_CACHE_LIMIT:
            _AGY_AUDIT_CACHE.popitem(last=False)
    return _agy_clone_report(report)


def _agy_blocking(row: dict[str, object]) -> bool:
    return bool(row.get("new")) and row.get("severity") == "error"


def _agy_try_lock(descriptor: int) -> bool:
    try:
        if msvcrt:
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


@contextmanager
def _agy_store(root: Path):
    """Hold the findings file for one short update. The system frees a dead lock."""
    path = (root / _AGY_STORE).with_suffix(".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + _AGY_LOCK_SECONDS
    with path.open("a+b") as handle:
        handle.seek(0)
        while not _agy_try_lock(handle.fileno()):
            if time.monotonic() > deadline:
                raise AguiError("AGY_STORE_BUSY", "the findings file is in use")
            time.sleep(0.02)
        try:
            yield _agy_load(root)
        finally:
            try:
                handle.seek(0)
                if msvcrt:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass


def _agy_store_owner(root: Path) -> str:
    """Tie the file to this PC and folder, so a cloned one is not trusted."""
    return sha256(f"{Path.home()}\0{root}".encode()).hexdigest()


_AGY_ROW_KEYS = frozenset(("lane", "rule", "severity", "line", "message", "fingerprint", "new"))


def _agy_valid(conversation: object) -> bool:
    if not isinstance(conversation, dict):
        return False
    files = conversation.get("files")
    ledgers = [conversation.get(key) for key in ("delivered", "gated", "turn")]
    return (
        isinstance(files, dict)
        and all(
            isinstance(e, dict) and isinstance(e.get("findings"), list)
            and all(isinstance(r, dict) and _AGY_ROW_KEYS <= set(r) for r in e["findings"])
            for e in files.values()
        )
        and all(isinstance(lg, list) and all(isinstance(i, str) for i in lg) for lg in ledgers)
    )


def _agy_load(root: Path) -> dict[str, Any]:
    """Read the store. A read error is raised, so it can never erase findings."""
    owner = _agy_store_owner(root)
    empty = {"schema": _AGY_STORE_SCHEMA, "owner": owner, "conversations": {}}
    try:
        data = json.loads((root / _AGY_STORE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return empty
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise AguiError(
            "AGY_STORE_CORRUPT", "the findings file is corrupt or unreadable"
        ) from exc
    if not isinstance(data, dict) or not isinstance(data.get("conversations"), dict):
        raise AguiError("AGY_STORE_CORRUPT", "the findings file has an invalid structure")
    if (data.get("schema"), data.get("owner")) != (_AGY_STORE_SCHEMA, owner):
        return empty
    rows = data["conversations"]
    return empty | {
        "conversations": {key: rows[key] for key in rows if _agy_valid(rows[key])}
    }


def _agy_save(root: Path, data: dict[str, Any], conversation: dict[str, Any]) -> None:
    """Write the store. Call only inside ``_agy_store``."""
    conversation["updated"] = datetime.now(timezone.utc).isoformat()
    conversation["pending"] = bool(_agy_fresh(conversation))
    rows = data["conversations"]
    newest = sorted(
        rows, key=lambda key: str(rows[key].get("updated", "")), reverse=True
    )
    kept = {key: rows[key] for key in newest[:_AGY_MAX_CONVERSATIONS]}
    path = root / _AGY_STORE
    encoded = json.dumps({**data, "conversations": kept}, sort_keys=True).encode("utf-8")
    fd, tmp_name = mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        for attempt in range(20):
            try:
                os.replace(temporary, path)
                return
            except PermissionError:  # another hook is reading it on Windows
                if attempt == 19:
                    raise
                time.sleep(0.02)
    finally:
        temporary.unlink(missing_ok=True)


def _agy_roots(payload: dict[str, Any]) -> list[Path]:
    """Every open workspace folder that uses Code Factory."""
    roots = [
        Path(item).resolve()
        for item in payload.get("workspacePaths") or []
        if isinstance(item, str) and item
    ]
    return [
        item
        for item in dict.fromkeys(roots)
        if (item / ".factory").is_dir() or (item / _AGY_PLUGIN).is_file()
    ]


def _agy_owner(payload: dict[str, Any], raw: str) -> Path | None:
    """The workspace folder that holds an edited file."""
    roots = _agy_roots(payload)
    if not Path(raw).is_absolute():
        return roots[0] if roots else None
    owners = [root for root in roots if _agy_relative(root, raw)]
    return max(owners, key=lambda item: len(item.parts), default=None)


def _agy_edited_path(args: dict[str, Any]) -> str | None:
    """Antigravity can send argument values as JSON strings."""
    raw = next((args[k] for k in _AGY_EDIT_KEYS if isinstance(args.get(k), str)), None)
    if raw and raw.startswith('"') and raw.endswith('"'):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    return raw if isinstance(raw, str) else None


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
        key: report.get(key)
        for key in ("state", "baseline", "source_sha256", "findings", "omitted")
    }
    current = _agy_keys(path, report["findings"])
    for ledger in ("delivered", "gated"):
        conversation[ledger] = [
            key
            for key in conversation[ledger]
            if key.rpartition("#")[0] != path or key in current
        ]


def _agy_line(path: str, row: dict[str, object]) -> str:
    shown = " ".join(path.split()).replace("`", "'")
    return f"- `{shown}:{row['line']}` [{row['lane']}/{row['rule']}] {row['message']}"


def _agy_post_tool_use(payload: dict[str, Any]) -> dict[str, object]:
    call = payload.get("toolCall")
    args = call.get("args") if isinstance(call, dict) else None
    if payload.get("error") or not isinstance(args, dict):
        return {}
    raw = _agy_edited_path(args)
    root = _agy_owner(payload, raw) if raw else None
    if root is None:
        return {}
    report = antigravity_audit(root, raw)
    if report["state"] not in {"audited", "missing"}:
        return {}
    with _agy_store(root) as data:
        conversation = _agy_conversation(data, payload)
        _agy_record(conversation, report)
        conversation["turn"] = sorted({*conversation["turn"], report["path"]})
        _agy_save(root, data, conversation)
    return {}


def _agy_take_fresh(
    root: Path, payload: dict[str, Any]
) -> list[tuple[str, dict[str, object]]]:
    """Return one folder's unreported findings and mark them as reported."""
    if not (root / _AGY_STORE).is_file():
        return []
    try:
        with _agy_store(root) as data:
            conversation = _agy_conversation(data, payload)
            fresh = _agy_fresh(conversation)
            if fresh:
                told = {key for path, row in fresh for key in _agy_keys(path, [row])}
                conversation["delivered"] = sorted({*conversation["delivered"], *told})
                _agy_save(root, data, conversation)
    except AguiError as exc:
        if exc.code == "AGY_STORE_CORRUPT":
            return []
        raise
    return fresh


def _agy_shown(root: Path, roots: list[Path], path: str) -> str:
    return f"{root.name}/{path}" if len(roots) > 1 else path


def _agy_pre_invocation(payload: dict[str, Any]) -> dict[str, object]:
    roots = _agy_roots(payload)
    fresh = [
        (_agy_shown(root, roots, path), row)
        for root in roots
        for path, row in _agy_take_fresh(root, payload)
    ]
    if not fresh:
        return {}
    lines = [_agy_line(path, row) for path, row in fresh[:_AGY_MAX_LINES]]
    if len(fresh) > _AGY_MAX_LINES:
        lines.append(f"- and {len(fresh) - _AGY_MAX_LINES} more in factory_live_panel")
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


def _agy_stale_entry(
    conversation: dict[str, Any], report: dict[str, Any], seen: dict[str, object]
) -> bool:
    current = conversation["files"].get(report["path"])
    if not isinstance(current, dict):
        return False
    cur_sha = current.get("source_sha256")
    return cur_sha != seen.get(report["path"]) and cur_sha != report.get("source_sha256")


def _agy_new_blockers(
    root: Path, payload: dict[str, Any], deadline: float
) -> list[tuple[str, dict[str, object]]]:
    """Re-audit files edited this turn. Return blockers not raised before."""
    if not (root / _AGY_STORE).is_file():
        return []
    with _agy_store(root) as data:
        conv = _agy_conversation(data, payload)
        turn = list(conv["turn"])
        seen = {p: (conv["files"].get(p) or {}).get("source_sha256") for p in turn}
    reports = []
    for path in turn:
        if time.monotonic() > deadline:
            break  # the rest stay queued for the next stop
        reports.append(antigravity_audit(root, path))
    if not reports:
        return []
    with _agy_store(root) as data:
        conversation = _agy_conversation(data, payload)
        applied = [r for r in reports if not _agy_stale_entry(conversation, r, seen)]
        for report in applied:
            _agy_record(conversation, report)
        done = {report["path"] for report in applied}
        asked = set(conversation["gated"])
        blockers = [
            (report["path"], row)
            for report in applied
            for row in filter(_agy_blocking, report["findings"])
            if not _agy_keys(report["path"], [row]) <= asked
        ]
        keys = {key for path, row in blockers for key in _agy_keys(path, [row])}
        conversation["turn"] = [p for p in conversation["turn"] if p not in done]
        for ledger in ("gated", "delivered"):
            conversation[ledger] = sorted({*conversation[ledger], *keys})
        _agy_save(root, data, conversation)
    return blockers


def _agy_stop(payload: dict[str, Any]) -> dict[str, object]:
    """Ask once per new blocking finding. The agent may fix it or explain it."""
    roots = _agy_roots(payload) if _agy_gate_applies(payload) else []
    deadline = time.monotonic() + _AGY_STOP_SECONDS
    blockers = [
        (_agy_shown(root, roots, path), row)
        for root in roots
        for path, row in _agy_new_blockers(root, payload, deadline)
    ]
    if not blockers:
        return {"decision": "allow"}
    listing = "\n".join(_agy_line(*item) for item in blockers[:_AGY_MAX_LINES])
    return {
        "decision": "continue",
        "reason": f"Code Factory found {len(blockers)} blocking finding(s) in files you "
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


def _agy_newest(data: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
    rows = data["conversations"]
    newest = max(rows, key=lambda key: str(rows[key].get("updated", "")), default=None)
    copy = {"conversations": dict(rows)}
    return newest, _agy_conversation(copy, {"conversationId": newest})


def _agy_refresh(root: Path) -> None:
    """Re-audit the newest conversation's files, those with findings first."""
    with _agy_store(root) as data:
        newest, conversation = _agy_newest(data)
        files = conversation["files"]
        order = sorted(files, key=lambda path: (not files[path]["findings"], path))
        targets = order[:_AGY_MAX_STOP_FILES]
        seen = {p: files[p].get("source_sha256") for p in targets}
    reports = [antigravity_audit(root, path) for path in targets]
    if not reports:
        return
    with _agy_store(root) as data:
        conversation = _agy_conversation(data, {"conversationId": newest})
        for report in reports:
            if not _agy_stale_entry(conversation, report, seen):
                _agy_record(conversation, report)
        _agy_save(root, data, conversation)


def antigravity_panel(root: Path, *, refresh: bool = False) -> dict[str, object]:
    """Describe the newest audited conversation for the pane."""
    if refresh and (root / _AGY_STORE).is_file():
        _agy_refresh(root)
    if (root / _AGY_STORE).is_file():
        with _agy_store(root) as data:
            _newest, conversation = _agy_newest(data)
    else:
        _newest, conversation = _agy_newest(_agy_load(root))
    files = [
        {"path": path, "uri": (root / path).as_uri(), **entry}
        for path, entry in sorted(conversation["files"].items())
    ]
    files.sort(key=lambda entry: not entry["findings"])
    found = [row for entry in files for row in entry["findings"]]
    omitted = sum(int(entry.get("omitted") or 0) for entry in files)
    return {
        "schema": "factory.agy.panel.v1",
        "workspace": root.name,
        "updated": conversation.get("updated"),
        "files": files[:_AGY_MAX_PANEL_FILES],
        "totals": {
            "files": len(files),
            "findings": len(found) + omitted,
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
            f"factory_audit_file requires 1-{_AGY_MAX_STOP_FILES} workspace paths",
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


# The pane's HTML carries this value. It stops accidental calls: hosts hide app tools
# from the model, but a client that reads the resource can read the value too.
_AGY_PANEL_TOKEN = token_urlsafe(32)


def antigravity_tool_call(
    root: Path, name: str, arguments: object
) -> dict[str, object]:
    """Run one tool of the antigravity profile."""
    if not isinstance(arguments, dict):
        raise AguiError("AGY_ARGUMENTS_REJECTED", "arguments must be an object")
    if name in {"factory_audit_file", "factory.audit_file"}:
        return _agy_audit_result(root, arguments)
    if name in {"factory_live_panel", "factory.live_panel"}:
        if arguments:
            raise AguiError("AGY_ARGUMENTS_REJECTED", f"{name} takes no arguments")
        return _agy_panel_result(root)
    token = arguments.get("panel_token")
    if set(arguments) != {"panel_token"} or not (
        isinstance(token, str)
        and compare_digest(token.encode(), _AGY_PANEL_TOKEN.encode())
    ):
        raise AguiError("AGY_APP_ONLY", f"{name} can only be used by the pane")
    if name in {"factory_app_refresh", "factory.app_refresh"}:
        return _agy_panel_result(root, refresh=True)
    cpu = _agy_cpu(root, apply=True)
    return {
        "content": [{"type": "text", "text": str(cpu["summary"])}],
        "structuredContent": {"cpu": cpu},
    }


def antigravity_page() -> str:
    """Return the pane HTML with this server's private pane token."""
    html = Path(__file__).with_name("antigravity_live.html").read_text(encoding="utf-8")
    return html.replace("__CF_PANEL_TOKEN__", _AGY_PANEL_TOKEN)
