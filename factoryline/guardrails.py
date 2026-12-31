"""Continuity-backed guardrail evaluation without memory-content retrieval."""

from __future__ import annotations

from datetime import datetime, timezone
import uuid
import os
import shutil
import sys
import time
from .failure_guidance import _deny, _failure_text, _ledger, _ledger_add, _ledger_events

from .contract import Receipt
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any

from .continuity import (
    ContinuityError,
    ContinuityPrincipal,
    _is_expired,
    recall_continuity_metadata_read_only,
)
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha
from . import CodedError


GUARDRAIL_MANIFEST_SCHEMA = "factory.guardrail-manifest.v1"
GUARDRAIL_EVALUATION_SCHEMA = "factory.guardrail-evaluation.v1"
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_RISK_TAGS = frozenset(
    {"boundary", "authorization", "idempotency", "temporal", "state", "validation"}
)


class GuardrailError(CodedError):
    pass


def _text(
    value: object, field: str, *, limit: int = 160, identifier: bool = False
) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit:
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_INVALID",
            f"{field} must be a non-empty string of at most {limit} characters",
        )
    result = value.strip()
    if identifier and not _IDENTIFIER.fullmatch(result):
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_INVALID", f"{field} has an unsupported identifier"
        )
    return result


def _path(value: object, field: str) -> str:
    result = _text(value, field, limit=240)
    raw = result.replace("\\", "/")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:/", raw) or ".." in raw.split("/"):
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_INVALID", f"{field} must be a workspace-relative prefix"
        )
    return raw.rstrip("/") or "."


def _validate_guardrail(item: object, index: int, seen: set[str]) -> dict[str, Any]:
    if not isinstance(item, dict) or set(item) != {
        "id",
        "record_id",
        "path_prefixes",
        "required_risk_tags",
    }:
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_INVALID",
            f"guardrails[{index}] must contain exactly id, record_id, path_prefixes, and required_risk_tags",
        )
    identifier = _text(
        item.get("id"), f"guardrails[{index}].id", limit=96, identifier=True
    )
    if identifier in seen:
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_INVALID", "guardrail ids must be unique"
        )
    seen.add(identifier)
    prefixes = item.get("path_prefixes")
    if not isinstance(prefixes, list) or not 1 <= len(prefixes) <= 16:
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_INVALID",
            f"guardrails[{index}].path_prefixes must contain 1 through 16 entries",
        )
    tags = item.get("required_risk_tags")
    if (
        not isinstance(tags, list)
        or not 1 <= len(tags) <= 6
        or any(not isinstance(tag, str) or tag not in _RISK_TAGS for tag in tags)
    ):
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_INVALID",
            f"guardrails[{index}].required_risk_tags must contain supported tags",
        )
    return {
        "id": identifier,
        "record_id": _text(
            item.get("record_id"),
            f"guardrails[{index}].record_id",
            limit=96,
            identifier=True,
        ),
        "path_prefixes": sorted(
            {_path(path, f"guardrails[{index}].path_prefixes") for path in prefixes}
        ),
        "required_risk_tags": sorted(set(tags)),
    }


def validate_guardrail_manifest(value: object) -> dict[str, Any]:
    """Validate and normalize a bounded manifest for redacted continuity guardrails."""
    fields = {"schema", "id", "tenant_id", "purpose", "scope", "guardrails"}
    if not isinstance(value, dict) or set(value) != fields:
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_INVALID",
            "manifest must contain exactly schema, id, tenant_id, purpose, scope, and guardrails",
        )
    if value.get("schema") != GUARDRAIL_MANIFEST_SCHEMA:
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_INVALID", f"schema must be {GUARDRAIL_MANIFEST_SCHEMA}"
        )
    guardrails = value.get("guardrails")
    if not isinstance(guardrails, list) or not 1 <= len(guardrails) <= 64:
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_INVALID", "guardrails must contain 1 through 64 entries"
        )
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(guardrails):
        normalized.append(_validate_guardrail(item, index, seen))
    return {
        "schema": GUARDRAIL_MANIFEST_SCHEMA,
        "id": _text(value.get("id"), "id", limit=96, identifier=True),
        "tenant_id": _text(value.get("tenant_id"), "tenant_id"),
        "purpose": _text(value.get("purpose"), "purpose"),
        "scope": _text(value.get("scope"), "scope", limit=240),
        "guardrails": sorted(normalized, key=lambda item: item["id"]),
    }


def _load(path: Path) -> tuple[dict[str, Any], str]:
    try:
        raw = Path(path).read_bytes()
        value = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GuardrailError(
            "GUARDRAIL_MANIFEST_UNREADABLE",
            f"manifest cannot be read as UTF-8 JSON: {exc}",
        ) from exc
    return validate_guardrail_manifest(value), sha256(raw).hexdigest()


def _match(prefix: str, path: str) -> bool:
    return prefix == "." or path == prefix or path.startswith(prefix + "/")


def _changed_paths(value: object) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= 256:
        raise GuardrailError(
            "GUARDRAIL_PATHS_INVALID",
            "changed_paths must contain 1 through 256 workspace-relative paths",
        )
    return sorted({_path(path, "changed_paths") for path in value})


def _recalled_records(
    manifest: dict[str, Any], db_path: Path, principal: ContinuityPrincipal
) -> dict[str, dict[str, Any]]:
    try:
        recalled = recall_continuity_metadata_read_only(
            Path(db_path),
            principal,
            manifest["tenant_id"],
            purpose_ref=manifest["purpose"],
            scope_ref=manifest["scope"],
        )
    except ContinuityError as exc:
        code = (
            "GUARDRAIL_CONTINUITY_UNAVAILABLE"
            if exc.code == "E_CONTINUITY_UNAVAILABLE"
            else exc.code
        )
        raise GuardrailError(code, str(exc)) from exc
    return {record["record_id"]: record for record in recalled["records"]}


def _guardrail_row(
    guardrail: dict[str, Any], paths: list[str], records: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    record = records.get(guardrail["record_id"])
    matched_paths = [
        path
        for path in paths
        if any(_match(prefix, path) for prefix in guardrail["path_prefixes"])
    ]
    eligible = (
        record is not None
        and record.get("status") == "verified"
        and not _is_expired(str(record.get("expires_at", "")))
    )
    status = (
        "active"
        if eligible and matched_paths
        else "inactive"
        if eligible
        else "withheld"
    )
    provenance = (
        None
        if record is None
        else {
            "record_id": record["record_id"],
            "record_type": record["record_type"],
            "evidence_sha256": record["evidence_sha256"],
            "expires_at": record["expires_at"],
            "promotion": "independently_promoted",
        }
    )
    return {
        "id": guardrail["id"],
        "status": status,
        "matched_paths": matched_paths,
        "required_risk_tags": guardrail["required_risk_tags"],
        "record": provenance,
        "withheld_reason": None if eligible else "GUARDRAIL_WITHHELD",
    }


def evaluate_guardrails(
    manifest_path: Path,
    db_path: Path,
    principal: ContinuityPrincipal,
    *,
    changed_paths: list[str],
) -> dict[str, Any]:
    """Evaluate matching promoted metadata through a read-only, redacted continuity query."""
    manifest, manifest_sha256 = _load(manifest_path)
    paths = _changed_paths(changed_paths)
    if principal.tenant_id != manifest["tenant_id"]:
        raise GuardrailError(
            "GUARDRAIL_TENANT_BOUNDARY",
            "principal tenant must match guardrail manifest tenant",
        )
    # This uses a SQLite read-only URI and selects no memory-reference or
    # summary column, so evaluation cannot initialize, migrate, or expose the
    # continuity ledger.
    records = _recalled_records(manifest, db_path, principal)
    rows = [
        _guardrail_row(guardrail, paths, records)
        for guardrail in manifest["guardrails"]
    ]
    core = {
        "schema": GUARDRAIL_EVALUATION_SCHEMA,
        "marker": "GUARDRAIL_EVALUATED",
        "manifest": {"id": manifest["id"], "sha256": manifest_sha256},
        "changed_paths": paths,
        "guardrails": rows,
        "facts": {
            "active_count": sum(row["status"] == "active" for row in rows),
            "withheld_count": sum(row["status"] == "withheld" for row in rows),
        },
        "authority": {
            "memory_content": False,
            "source_write": False,
            "execution": False,
            "promotion": False,
            "approval": False,
        },
        "scope_limits": [
            "Evaluation reads only independently promoted continuity metadata.",
            "Memory references and summaries are not returned.",
        ],
    }
    return {**core, "evaluation_sha256": _sha(core)}


def verify_guardrail_evaluation(value: object) -> dict[str, Any]:
    """Verify evaluation integrity and reject prohibited continuity-content disclosure."""
    if (
        not isinstance(value, dict)
        or value.get("schema") != GUARDRAIL_EVALUATION_SCHEMA
    ):
        raise GuardrailError(
            "GUARDRAIL_EVALUATION_INVALID",
            f"evaluation must use {GUARDRAIL_EVALUATION_SCHEMA}",
        )
    supplied = value.get("evaluation_sha256")
    core = {key: item for key, item in value.items() if key != "evaluation_sha256"}
    if not isinstance(supplied, str) or supplied != _sha(core):
        raise GuardrailError(
            "GUARDRAIL_EVALUATION_TAMPERED", "evaluation hash does not match"
        )
    if any(
        "summary" in json.dumps(row) or "memory_ref" in json.dumps(row)
        for row in value.get("guardrails", [])
    ):
        raise GuardrailError(
            "GUARDRAIL_REDACTION_FAILED",
            "evaluation exposed prohibited continuity content",
        )
    return value


def record_override(
    root: Path, issue: str, *, reason: str, approved_by: str, expires: str | None = None
) -> dict:
    """Record a named, accountable override with its approver and optional expiry."""
    if not reason.strip() or not approved_by.strip():
        raise ValueError(
            "reason and approved_by are required for an auditable override"
        )
    created = datetime.now(timezone.utc).isoformat()
    payload = {
        "schema": "factory.override.v1",
        "id": uuid.uuid4().hex,
        "issue": issue,
        "reason": reason,
        "approved_by": approved_by,
        "expires": expires,
        "created_at": created,
        "scope_limits": [
            "Override records an exception; it does not turn a failed gate into a pass.",
            "Review expiry and ownership before release.",
        ],
    }
    directory = Path(root) / ".factory" / "overrides"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{issue.replace(':', '-')}-{payload['id'][:12]}.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    receipt = Receipt(
        "factoryline",
        "override",
        issue.replace(":", "-"),
        True,
        outputs={"paths": [str(path)]},
        inputs={"issue": issue, "approved_by": approved_by},
    ).write(root)
    return payload | {"path": str(path), "receipt_path": str(receipt)}


def ci_template(feature: str) -> str:
    """Return a CI workflow template that verifies the named feature's evidence."""
    return f"""name: factory-proof
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  proof:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
      - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1
        with:
          python-version: '3.12'
      - run: pip install factoryline-code-factory code-factory-1-spec code-factory-2-forge code-factory-3-compile code-factory-4-design
      - id: verify
        continue-on-error: true
        run: factory verify {feature} --root . --json > factory-verify.json
      - if: always()
        run: gh pr comment ${{{{ github.event.pull_request.number }}}} --body-file factory-verify.json
        env:
          GH_TOKEN: ${{{{ github.token }}}}
      - if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: factory-proof
          path: factory-verify.json
      - if: steps.verify.outcome == 'failure'
        run: exit 1
"""


# --- What a shell command does --------------------------------------------
# The agent hooks read commands as text. Nothing here runs one.
_REDIRECT = re.compile(
    r"(?<![<>0-9&|=-])>{1,2}(?!\s*(?:/dev/null|&|\$null\b|nul\b))\s*"
    r"(\"[^\"]+\"|'[^']+'|[^\s;&|()<>]+)"
)
_HEREDOC = re.compile(
    r"^(?P<lead>[^\n]*<<-?[ \t]*(['\"])(?P<tag>\w+)\2[^\n]*\n)"
    r"(?:.*\n)*?[ \t]*(?P=tag)[ \t]*$",
    re.MULTILINE,
)
_RUNS_INPUT = re.compile(
    r"(?:^|[\s;&|(])(?:\S*/)?(?:(?:ba|z|da|k)?sh|py|python[\d.]*|node|bun|deno|ruby|perl"
    r"|php|pwsh|powershell|ed|ex|xargs|eval|source)(?:\.exe)?(?=[\s;&|)]|$)"
)
_ASSIGNED = re.compile(
    r"(?:^|[\n;]|&&)\s*([A-Za-z_]\w*)=([^\s;&|$`\"'()<>]+)(?=\s*(?:;|&&|\n))"
)


def _without_heredocs(command: str) -> str:
    """Drop quoted heredoc text, which is data unless an interpreter reads it."""
    return _HEREDOC.sub(
        lambda m: m[0] if _RUNS_INPUT.search(m["lead"]) else m["lead"], command
    )


def _shell_text(command: str) -> str:
    """The command without heredoc data, with names it sets exactly once filled in."""
    text = _without_heredocs(command)
    for name, value in _ASSIGNED.findall(text):
        if len(re.findall(rf"(?<![$\w{{/.-]){name}\b", text)) == 1:
            text = re.sub(rf"\$(?:\{{{name}\}}|{name}\b)", lambda _, v=value: v, text)
    return text


_READERS = r"(?:cat|cd|grep|head|ls|rg|tail|wc|git\s+(?:diff|grep|log|show|status))"
_READ_ONLY = re.compile(rf"\s*{_READERS}(?:\s[^;&|`$()<>\n]*)?")
_QUOTED = re.compile(r"\x27[^\x27\n]*\x27|\x22[^\x22\n]*\x22")
_WRITE_OPTION = re.compile(
    r"(?:^|[\s\x27\x22])-(?:[A-Za-z]*O|-o(?!ne|nly))"
)  # git grep -O, --output


def _edits_nothing(command: str, mutate: re.Pattern) -> bool:
    """Whether every part is a known reader whose quoted text only looks like an edit.

    Escapes and expansions make quotes ambiguous, so they keep the usual rule. So
    does anything that is not a plain reader, such as awk, python or a redirect.
    """
    if re.search(r"[\\$`]", command) or _WRITE_OPTION.search(command):
        return False
    bare = _QUOTED.sub("x", command)
    if re.search(r"[\x27\x22]", bare) or mutate.search(bare):
        return False
    return all(_READ_ONLY.fullmatch(p) for p in re.split(r"&&|\|\||[;|\n]", bare))


_CD_CHECK = re.compile(
    r"\s*cd\s+(?P<dir>\"[^\"]+\"|'[^']+'|[^\s;&|]+)\s*&&\s*"
    r"(?P<live>(?:timeout\s+\d+\s+)?factory-live)(?P<options>(?:\s[^;&|\n]*?)?)"
    r"(?P<check>\s--\s+factory\s+check\b[^;&|\n]*?)(?:[ \t]+2>&1)?\s*"
)
_LIVE_ROOT = re.compile(r"\s--root(?:=|\s+)(\"[^\"]+\"|'[^']+'|\S+)")


def _cd_check_rerun(command: str) -> str | None:
    """The same check without its leading `cd`, naming the folder it covers."""
    if not (found := _CD_CHECK.fullmatch(command)):
        return None
    root, folder = _LIVE_ROOT.search(found["options"]), found["dir"]
    if root and root[1].strip("\"'") not in (".", "./"):
        return None  # another root: this rewrite could name the wrong folder
    options = _LIVE_ROOT.sub("", found["options"])
    return f"{found['live']} --root {folder}{options}{found['check']}"


_SHELL_TOKEN = re.compile(
    r"(?P<sep>&&|\|\||\$\(|[\n;&|()`])|(?P<comment>(?<!\S)#[^\n]*)"
    r"|(?P<word>(?:\\.|\x22(?:\\.|[^\x22\\])*\x22|\x27[^\x27]*\x27|[^\s;&|()`\x22\x27\\])+)"
)
_QUOTED_PART = re.compile(r"\x22((?:\\.|[^\x22\\])*)\x22|\x27([^\x27]*)\x27")
_HEREDOC_BODY = re.compile(
    r"^([^\n]*<<-?[ \t]*[\x22\x27]?(\w+)[^\n]*\n)(?:.*\n)*?[ \t]*\2[ \t]*$",
    re.MULTILINE,
)
_LEAD_WORDS = frozenset(
    "{ ! then do else time timeout sudo env exec command nohup xargs rtk proxy npx uvx"
    " run".split()
)
_LEAD_VALUES = frozenset("-u -g -C -I -k --user --unset --with --python".split())
_LEAD_DATA = re.compile(r"-.*|[\d.]+[smhd]?|[A-Z]{3,}|\{\}", re.DOTALL)
_SUBSTITUTED = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
_GH_FIELDS = re.compile(r"\s(?:-[fF]|--(?:raw-)?field|--input)[\s=]")
_SHELL_PROGRAMS = frozenset("bash sh zsh dash pwsh powershell cmd eval iex".split())
_PACKAGE_TOOLS = frozenset("npm pnpm yarn uv poetry cargo vsce ovsx".split())
_VALUE_FLAGS = frozenset(
    "-C -c --git-dir --work-tree --namespace -R --repo --workspace -w --prefix --filter"
    " -F --dir --registry --tag --config --context -H --host".split()
)
_GH_SHIPS = re.compile(
    r"pr (?:create|merge|ready)|release (?:create|upload|edit)|workflow run"
)
_GH_API_SHIPS = re.compile(r"/(?:pulls|merges|releases|dispatches|git/refs)\b")


def _ships(command: str) -> bool:
    """Whether a command pushes, publishes, or opens or merges a pull request."""
    text = re.sub(r"[\\`]\r?\n", " ", _shell_text(command))
    text = _HEREDOC_BODY.sub(lambda m: m[0] if _RUNS_INPUT.search(m[1]) else m[1], text)
    words: list[str] = []
    for token in _SHELL_TOKEN.finditer(text + "\n"):
        if token.lastgroup == "word":
            for quoted in _QUOTED_PART.finditer(token[0]):
                inner = _SUBSTITUTED.findall(quoted[1] or "")
                if any(_ships(part) for pair in inner for part in pair if part):
                    return True
            words.append(_QUOTED_PART.sub(lambda m: m[1] or m[2] or "", token[0]))
        elif token.lastgroup == "sep":
            if _words_ship(words):
                return True
            words = []
    return False


def _words_ship(words: list[str]) -> bool:
    """Read one simple command, past assignments and wrappers, in command position."""
    led = False
    while words:
        if words[0] in ("uv", "poetry") and words[1:2] == ["run"]:
            words = words[1:]
        wrapper = words[0] in _LEAD_WORDS
        skipped = led and _LEAD_DATA.fullmatch(words[0])
        if not (wrapper or skipped or re.match(r"\w+=", words[0])):
            break
        words = words[2 if led and words[0] in _LEAD_VALUES else 1 :]
        led = led or wrapper
    if not words or {"--help", "--dry-run"} & set(words):
        return False
    tool = re.split(r"[\\/]", words[0])[-1].lower()
    tool, rest = re.sub(r"\.(?:exe|cmd)$", "", tool), words[1:]
    if "-h" in rest and tool != "gh":  # gh pr create -h names the head branch
        return False
    if tool in _SHELL_PROGRAMS:
        inline = r"(?i)-\w*c|-command|/c"
        at = next((i for i, w in enumerate(rest) if re.fullmatch(inline, w)), -1)
        return (at >= 0 or tool in ("eval", "iex")) and _ships(" ".join(rest[at + 1 :]))
    if re.fullmatch(r"py|python[\d.]*", tool) and rest[:1] == ["-m"]:
        return _words_ship(rest[1:])
    pairs = zip(["", *rest], rest)
    verbs = [w for before, w in pairs if w[:1] != "-" and before not in _VALUE_FLAGS]
    first, two = " ".join(verbs[:1]), " ".join(verbs[:2])
    call = " ".join(rest)
    if tool == "gh" and first == "api":
        method = re.search(r"(?:-X|--method)[ =]?(\w+)", call)
        writes = method[1].upper() != "GET" if method else _GH_FIELDS.search(call)
        return bool(writes and _GH_API_SHIPS.search(call))
    return bool(
        (tool == "git" and (first == "push" or two == "subtree push"))
        or (tool == "gh" and _GH_SHIPS.fullmatch(two))
        or (tool in _PACKAGE_TOOLS and (first == "publish" or two == "npm publish"))
        or (tool == "twine" and first == "upload")
        or (tool == "docker" and (first == "push" or two == "image push"))
    )


_DIRECT_CHECK = re.compile(
    r"(?:^|[;&|(\n]\s*|\s-m\s+|/|\\)(?:pytest|ruff|mypy|pyright|jest|vitest|tox|nox)(?:\.exe)?(?=\s|$)"
    r"|\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:test|lint)\b"
    r"|\b(?:go|cargo|dotnet)\s+(?:test|vet|clippy)\b"
)


def _runs_checks_directly(command: str) -> bool:
    """True when a shell command starts a test runner or linter by itself."""
    quoted = r"\x22[^\x22]*\x22|\x27[^\x27]*\x27"
    return bool(_DIRECT_CHECK.search(re.sub(quoted, "x", _without_heredocs(command))))


_PATCH_FILES = re.compile(
    r"^\*\*\* (?:Add|Update|Delete) File: (.+?)\s*$", re.MULTILINE
)
_HOST_EDITS = frozenset(
    {"apply_patch", "edit", "write", "multiedit", "create", "delete", "notebookedit"}
)
_HOST_SHELLS = frozenset({"bash", "shell", "powershell", "exec_command", "terminal"})


def _host_output(response: object, failure) -> tuple[bool, str]:
    """Whether a tool failed, and its text, from any host's tool result shape."""
    if not isinstance(response, dict):
        return False, "" if response is None else str(response)[-200_000:]
    code = next(
        (response[k] for k in ("exit_code", "exitCode", "returncode") if k in response),
        0,
    )
    failed = (
        response.get("resultType") in {"failure", "error", "denied"}
        or response.get("is_error") is True
        or str(code) != "0"
        or any(response.get(key) for key in ("interrupted", "isError", "error"))
        or bool(failure.search(str(response.get("stderr") or "")))
    )
    keys = ("stdout", "output", "textResultForLlm", "content", "result")
    text = " ".join(str(response.get(key) or "") for key in keys).strip()
    return failed, text[-200_000:]


def _host_inputs(raw: dict[str, Any]) -> dict[str, Any]:
    inputs = raw.get("tool_input", raw.get("toolArgs")) or {}
    if isinstance(inputs, str):  # Copilot sends its tool arguments as JSON text
        try:
            inputs = json.loads(inputs)
        except ValueError:
            inputs = {}
    return inputs if isinstance(inputs, dict) else {}


def _live_child(folder: Path) -> Path | None:
    """User-level Live routing only. A repository cannot redirect another workspace."""
    try:
        with (Path.home() / ".factory" / "live-roots.json").open(
            encoding="utf-8-sig"
        ) as stream:
            settings = json.loads(stream.read(65537))
        name = settings.get(str(folder)) if isinstance(settings, dict) else None
        if not isinstance(name, str) or not name or Path(name).name != name:
            return None
        child = (folder / name).resolve(strict=True)
        if child.parent == folder and child.name == name and (child / ".git").exists():
            return child
    except (OSError, ValueError, RuntimeError, RecursionError):
        return None
    return None


# host: (user file, project file, post-tool event, stop event)
_HOST_FILES = {
    "codex": (".codex/hooks.json", ".codex/hooks.json", "PostToolUse", "Stop"),
    "cursor": (".cursor/hooks.json", ".cursor/hooks.json", "postToolUse", "stop"),
    "copilot": (
        ".copilot/hooks/code-factory.json",
        ".github/hooks/code-factory.json",
        "postToolUse",
        "agentStop",
    ),
    "junie": (".junie/config.json", None, "PostToolUse", "Stop"),
}


def _host_entry(host: str, event: str, user: bool) -> dict[str, Any]:
    found = shutil.which("factory")
    if not found:
        raise ValueError("install the factory command on PATH before adding hooks")
    exe = Path(found).resolve().as_posix() if user else "factory"
    if not re.fullmatch(r"[\w./:+-]+", exe):
        exe = f'"{exe}"'
    command = f"{exe} agent host-hook --host {host} --event {event}"
    powershell = f"& {command}" if exe.startswith('"') else command
    timeout = 60 if event == "post-tool" else 30
    if host == "cursor":
        invocation = powershell if os.name == "nt" else command
        return {"command": invocation, "timeout": timeout}
    if host == "copilot":
        return {
            "type": "command",
            "command": command,
            "bash": command,
            "powershell": powershell,
            "timeoutSec": timeout,
        }
    hook = {
        "type": "command",
        "command": command,
        "timeout": timeout,
    }
    if event == "post-tool":
        return {
            "matcher": "apply_patch|Edit|Write|MultiEdit|Bash|exec_command|shell|powershell|terminal",
            "hooks": [hook],
        }
    return {"hooks": [hook]}


def _host_reply(host: str, event: str, message: str, block: str = "") -> dict:
    """Shape one hook answer the way each host reads it."""
    if block:
        if host == "cursor":
            return {"followup_message": block}
        return {"decision": "block", "reason": block}
    if not message:
        return {}
    context = f"{message} Show the Code Factory line to the user."
    if host == "cursor":
        return {"additional_context": context} if event == "post-tool" else {}
    reply: dict[str, Any] = {"systemMessage": message}
    if event == "post-tool" and host == "copilot":
        reply["additionalContext"] = context
    elif event == "post-tool":
        reply["hookSpecificOutput"] = {
            "hookEventName": "PostToolUse",
            "additionalContext": context,
        }
    return reply


def _local_display(env):
    """Detect whether the current environment has a local desktop display."""
    remote = (
        "CI SSH_CONNECTION SSH_CLIENT VSCODE_REMOTE_NAME GITHUB_ACTIONS SSH_TTY "
        "CODESPACES PYTEST_CURRENT_TEST T3CODE_THREAD_ID VSCODE_AGENT_FOLDER "
        "FACTORY_LIVE_OPERATION"
    )
    if any(map(env.get, remote.split())):
        return False
    if env.get("CLAUDE_CODE_REMOTE") in ("true", "1"):
        return False
    return sys.platform in ("win32", "darwin") or bool(
        env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")
    )


def _shell_host(env, editor_host):
    if env.get("CLAUDECODE") == "1" or env.get("CLAUDE_CODE_SESSION_ID"):
        return "claude"
    if env.get("OPENCODE") or env.get("OPENCODE_SESSION_ID"):
        return "opencode"
    if env.get("DEEPSEEK_SESSION_ID"):
        return "deepseek"
    return editor_host(env)


def _editor_host(env):
    if env.get("TERMINAL_EMULATOR", "").startswith("JetBrains"):
        return "jetbrains"
    if (
        env.get("CURSOR_TRACE_ID")
        or env.get("TERM_PROGRAM") == "cursor"
        or "cursor" in env.get("VSCODE_GIT_ASKPASS_NODE", "").lower()
    ):
        return "cursor"
    if env.get("TERM_PROGRAM") == "vscode":
        return "vscode"
    return None


# Bind repair edits to the operation the host actually saw. The declaration is
# local intent only. It cannot clear a Live record or permit a release.
_P0_READER = re.compile(
    r"(?:git (?:status|diff|log|show|grep|rev-parse|ls-files|branch --show-current)"
    r"|rg|grep|cat|head|tail|ls|wc|pwd|get-content|get-childitem|test-path|select-string)"
    r"(?:\s+.*)?",
    re.I,
)
_P0_CHECK = re.compile(
    r"(?:(?:python|py)(?:\s+-3(?:\.\d+)?)?\s+-m\s+)?(?:pytest|unittest|mypy|pyright)"
    r"|ruff\s+check|node\s+--test|(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?test"
    r"|(?:go|cargo|dotnet)\s+test",
    re.I,
)
_P0_WRAPPER = re.compile(
    r'(?:(?:rtk +proxy +)?factory-live +--root +(?P<root>"[^"]+"|[^\s"]+) +--host +(?P<host>[a-z]+)(?: +--app +(?P<app>[a-z0-9-]+))? +-- +)',
    re.I,
)
_P0_CF = re.compile(
    r"(?:factory\s+(?:scan|check|doctor|status|audit|verify|architecture|first-proof|explain)"
    r"|forge\s+(?:verify-tests|qa|smoke)|hsf\s+harness\s+check|spec\s+verify)\b",
    re.I,
)
_P0_READ_TOOLS = frozenset(
    "read read_file view grep search list list_files glob ls webfetch websearch "
    "get_file_contents request_user_input askuserquestion".split()
)


def _repair_path(root, path):
    """Only exact regular source paths. No links, metadata or directory grants."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Name each file the repair needs.")
    target = (root / path).absolute()
    relative = target.relative_to(root)
    if (
        not relative.parts
        or target.resolve() != target
        or any(
            p.lower() in {".git", ".factory", ".hsf-harness", ".."}
            for p in relative.parts
        )
        or (target.exists() and not target.is_file())
    ):
        raise ValueError("Repair paths must be individual workspace files.")
    return _sha(os.path.normcase(str(target)))


class RepairInputError(ValueError):
    """The repair declaration was rejected before any ledger access."""


def record_repair(failure, paths):
    """The hook validates the current failure and workspace again on every edit."""
    if not re.fullmatch("[0-9a-f]{24}", failure) or not 1 <= len(paths) <= 64:
        raise RepairInputError("Use the current P0 reference and 1–64 repair files.")
    root = Path.cwd()
    try:
        pins = sorted({_repair_path(root, p) for p in paths})
    except ValueError as exc:
        raise RepairInputError(
            "Repair paths must be individual workspace files outside protected "
            "directories. For review policy use review-audits.json at the project root."
        ) from exc
    _ledger_add(_ledger("repair", failure), [("files", pins, time.time())])
    return {"failure": failure, "files": len(pins), "release_approval": False}


def _repair_files(raw, inputs, tool):
    if tool == "apply_patch":
        data = str(
            inputs.get("command")
            or inputs.get("patch")
            or inputs.get("patchText")
            or inputs.get("input")
        )
        moves = re.findall(r"^\*\*\* Move to: (.+?)\s*$", data, re.M)
        return _PATCH_FILES.findall(data) + moves
    if tool in _HOST_EDITS or tool in {"write_file", "edit_file", "patch"}:
        return [
            raw.get("file_path")
            or next(
                (
                    inputs[k]
                    for k in ("file_path", "filePath", "path", "notebook_path")
                    if k in inputs
                ),
                None,
            )
        ]
    return []


def _declared_repair(paths, root, ref, repo_root):
    if not paths:
        return False
    events = _ledger_events(_ledger("repair", ref))
    if not events:
        return False
    event, pins, at = events[-1]
    if event != "files" or not isinstance(pins, list) or type(at) not in (int, float):
        return False
    return 0 <= time.time() - at < 900 and all(
        _repair_path(root, p) in pins and repo_root((root / p).parent) == root
        for p in paths
    )


_P0_ARG = re.compile(
    r"""(?:"([\\\w .:/=+_-]+)"|'([\\\w .:/=+_-]+)'|([\\\w.:/=+_-]+))(?=\s|$)"""
)


def _p0_args(command):
    args = []
    while command:
        match = _P0_ARG.match(command)
        if not match:
            return []
        args.append(next(word for word in match.groups() if word is not None))
        command = command[match.end() :].lstrip()
    return args


def _scan_repair_args(args):
    """Normalize flag spellings only for validation. Live keeps the original scope."""
    for arg in args:
        if arg.startswith(("--root=", "--time-budget=")):
            yield from arg.split("=", 1)
        else:
            yield arg


def _p0_cf_args(args, cwd, root):
    if "--watch" in args:
        return cwd == root and _staged_watch_repair(args)
    return _p0_batch_args(args, cwd, root)


def _p0_batch_args(args, cwd, root):
    switches = "--json --staged --strict --strict-release --deep --full --changed --quick --verify-workers".split()
    scan = [word.lower() for word in args[:2]] == ["factory", "scan"]
    if scan:
        switches.extend(("--static-only", "--worktree"))
    valued = "--root --contract --observations --time-budget --since".split()
    words = _scan_repair_args(args[2:]) if scan else iter(args[2:])
    selections = []
    for word in words:
        if word in valued:
            value = next(words, "")
            if not value or value.startswith("-"):
                return False
            if word == "--root":
                selections.append((cwd / value).resolve())
            if word == "--time-budget" and not re.fullmatch(r"[1-9][0-9]{0,3}", value):
                return False
            if word in {"--contract", "--observations"} and not (
                cwd / value
            ).resolve().is_relative_to(cwd / ".factory"):
                return False
        elif word.startswith("-") and word not in switches:
            return False
        elif scan and not word.startswith("-"):
            selections.append((cwd / word).resolve())
    return selections == [root] if selections else not scan or cwd == root


def _staged_watch_repair(args):
    """Admit the documented offline prepare/check protocol in its own worktree."""
    from .worker_budget import strip_retry_budget

    flags = list(args[2:])
    strip_retry_budget(flags, "check")
    return list(args[:2]) == ["factory", "check"] and sorted(flags) == [
        "--json",
        "--staged",
        "--watch",
    ]


def _test_arg_ok(arg, cwd):
    if arg.startswith("-"):
        return arg in {"-q", "-v", "-vv", "-x", "--maxfail=1"}
    return (cwd / arg.split("::")[0]).resolve().is_relative_to(cwd)


def _p0_shell(command, ref, same, cwd, host=None, app=None, root=None):
    root = root or cwd
    if re.search(r"[\r\n;&|<>$()\x60]", command):
        return False
    if wrapper := _P0_WRAPPER.match(command):
        if (
            (cwd / wrapper["root"].strip('"')).resolve() != root
            or (wrapper["app"] and host and wrapper["host"] != host)
            or wrapper["app"] not in (None, app)
        ):
            return False
        command = command[wrapper.end() :]
        cwd = root  # Live launches its child in the selected workspace.
    args = _p0_args(command)
    if not args or _ships(command):
        return False
    options = [arg for arg in args if arg.startswith("-")]
    if _P0_READER.fullmatch(command):
        flags = "-- -n -i -l -F -S -U --files --cached --staged --stat --short"
        extra = "--name-only --oneline --show-current --show-toplevel --hidden --line-number --color=never"
        return set(options) <= set((flags + " " + extra).split())
    if not same:
        return False
    repair = re.fullmatch(r"factory +agent +repair +([a-f0-9]{24}) +.+", command)
    if repair:
        return repair[1] == ref
    check = _P0_CHECK.match(command)
    if check and command[check.end() :][:1] in ("", " "):
        return all(
            _test_arg_ok(arg, cwd) for arg in _p0_args(command[check.end() :].strip())
        )
    return bool(_P0_CF.match(command)) and _p0_cf_args(args, cwd, root)


def _p0_reply(host, message):
    if host == "cursor":
        return {"permission": "deny", "user_message": message, "agent_message": message}
    if host == "copilot":
        return {"permissionDecision": "deny", "permissionDecisionReason": message}
    if host in {"junie", "opencode"}:
        return {"decision": "deny", "reason": message}
    return _deny(message)


def _repair_ref(found, host, session):
    return _sha([host, session, found[0]])[:24]


def _p0_scope(raw, inputs, folder, host, find, repo_root, paths):
    session = str(
        raw.get("session_id")
        or raw.get("sessionId")
        or raw.get("conversation_id")
        or ""
    )
    base = _live_child(folder) or repo_root(folder) or folder
    cwd = (folder / str(inputs.get("workdir") or inputs.get("cwd") or ".")).resolve()
    target = _live_child(cwd) or repo_root(cwd) or cwd
    # Bind repairs to the selected worktree's own failure before checking siblings.
    roots = dict.fromkeys((target, base))
    if len(paths) > 64:
        raise ValueError("Too many repair paths")
    for path in paths:
        if path:
            other = repo_root((cwd / path).resolve().parent)
            if other:
                roots[other] = None
    for root in roots:
        if found := find(root, session, host):
            ref = _repair_ref(found, host, session)
            same = found[0].startswith(f"{target}:") and not found[0].endswith(
                ":unreadable"
            )
            return found, ref, same, target, cwd, session
    return None


def _guard_operation(raw, host, folder, find, repo_root, client_app):
    """Pre-tool gate shared by all adapters. No positive permission override."""
    inputs = _host_inputs(raw)
    tool = str(raw.get("tool_name") or raw.get("toolName") or "").lower()
    try:
        paths = _repair_files(raw, inputs, tool)
        scope = _p0_scope(raw, inputs, folder, host, find, repo_root, paths)
        if not scope:
            return {}
        found, ref, same, root, cwd, session = scope
        command = raw.get("command") or inputs.get("command") or inputs.get("cmd")
        if tool in _HOST_SHELLS or (not tool and command):
            app = client_app(host, session)
            allowed = _p0_shell(
                str(command or "").strip(), ref, same, cwd, host, app, root
            )
        elif tool in _P0_READ_TOOLS and not command:
            allowed = True
        else:
            allowed = same and _declared_repair(
                [str(cwd / p) for p in paths], root, ref, repo_root
            )
    except (OSError, RuntimeError, ValueError, TypeError):
        return _p0_reply(
            host, "[P0] Cannot verify repair scope. Inspect Live and workspace paths."
        )
    if not allowed:
        msg = _failure_text(found, redact=host != "claude")
        return _p0_reply(
            host,
            f"{msg} To edit, run factory agent repair {ref} <files> in the failed worktree. Only named files are enabled for 15 minutes.",
        )
    if host == "claude":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": _failure_text(found),
            }
        }
    return {}
