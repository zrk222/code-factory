"""Bounded, lazily loaded CLI commands for agent contracts and control."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
from functools import partial
from pathlib import Path
from typing import Any
import sys

from . import __version__
from .agent_contract import run_contract_command
from .repo_coordination import _check_dirty

COMMAND_GROUP = "agent"
OWNER = "agent-governance"


def add_parser(sub: Any) -> None:
    """Register the agent command family without loading verifier engines."""
    agent = sub.add_parser(
        "agent",
        help="validate secret-free Core-5 agent contracts and verifier receipts",
    )
    command = agent.add_subparsers(dest="agent_cmd", required=True).add_parser
    contract = command("contract", help="validate a hash-bound Core-5 contract")
    contract.add_argument("manifest")
    contract.add_argument("--json", action="store_true")
    attestation = command("attestation", help="verify a creator/verifier attestation")
    attestation.add_argument("receipt")
    attestation.add_argument("--mission-digest")
    attestation.add_argument("--contract-digest")
    attestation.add_argument("--json", action="store_true")
    control = command("control", help="show the agent access policy as JSON")
    control.add_argument("--root", default=".")
    control.add_argument(
        "--json",
        action="store_true",
        help="accepted for compatibility; output is always JSON",
    )
    plan = command("plan", help="prepare a routing plan for human approval")
    plan.add_argument(
        "request", help="JSON request with intent, workflows, recipes, and task ids"
    )
    plan.add_argument("--out", help="write the sealed plan to a workspace path")
    plan.add_argument("--json", action="store_true")
    route = command("route", help="seal a read-only model routing decision")
    route.add_argument("task_class", choices=("routine", "standard", "critical"))
    route.add_argument(
        "--risk", choices=("low", "medium", "high", "critical"), default="medium"
    )
    route.add_argument("--latency-budget-ms", type=int)
    route.add_argument("--token-budget", type=int)
    route.add_argument("--json", action="store_true")
    route_audit = command("route-audit", help="check a route against current policy")
    route_audit.add_argument("receipt", help="factory.model-route.v1 JSON receipt")
    route_audit.add_argument("--json", action="store_true")
    card_audit = command("card-audit", help="validate an A2A v0.3 Agent Card offline")
    card_audit.add_argument("card", help="local JSON Agent Card file")
    card_audit.add_argument("--json", action="store_true")
    drift = command("drift", help="compare previous and current access policies")
    drift.add_argument("baseline", nargs="?")
    drift.add_argument(
        "--current", help="current projection JSON; defaults to the live projection"
    )
    drift.add_argument("--root", default=".")
    drift.add_argument("--out", help="write the hash-bound drift receipt")
    drift.add_argument("--verify", help="verify an existing drift receipt")
    drift.add_argument("--json", action="store_true")
    extended = command(
        "extended", help="verify evidence for lanes 7 and 8 in Receipt v2"
    )
    extended.add_argument("feature")
    extended.add_argument("--root", default=".")
    extended.add_argument(
        "--evidence", help="JSON evidence object for the two extended lanes"
    )
    extended.add_argument("--extended-assurance", action="store_true")
    extended.add_argument("--required-lane", action="append", default=[])
    extended.add_argument("--tenant-id", default="local")
    extended.add_argument("--run-id", default="extended-assurance")
    extended.add_argument("--timestamp")
    extended.add_argument(
        "--verify", help="verify an existing Receipt v2 payload instead of building one"
    )
    extended.add_argument("--json", action="store_true")
    prove = command("prove", help="run an approved, signed six-lane proof plan")
    required = "plan trust-root trust-root-sha256 environment-digest mission-binding"
    for name in (*required.split(), "mission-root", "owner", "confirmation"):
        prove.add_argument("--" + name, required=True)
    prove.add_argument("--root", default=".")
    prove.add_argument("--out", default=".factory/runtime-audits")
    prove.add_argument("--json", action="store_true")
    command("claude-start", help="link Claude Code to local checks")
    command(
        "claude-pre-tool",
        help="route commands through Live and check setup before editing",
    )
    command("claude-post-tool", help="show CF VERIFIED after a successful check")
    host_hook = command(
        "host-hook",
        help="run the Code Factory hooks for Codex, Cursor, Copilot or Junie",
    )
    host_hook.add_argument("--host", choices=_HOSTS, required=True)
    host_hook.add_argument("--event", choices=("post-tool", "stop"))
    host_hook.add_argument(
        "--install", action="store_true", help="add both hooks to the host's settings"
    )
    host_hook.add_argument("--root", default=".")
    host_hook.add_argument(
        "--user", action="store_true", help="install for every project of this user"
    )
    stop_gate = command(
        "stop-gate", help="require evidence for completion claims after edits"
    )
    stop_gate.add_argument(
        "--install",
        action="store_true",
        help="add this hook to the project's .claude/settings.json",
    )
    stop_gate.add_argument("--root", default=".")
    stop_gate.add_argument(
        "--strict",
        action="store_true",
        help="also block a stop when code changed and no Code Factory check "
        "passed after the last edit, whatever the final message says",
    )


# --- Claude Code stop gate -------------------------------------------------
# A Stop hook reads the session transcript. When the final message claims the
# work is done or passing, some verification must have succeeded after the
# last code edit. It never loops: a repeated stop is let through with a
# visible warning. It reads only the transcript and never runs commands.
_TRANSCRIPT_LIMIT = 64 * 1024 * 1024
_EDIT_TOOLS = {
    "Edit": "file_path",
    "Write": "file_path",
    "MultiEdit": "file_path",
    "NotebookEdit": "notebook_path",
}
_SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
_DOC_SUFFIXES = frozenset({".md", ".mdx", ".markdown", ".rst", ".txt", ".adoc"})
_CLAIMS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\b(?:all\s+)?(?:the\s+)?(?:unit\s+|integration\s+)?tests?\s+"
        r"(?:(?:now|all|are|still)\s+)*(?:pass(?:es|ed|ing)?|green)\b",
        r"\b(?:all\s+)?(?:checks|ci|builds?)\s+(?:(?:now|are|is)\s+)*"
        r"(?:pass(?:es|ed|ing)?|green)\b",
        r"\bshould\s+(?:now\s+)?(?:work|pass|be\s+fixed)\b",
        r"\bready\s+(?:to|for)\s+(?:merge|ship|release|review)\b",
        r"\b(?:is|are|now|been|it's|that's)\s+(?:now\s+|all\s+)?"
        r"(?:fixed|resolved|working|done|complete|verified)\b",
        r"^\s*(?:i\s+|i've\s+)?(?:fixed|resolved|implemented|done|verified)\b",
        r"^\s*(?:all\s+(?:fixed|resolved|verified|green|done)|ship\s+it|"
        r"looks\s+good\s+to\s+me|(?:this|that|the\s+(?:fix|patch|change))\s+"
        r"(?:fixes|resolves|addresses)\s+(?:the\s+)?(?:issue|bug|problem|failure))\b"
        r"(?![^.!?]*\?)",
        "\u2705",
    )
)
_NEGATION = re.compile(
    r"\b(?:not|no|never|unverified|untested|without|unable|fail\w*)\b|n't\b",
    re.IGNORECASE,
)
_CONDITIONAL = re.compile(
    r"\b(?:if|once|when|whenever|until|unless|will|would)\b", re.IGNORECASE
)
_VERIFY = re.compile(
    r"\bfactory\s+(?:check|scan)\b|\bpytest\b|\b(?:npm|pnpm|yarn|bun)\s+"
    r"(?:run\s+)?test\b|\bgo\s+test\b|\bcargo\s+(?:test|nextest)\b"
    r"|\b(?:gradlew|mvnw|gradle|mvn)\b[^|;&]*\b(?:test|check|verify)\b"
    r"|\bdotnet\s+test\b|\bmake\s+(?:test|check)\b|\bforge\s+qa\b"
    r"|\b(?:jest|vitest|mocha|phpunit|rspec|tox|nox|ctest|Invoke-Pester)\b",
    re.IGNORECASE,
)
_FAILED = re.compile(
    r"\b[1-9]\d*\s+(?:failed|errors?)\b|\bFAILED\b|FAILURES!|Traceback \(most recent"
    r"|(?i:exit code)\s+[1-9]|npm ERR!|BUILD FAILED|(?i:tests? failed)"
    r"|\b(?:BLOCK(?:ED)?|INCOMPLETE|WARN(?:ING)?)\b|(?i:\btimed? out\b|\bno tests ran\b)"
)
_MUTATE = re.compile(
    r"\bsed\s+(?:-[a-zA-Z]*i|--in-place)|\btee\b|\bpatch\s+-|\bwrite_(?:text|bytes)\b"
    r"|(?<![<>0-9&|=-])>{1,2}(?!\s*(?:/dev/null|&|\$null\b|nul\b))\s*[\w./\"'$~\\-]"
    r"|\b(?:mv|cp|rm|rmdir|mkdir|touch|truncate)\s"
    r"|\bgit\s+(?:apply|am|checkout|switch|reset|merge|pull|rebase|cherry-pick"
    r"|revert|restore|stash\s+(?:pop|apply))\b"
    r"|\b(?:Set-Content|Out-File|Add-Content|Remove-Item|New-Item|Move-Item"
    r"|Copy-Item)\b"
)
_REDIRECT = re.compile(
    r"(?<![<>0-9&|=-])>{1,2}(?!\s*(?:/dev/null|&|\$null\b|nul\b))\s*"
    r"(\"[^\"]+\"|'[^']+'|[^\s;&|()<>]+)"
)
_GATE_NOTE = (
    "Run the checks that prove it against the current files, such as "
    "`factory check --json` or the project's tests, then report the result. "
    "If you cannot verify it, say exactly what is unverified instead of claiming it."
)


def _read_session(path: object) -> list[dict[str, Any]]:
    """Return the transcript rows, reading at most its last 64 MiB."""
    transcript = Path(str(path or ""))
    if not transcript.is_absolute() or not transcript.is_file():
        raise OSError("no transcript")
    with transcript.open("rb") as handle:
        size = handle.seek(0, os.SEEK_END)
        handle.seek(max(0, size - _TRANSCRIPT_LIMIT))
        lines = handle.read().decode("utf-8", "replace").splitlines()
    if size > _TRANSCRIPT_LIMIT:
        lines = lines[1:]
    rows = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and not row.get("isSidechain"):
            rows.append(row)
    return rows


def _blocks(row: dict[str, Any]) -> list[dict[str, Any]]:
    content = (row.get("message") or {}).get("content")
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    return [block for block in content or () if isinstance(block, dict)]


def _final_text(rows: list[dict[str, Any]]) -> str:
    """Join the assistant text written after the last user or tool-result row."""
    parts: list[str] = []
    for row in rows:
        if row.get("type") == "user":
            parts = []
        elif row.get("type") == "assistant":
            parts += [b.get("text", "") for b in _blocks(row) if b["type"] == "text"]
    return "\n".join(part for part in parts if isinstance(part, str))


def _claims(text: str) -> list[str]:
    """Return completion claims outside code and negated sentences."""
    prose = re.sub(r"```.*?```|`[^`\n]*`", " ", text, flags=re.DOTALL)
    sentences = [
        part
        for part in re.split(r"(?<=[.!?])\s+|\n+", prose)
        if part.strip() and not _NEGATION.search(part)
    ]
    found: list[str] = []
    for pattern in _CLAIMS:
        for sentence in sentences:
            match = pattern.search(sentence)
            if match and _CONDITIONAL.search(sentence[: match.start()]):
                continue  # "once CI passes", "if the tests pass": not a claim
            if match and match.group(0).strip() not in found:
                found.append(match.group(0).strip())
    return found[:3]


def _result_text(block: dict[str, Any]) -> str:
    content = block.get("content")
    if isinstance(content, list):
        content = " ".join(
            str(item.get("text", "")) for item in content if isinstance(item, dict)
        )
    return str(content or "")[-200_000:]


def _verification_name(command: str) -> str | None:
    """Accept direct checks only. Never echo raw shell arguments into chat."""
    if re.search(
        r"[\n\r;&\x60]|\|\||\$\(|(?:^|\s)(?:--help|-h|--version|--collect-only)\b",
        command,
    ):
        return None
    head = re.sub(
        r"^(?:timeout\s+\d+\s+)?(?:rtk\s+(?:proxy\s+)?)?"
        r"(?:factory-live\b[^|]*?\s--\s+)?",
        "",
        command.strip(),
    )
    head = re.sub(r"^(?:uv\s+run\s+|npx\s+|python(?:3(?:\.\d+)?)?\s+-m\s+)+", "", head)
    match = _VERIFY.match(head)
    if not match:
        return None
    tool = match.group(0).split()[0]
    return match.group(0) if tool in {"factory", "forge"} else tool


def _tool_event(use: dict[str, Any], results: dict[str, Any]):
    """Classify one tool call as ('edit', label, path) or ('verify', label, ok)."""
    name, inputs = use.get("name"), use.get("input") or {}
    if name in _EDIT_TOOLS:
        path = str(inputs.get(_EDIT_TOOLS[name]) or "")
        return ("edit", f"{name} {path[-120:] or 'a file'}", path)
    command = str(inputs.get("command") or "") if name in _SHELL_TOOLS else ""
    short = f"`{command.strip()[:80]}`"
    check_name = _verification_name(command)
    if check_name and not inputs.get("run_in_background"):
        error, output = results.get(use.get("id"), (True, ""))
        passed = _check_passed(check_name, output) and not error
        return ("verify", check_name, passed and "|" not in command)
    if _MUTATE.search(command):
        targets = tuple(target.strip("\"'") for target in _REDIRECT.findall(command))
        only = targets and not _MUTATE.search(_REDIRECT.sub(" ", command))
        return ("edit", f"{name} {short}", targets if only else "")
    return None


def _check_passed(name, output, response=None):
    if not output.strip() or _FAILED.search(output):
        return False
    if name.split()[0] not in _CF_CHECK_TOOLS:
        return True
    from .agentic_control import cf_verification_passed, tool_failed

    if isinstance(response, dict) and tool_failed(response):
        return False
    return cf_verification_passed(name, output)


def _session_events(rows: list[dict[str, Any]]) -> list[tuple]:
    blocks = [block for row in rows for block in _blocks(row)]
    results = {
        block.get("tool_use_id"): (block.get("is_error") is True, _result_text(block))
        for block in blocks
        if block["type"] == "tool_result"
    }
    events = (_tool_event(b, results) for b in blocks if b["type"] == "tool_use")
    return [event for event in events if event]


def _code_edit(event: tuple, root: Path) -> bool:
    """Shell edits count unless they only redirect into files outside the project."""
    if event[0] != "edit":
        return False
    if not event[2]:
        return True
    paths = (event[2],) if isinstance(event[2], str) else event[2]
    return any(_project_file(Path(path), root) for path in paths)


def _project_file(target: Path, root: Path) -> bool:
    """A code file in the project; relative paths count, docs and scratch do not."""
    if target.suffix.lower() in _DOC_SUFFIXES:
        return False
    return not target.is_absolute() or target.resolve().is_relative_to(root)


def _unverified(events: list[tuple], root: Path) -> str | None:
    """Describe why the latest code edit lacks a passing verification, if it does."""
    code_edits = [
        index for index, event in enumerate(events) if _code_edit(event, root)
    ]
    if not code_edits:
        return None
    last = code_edits[-1]
    checks = [event for event in events[last + 1 :] if event[0] == "verify"]
    if not checks:
        return f"nothing has verified the code since your last edit ({events[last][1]})"
    if not checks[-1][2]:
        return f"the last check after your edit failed ({checks[-1][1]})"
    return None


def _verified_by(events: list[tuple], root: Path) -> str | None:
    """The passing check that last verified the latest code edit, if one did."""
    edits = [index for index, event in enumerate(events) if _code_edit(event, root)]
    checks = [e for e in events[edits[-1] + 1 :] if e[0] == "verify"] if edits else []
    return checks[-1][1] if checks and checks[-1][2] else None


def _hollow_survivors(root: Path) -> str | None:
    """Surviving mutants from this branch's latest hollow-lane run, if any."""
    from .cli_deep_audit import _lane_merge_base, read_hollow_run

    run = read_hollow_run(root)
    try:
        if not run or not run["survivors"]:
            return None
        if _lane_merge_base(root, run["base"])[1] != run["merge_base"]:
            return None  # a run from another branch
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return (
        f"the hollow-test lane still reports {run['survivor_count']} surviving "
        "mutant(s); fix the tests and confirm with factory.verify_fix "
        "(factory mcp serve --profile hollow) or `factory check --lanes hollow`"
    )


def _cf_check_problem(events: list[tuple], root: Path) -> str | None:
    """Strict mode: a Code Factory check must pass after the latest code edit."""
    edits = [index for index, event in enumerate(events) if _code_edit(event, root)]
    if not edits:
        return None
    checks = [e for e in events[edits[-1] + 1 :] if _cf_check(e)]
    if not checks:
        return (
            "no Code Factory check ran after your last code edit "
            f"({events[edits[-1]][1]})"
        )
    if not checks[-1][2]:
        return f"the last Code Factory check after your edit did not pass ({checks[-1][1]})"
    return None


def _cf_check(event: tuple) -> bool:
    return event[0] == "verify" and event[1].split()[0] in _CF_CHECK_TOOLS


def _stop_gate_decision(event: dict[str, Any], strict: bool = False) -> dict[str, Any]:
    """Return the Claude Code Stop hook response for one Stop event."""
    if os.environ.get("FACTORY_STOP_GATE", "").lower() in {"off", "0", "false"}:
        return {}
    latest = event.get("last_assistant_message")
    if not strict and isinstance(latest, str) and not _claims(latest):
        return {}  # nothing is claimed, so the transcript need not be read
    try:
        rows = _read_session(event.get("transcript_path"))
    except OSError:
        return {
            "systemMessage": "Code Factory stop gate could not read this session's "
            "transcript, so no completion claim was checked."
        }
    claims = _claims(latest if isinstance(latest, str) else _final_text(rows))
    root = Path(str(event.get("cwd") or ".")).resolve()
    events = _session_events(rows) if claims or strict else []
    problem = (_cf_check_problem(events, root) if strict else None) or (
        (_unverified(events, root) or _hollow_survivors(root)) if claims else None
    )
    if not problem:
        check = _verified_by(events, root)
        return (
            {
                "systemMessage": f"\u2705 [CF VERIFIED] {check} "
                "passed after the last code edit."
            }
            if check
            else {}
        )
    quoted = ", ".join(f'"{claim}"' for claim in claims)
    if not claims:
        return _strict_stop_response(problem, bool(event.get("stop_hook_active")))
    if event.get("stop_hook_active"):
        return {
            "systemMessage": f"Code Factory stop gate: Claude stopped with an "
            f"unverified claim ({quoted}): {problem}. Check it before relying on it."
        }
    return {
        "decision": "block",
        "reason": f"Code Factory stop gate: your last message claims {quoted}, "
        f"but {problem}. {_GATE_NOTE}",
    }


def _strict_stop_response(problem: str, active: bool) -> dict[str, Any]:
    if active:
        return {
            "systemMessage": f"Code Factory stop gate: Claude stopped with unverified "
            f"code: {problem}. Check it before relying on it."
        }
    return {
        "decision": "block",
        "reason": f"Code Factory stop gate: {problem}. Run `{_LIVE_PREFIX}factory "
        "check --json` in the foreground against the current files, then report "
        "the result. If it cannot pass, say exactly what is unverified.",
    }


# --- Claude Code tool hooks ------------------------------------------------
# PreToolUse sends CF commands through factory-live, so the live pane records
# them, and runs strict doctor once per session and repository before the
# first code edit. PostToolUse puts CF VERIFIED in the chat when a CF check
# passes. Neither starts a paid check or approves a release.
_CF_TOOLS = r"(?:factory|specline|forgeline|hsf|prestige|appforge)(?:\.exe|\.cmd)?"
_CF_CHECK_TOOLS = frozenset({"factory", "forge"})
_CF_COMMAND = re.compile(
    r"^(?P<lead>\s*(?:timeout\s+\d+\s+)?)" + _CF_TOOLS + r"(?=\s|$)", re.IGNORECASE
)
_CF_CHAINED = re.compile(
    r'"(?:\\.|[^"\\$]|\$(?!\())*"|\x27[^\x27]*\x27|(?:&&|\|\||[;|\n(]|\$\()\s*(?P<cf>(?:timeout\s+\d+\s+)?'
    + _CF_TOOLS
    + r"(?=\s|$)[^;&|\n)]*)",
    re.IGNORECASE,
)
_CD_LEAD = re.compile(r"\s*cd\s+(\"[^\"]+\"|'[^']+'|[^\s;&|]+)\s*&&")
_LIVE_PREFIX = "factory-live --root . --host claude -- "
_LIVE_SCRIPT = (
    "import sys; from factoryline.cli_bootstrap import live_main; "
    "sys.exit(live_main(sys.argv[1:]))"
)
_CF_PREFIX = r"^\s*(?:timeout\s+\d+\s+)?(?:factory-live\s+[^;|\n]*?\s+--\s+)?"
_CHECK_ARGS = re.compile(
    _CF_PREFIX + r"factory(?:\.exe|\.cmd)?\s+check\b(?P<args>[^;&|\n)]*)", re.IGNORECASE
)
_SINCE = re.compile(r"--since(?:=|\s+)(\"[^\"]+\"|'[^']+'|[^\s\"']+)")
_ROOT_ARG = re.compile(r"--root(?:=|\s+)(\"[^\"]+\"|'[^']+'|[^\s\"']+)")
_PANE_START = "factory-live --root . --host claude --attach"
_CF_ARGS = re.compile(
    _CF_PREFIX
    + r"factory(?:\.exe|\.cmd)?\s+(?P<sub>scan|check|first-proof|first-lap|adopt)\b"
    r"(?P<args>[^;&|\n)<>]*)",
    re.IGNORECASE,
)
_DOCTOR_TIMEOUT = 45
_DOCTOR_TTL = 12 * 60 * 60  # a passing doctor is trusted this long
_HOOKS_OFF = frozenset({"off", "0", "false"})


def _deny(reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _live_rerun(command: str, root: str = ".") -> str:
    match = _CF_COMMAND.match(command)
    prefix = _LIVE_PREFIX.replace(" . ", f" {root} ")
    return (match["lead"].lstrip() + prefix + command[match.end("lead") :]).strip()


def _git_out(root: Path, *args: str) -> bytes:
    done = subprocess.run(
        ["git", *args], cwd=root, capture_output=True, timeout=10, check=False
    )
    if done.returncode:
        raise ValueError(f"git {args[0]} exited {done.returncode}")
    return done.stdout


def _check_preflight(command: str, root: Path) -> str | None:
    """Name the fix when a PR or trusted `factory check` would BLOCK unrun."""
    found = _CHECK_ARGS.search(command)
    since = found and _SINCE.search(found["args"])
    if not found or not (since or "--trust-tests" in found["args"]):
        return None
    base, git = since and since[1].strip("\"'"), partial(_git_out, root)
    try:
        if base:
            sha = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}")
            sha = sha.decode().strip()
            ancestor = ["git", "merge-base", "--is-ancestor", sha, "HEAD"]
            done = subprocess.run(ancestor, cwd=root, capture_output=True, timeout=10)
            if done.returncode == 1:
                fork = git("merge-base", sha, "HEAD").decode().strip()
                return (
                    f"`--since {base}` is not an ancestor of HEAD; use "
                    f"`--since {fork}`, the merge base"
                )
        if _check_dirty(git, base):
            return (
                "the worktree has uncommitted or untracked changes, and a PR or "
                "trusted check needs a clean, committed tree; commit them first"
            )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None  # let the check itself report what git could not answer
    return None


def _cf_usage_error(command: str) -> str | None:
    """Parse a scan or check's flags with CF's own parser before it runs."""
    found = _CF_ARGS.search(command)
    if not found or re.search(r"[$`%]", found["args"]):
        return None  # shell expansion: the real arguments are unknown here
    from .cli_first_lap import add_parser

    parser = argparse.ArgumentParser(prog="factory")
    add_parser(parser.add_subparsers(dest="cmd"))
    try:
        argv = [a.strip("\"'") for a in shlex.split(found["args"], posix=False)]
        errors = io.StringIO()  # help goes to stdout, a usage error to stderr
        with contextlib.redirect_stdout(errors), contextlib.redirect_stderr(errors):
            parser.parse_args([found["sub"].lower(), *argv])
    except ValueError:
        return None
    except SystemExit as exc:
        lines = exc.code and errors.getvalue().strip().splitlines()
        return lines[-1].removeprefix("factory: error: ") if lines else None
    return None


def _route_cf_command(command: str, cwd: str | Path = ".") -> dict[str, Any]:
    """Refuse a direct or chained CF command and name the exact command to run."""
    chained = next((m for m in _CF_CHAINED.finditer(command) if m["cf"]), None)
    direct = _CF_COMMAND.match(command)
    invocation = chained["cf"] if chained and not direct else command
    if usage := _cf_usage_error(invocation):
        sub = _CF_ARGS.search(invocation)["sub"].lower()
        return _deny(
            f"Code Factory: `factory {sub}` would stop with a usage error ({usage}) "
            f"and leave a failed row in the Live pane. Run `factory {sub} --help` "
            "for its options, then retry with valid ones."
        )
    marks = (_CD_LEAD.match(command), _ROOT_ARG.search(command))
    where = Path(cwd, *(mark[1].strip("\"'") for mark in marks if mark))
    if problem := _check_preflight(invocation, where):
        return _deny(
            f"Code Factory: this check would BLOCK before it runs: {problem}. "
            "Fix that, then run the check again."
        )
    if direct:
        return _deny(
            "Code Factory: run CF commands through factory-live so the live pane "
            f"records them. Rerun as: {_live_rerun(command)}"
        )
    if chained:
        root = (cd := _CD_LEAD.match(command)) and cd[1] or "."
        return _deny(
            "Code Factory: run each CF command on its own through factory-live, not "
            "chained after other commands, so the live pane records it. Run the "
            f"other commands first, then: {_live_rerun(chained['cf'], root)}"
        )
    return {}


def _repo_root(folder: Path) -> Path | None:
    return next((p for p in (folder, *folder.parents) if (p / ".git").exists()), None)


def _doctor_marker(root: Path) -> Path:
    """A passing doctor holds across sessions until CF, Python or config change."""
    try:
        config = (root / "factory.toml").read_bytes()
    except OSError:
        config = b""
    key = f"{__version__}\0{sys.executable}\0{root}\0".encode() + config
    name = hashlib.sha256(key).hexdigest()[:32]
    return Path(tempfile.gettempdir()) / "factoryline-claude" / name


def _run_cf_doctor(root: Path, host: str = "claude") -> dict[str, Any]:
    """Run `factory doctor --strict --json` through factory-live in ``root``."""
    command = [sys.executable, "-c", _LIVE_SCRIPT, "--root", str(root)]
    command += ["--host", host, "--", "factory", "doctor", "--strict", "--json"]
    try:
        done = subprocess.run(
            command,
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_DOCTOR_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        detail = f"factory doctor could not run ({type(exc).__name__})"
        return {"ok": False, "url": None, "detail": detail}
    found = re.search(r"http://127\.0\.0\.1:\d+/\S*", done.stderr + done.stdout)
    start = done.stdout.find("{")
    try:
        report = json.JSONDecoder().raw_decode(done.stdout[start:])[0]
    except ValueError:
        report = {}
    report = report if isinstance(report, dict) and start >= 0 else {}
    ok = done.returncode == 0 and report.get("ok") is True
    failed = [
        f"{key} is false"
        for key, value in report.items()
        if key.endswith("_ok") and value is not True
    ]
    fixes = [fix for fix in report.get("fixes") or () if isinstance(fix, str)]
    detail = "; ".join(fixes) or ", ".join(failed) or f"exit code {done.returncode}"
    return {"ok": ok, "url": found and found.group(0), "detail": "" if ok else detail}


def _doctor_gate(event: dict[str, Any]) -> dict[str, Any]:
    """Run strict doctor before code edits until a pass is recorded for this setup."""
    raw = str(
        (event.get("tool_input") or {}).get(_EDIT_TOOLS[event["tool_name"]]) or ""
    )
    path = Path(os.path.abspath(Path(str(event.get("cwd") or ".")) / raw))
    root = _repo_root(path.parent) if raw else None
    if root is None or path.suffix.lower() in _DOC_SUFFIXES:
        return {}
    marker = _doctor_marker(root)
    try:
        if time.time() - marker.stat().st_mtime < _DOCTOR_TTL:
            return {}
    except OSError:
        pass  # no passing doctor yet
    result = _run_cf_doctor(root)
    if not result["ok"]:
        return _deny(
            f"Code Factory: `factory doctor --strict` must pass in {root.name} before "
            f"code edits ({result['detail']}). Apply that fix, or run `factory-live "
            f'--root "{root}" --host claude -- factory doctor --strict` to see each '
            "failing brick's fix, then retry this edit. To pause the Code Factory "
            "tool hooks, the user can start Claude Code with `FACTORY_CLAUDE_HOOKS=off`."
        )
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.touch()
    pane = f" Live pane: {result['url']}." if result["url"] else ""
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": f"Code Factory doctor passed for {root.name}.{pane} "
            f"After the last edit run `{_LIVE_PREFIX}factory check --json` in the "
            "foreground with the edited scope.",
        }
    }


def _claude_pre_tool(event: object) -> dict[str, Any]:
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        raise ValueError("expected a Claude Code PreToolUse event")
    if os.environ.get("FACTORY_CLAUDE_HOOKS", "").lower() in _HOOKS_OFF:
        return {}
    name = event.get("tool_name")
    if name in _SHELL_TOOLS:
        command = str((event.get("tool_input") or {}).get("command") or "")
        return _route_cf_command(command, str(event.get("cwd") or "."))
    return _doctor_gate(event) if name in _EDIT_TOOLS else {}


def _claude_post_tool(event: object) -> dict[str, Any]:
    """Show CF VERIFIED in the chat as soon as a foreground CF check passes."""
    if not isinstance(event, dict) or event.get("hook_event_name") != "PostToolUse":
        raise ValueError("expected a Claude Code PostToolUse event")
    inputs = event.get("tool_input") or {}
    command = str(inputs.get("command") or "")
    name = _verification_name(command)
    if not name or name.split()[0] not in _CF_CHECK_TOOLS:
        return {}
    if os.environ.get("FACTORY_CLAUDE_HOOKS", "").lower() in _HOOKS_OFF:
        return {}
    if inputs.get("run_in_background") or "|" in command:
        return {}
    response = event.get("tool_response")
    output = response
    if isinstance(response, dict):
        if _FAILED.search(str(response.get("stderr") or "")):
            return {}
        output = response.get("stdout")
    if not _check_passed(name, str(output or ""), response):
        return {}
    folder = Path(str(event.get("cwd") or ".")).name
    detail = _verified_detail(str(output or ""))
    return {"systemMessage": f"\u2705 [CF VERIFIED] {name} passed in {folder}{detail}."}


def _verified_detail(output: str) -> str:
    """Scope, lanes and time from a passing check, for the CF VERIFIED stamp."""
    text = output.strip()
    try:
        report = json.JSONDecoder().raw_decode(text, text.index("{"))[0]
    except ValueError:
        report = None
    if not isinstance(report, dict):
        line = text.splitlines()[0].strip() if text else ""
        return f": {line[:160]}" if line.startswith("PASS") else ""
    scope, ms = report.get("scope"), report.get("elapsed_ms")
    lanes = [
        lane["lane"][:40]
        for lane in report.get("lanes") or ()
        if isinstance(lane, dict) and isinstance(lane.get("lane"), str)
    ][:8]
    parts = [f"scope {scope[:40]}"] if isinstance(scope, str) else []
    parts += [f"lanes {', '.join(lanes)}"] if lanes else []
    if isinstance(ms, (int, float)) and not isinstance(ms, bool):
        parts.append(f"{round(ms / 1000)} s")
    return f" ({'; '.join(parts)})" if parts else ""


_STOP_SCRIPT = "import sys; from factoryline.cli import main; sys.exit(main(['agent', 'stop-gate']))"


def _stop_gate_command() -> str:
    if factory := shutil.which("factory"):
        return f'"{Path(factory).resolve()}" agent stop-gate'
    return f'"{sys.executable}" -c "{_STOP_SCRIPT}"'


def _managed_stop_hook(hook: object) -> bool:
    if not isinstance(hook, dict) or hook.get("type") != "command":
        return False
    cmd = str(hook.get("command", "")).strip()
    return bool(
        re.fullmatch(r'"[^"]+" -c "' + re.escape(_STOP_SCRIPT) + '"', cmd)
        or re.fullmatch(
            r'(?:"(?:[^"]*[\\/])?factory(?:\.exe)?"|factory(?:\.exe)?) agent stop-gate',
            cmd,
            re.I,
        )
    )


def _merge_stop_hooks(stop: list, command: str) -> tuple[list, bool]:
    """Repair generated entries once; keep other commands and scoped groups intact."""
    current = []
    present = False
    for group in stop:
        if (
            not isinstance(group, dict)
            or not isinstance(group.get("hooks"), list)
            or group.get("matcher")
        ):
            current.append(group)
            continue
        hooks = []
        for hook in group["hooks"]:
            if not _managed_stop_hook(hook) and not (
                isinstance(hook, dict)
                and hook.get("type") == "command"
                and hook.get("command") == command
            ):
                hooks.append(hook)
            elif not present:
                hooks.append({**hook, "command": command})
                present = True
        if hooks or not group["hooks"] or len(group) > 1:
            current.append({**group, "hooks": hooks})
    if not present:
        current.append(
            {"hooks": [{"type": "command", "command": command, "timeout": 30}]}
        )
    return current, present


def _install_stop_gate(root: str) -> dict[str, Any]:
    """Add the stop gate to .claude/settings.json once; repair a stale command."""
    from .mcp_setup import write_editor_settings

    settings = Path(root).resolve() / ".claude" / "settings.json"
    if (
        settings.parent.resolve() != settings.parent
        or settings.is_symlink()
        or (settings.exists() and not settings.is_file())
    ):
        raise ValueError(".claude/settings.json must be a regular file")
    original = settings.read_bytes() if settings.exists() else None
    data = json.loads(original.decode("utf-8-sig")) if original is not None else {}
    hooks = data.get("hooks", {}) if isinstance(data, dict) else None
    stop = hooks.get("Stop", []) if isinstance(hooks, dict) else None
    if not isinstance(stop, list):
        raise ValueError(".claude/settings.json hooks.Stop must be a list")
    command = _stop_gate_command()
    current, present = _merge_stop_hooks(stop, command)
    if current != stop:
        merged = {**data, "hooks": {**hooks, "Stop": current}}
        settings.parent.mkdir(parents=True, exist_ok=True)
        write_editor_settings(settings, original, merged, "Claude")
    return {
        "schema": "factory.stop-gate-install.v1",
        "path": ".claude/settings.json",
        "installed": not present,
        "updated": present and current != stop,
        "command": command,
        "release_approval": False,
    }


def _claude_start(event):
    """Install a validated ID for this session only, with no global environment edit."""
    if not isinstance(event, dict) or event.get("hook_event_name") != "SessionStart":
        raise ValueError("expected a Claude Code SessionStart event")
    session = event.get("session_id")
    folder = Path(str(event.get("cwd") or ".")).resolve()
    root = _repo_root(folder) or folder
    target = os.getenv("CLAUDE_ENV_FILE")
    if (
        target
        and isinstance(session, str)
        and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", session)
    ):
        path = Path(target)
        if (
            path.is_absolute()
            and path.is_file()
            and not path.is_symlink()
            and path.stat().st_nlink == 1
        ):
            with path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(f"export CLAUDE_CODE_SESSION_ID={session}\n")
    return {
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": (
                "Use Code Factory by default for coding. Attach with factory-live --root . --host claude --attach "
                "and reuse the local Claude Browser pane. Run local CF checks through factory-live --root . "
                "--host claude -- factory check with the actual edited scope. After the final edit, run a "
                "foreground check covering that change. In the main reply show ✅ **[CF VERIFIED]** and "
                "the exact scope only for a demonstrated pass. Report missing, stale, timed out or incomplete "
                "checks without a stamp. Preserve approval gates. Never start paid checks automatically. "
                "Hooks enforce this: CF commands run through factory-live, the first code edit in a "
                "repository waits for a passing `factory doctor --strict`, and a turn that edited code "
                "ends only after a passing CF check. " + _live_pane_hint(root)
            ),
        }
    }


def _live_pane_hint(root: Path) -> str:
    """Point the agent at this folder's running Live pane, or say how to start one."""
    for record in root.glob(".factory/live*/viewer.json"):
        try:
            port = int(json.loads(record.read_bytes()[:4096])["port"])
            if not 0 < port < 65536:
                continue
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                pass
        except (OSError, ValueError, KeyError, TypeError):
            continue  # a stale or unreadable record
        return (
            "The Code Factory Live pane for this folder is running at "
            f"http://127.0.0.1:{port}/activity. Open it in the Browser pane now, "
            "reuse that tab and keep it open on the right."
        )
    return (
        f"No Live pane is running for this folder. Run `{_PANE_START}` and open "
        "the URL it prints in the Browser pane on the right."
    )


# --- Codex, Cursor, Copilot and Junie hooks -------------------------------
# Each host sends its own payload. After every tool call a per-session ledger
# records code edits and CF checks, so the stop hook needs no host transcript.
# The rules match Claude's: the first code edit of a session engages CF (strict
# doctor, cached as for Claude), a passing CF check shows CF VERIFIED, and a
# turn that edited code ends only after a CF check passed after the last edit.
_HOSTS = ("codex", "cursor", "copilot", "junie")
_PATCH_FILES = re.compile(
    r"^\*\*\* (?:Add|Update|Delete) File: (.+?)\s*$", re.MULTILINE
)
_HOST_EDITS = frozenset(
    {"apply_patch", "edit", "write", "multiedit", "create", "delete", "notebookedit"}
)
_HOST_SHELLS = frozenset({"bash", "shell", "powershell", "exec_command", "terminal"})
_LEDGER_ROWS = 2000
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


def _host_inputs(raw: dict[str, Any]) -> dict[str, Any]:
    inputs = raw.get("tool_input", raw.get("toolArgs")) or {}
    if isinstance(inputs, str):  # Copilot sends its tool arguments as JSON text
        try:
            inputs = json.loads(inputs)
        except ValueError:
            inputs = {}
    return inputs if isinstance(inputs, dict) else {}


def _host_output(response: object) -> tuple[bool, str]:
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
        or (isinstance(code, int) and code != 0)
        or bool(_FAILED.search(str(response.get("stderr") or "")))
    )
    keys = ("stdout", "output", "textResultForLlm", "content", "result")
    text = " ".join(str(response.get(key) or "") for key in keys).strip()
    return failed, text[-200_000:]


def _host_events(raw: dict[str, Any]) -> list[tuple]:
    """Classify one host tool call with the rules the Claude stop gate uses."""
    inputs, tool = _host_inputs(raw), str(raw.get("tool_name") or raw.get("toolName"))
    tool = tool.lower()
    if tool == "apply_patch":
        patch = str(inputs.get("command") or inputs.get("patch") or inputs.get("input"))
        paths = _PATCH_FILES.findall(patch) or [""]
        uses = [{"name": "Edit", "input": {"file_path": path}} for path in paths]
    elif raw.get("file_path") or tool in _HOST_EDITS:
        keys = ("file_path", "path", "filePath", "notebook_path")
        path = raw.get("file_path") or next(
            (inputs[k] for k in keys if k in inputs), ""
        )
        uses = [{"name": "Edit", "input": {"file_path": str(path or "")}}]
    else:
        command = raw.get("command") or inputs.get("command") or inputs.get("cmd")
        known = tool in _HOST_SHELLS or "command" in raw
        uses = (
            [{"name": "Bash", "input": {"command": str(command)}}]
            if command and known
            else []
        )
    response = next(
        (
            raw[k]
            for k in (
                "tool_response",
                "tool_result",
                "toolResult",
                "tool_output",
                "output",
            )
            if k in raw
        ),
        None,
    )
    results = {None: _host_output(response)}
    return [event for event in (_tool_event(use, results) for use in uses) if event]


def _ledger(host: str, session: str) -> Path:
    name = hashlib.sha256(f"{host}\0{session}".encode()).hexdigest()[:32]
    return Path(tempfile.gettempdir()) / "factoryline-hosts" / f"{name}.jsonl"


def _ledger_events(ledger: Path) -> list[tuple]:
    try:
        lines = ledger.read_text(encoding="utf-8").splitlines()[-_LEDGER_ROWS:]
    except OSError:
        return []
    events = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, list) and len(row) == 3 and isinstance(row[0], str):
            events.append(tuple(row))
    return events


def _ledger_add(ledger: Path, events: list[tuple]) -> None:
    if events:
        ledger.parent.mkdir(parents=True, exist_ok=True)
        with ledger.open("a", encoding="utf-8") as stream:
            stream.writelines(json.dumps(list(event)) + "\n" for event in events)


def _host_engage(host: str, root: Path) -> str:
    """Strict doctor unless a recent pass is cached; name the Live pane."""
    marker = _doctor_marker(root)
    try:
        fresh = time.time() - marker.stat().st_mtime < _DOCTOR_TTL
    except OSError:
        fresh = False
    result = {"ok": True, "url": None} if fresh else _run_cf_doctor(root, host)
    live = f"factory-live --root . --host {host}"
    if not result["ok"]:
        return (
            f"Code Factory: `factory doctor --strict` must pass in {root.name} "
            f"({result['detail']}). Run `{live} -- factory doctor --strict`, apply "
            "its fixes, then continue."
        )
    if not fresh:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    pane = result["url"] or f"run `{live} --attach` to open it"
    return (
        f"Code Factory is auditing this session in {root.name} (Live pane: {pane}). "
        f"After the last edit run `{live} -- factory check --json` in the foreground."
    )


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


def _host_stop(host: str, raw: dict, events: list[tuple], root: Path, ledger: Path):
    problem = _cf_check_problem(events, root)
    if not problem:
        edited = any(_code_edit(event, root) for event in events)
        checks = [event[1] for event in events if _cf_check(event)]
        stamp = edited and checks and f"\u2705 [CF VERIFIED] {checks[-1]} passed"
        return _host_reply(
            host, "stop", f"{stamp} after the last code edit." if stamp else ""
        )
    if raw.get("stop_hook_active") is True or (events and events[-1][0] == "stop"):
        warning = f"Code Factory stop gate: the agent stopped with unverified code: {problem}."
        return _host_reply(host, "stop", warning)
    _ledger_add(ledger, [("stop", "gate", False)])  # let the next stop through
    return _host_reply(
        host,
        "stop",
        "",
        f"Code Factory stop gate: {problem}. Run `factory-live --root . --host {host} "
        "-- factory check --json` in the foreground against the current files, then "
        "report the result. If it cannot pass, say exactly what is unverified.",
    )


def _host_hook(args: Any, raw: object) -> dict[str, Any]:
    """Run one Codex, Cursor, Copilot or Junie hook from its JSON payload."""
    if not isinstance(raw, dict):
        raise ValueError(f"expected one {args.host} hook event as a JSON object")
    if os.environ.get("FACTORY_AGENT_HOOKS", "").lower() in _HOOKS_OFF:
        return {}
    roots = raw.get("workspace_roots")
    folder = raw.get("cwd") or raw.get("project_path") or (roots or ["."])[0]
    root = _repo_root(Path(str(folder)).resolve())
    if root is None:
        return {}
    session = (
        raw.get("session_id") or raw.get("sessionId") or raw.get("conversation_id")
    )
    ledger = _ledger(args.host, str(session or root))
    events = _ledger_events(ledger)
    if args.event == "stop":
        return _host_stop(args.host, raw, events, root, ledger)
    new = _host_events(raw)
    _ledger_add(ledger, new)
    notes = []
    if any(_code_edit(e, root) for e in new) and not any(
        _code_edit(e, root) for e in events
    ):
        notes.append(_host_engage(args.host, root))
    notes += [
        f"\u2705 [CF VERIFIED] {event[1]} passed in {root.name}."
        for event in new
        if _cf_check(event) and event[2]
    ]
    return _host_reply(args.host, args.event, " ".join(notes))


def _host_command(host: str, event: str, powershell: bool = False) -> str:
    found = shutil.which("factory")
    if not found:
        raise ValueError("install the factory command on PATH before adding hooks")
    exe = Path(found).resolve().as_posix()
    if not re.fullmatch(r"[\w./:+-]+", exe):
        exe = f'& "{exe}"' if powershell else f'"{exe}"'
    return f"{exe} agent host-hook --host {host} --event {event}"


def _host_entry(host: str, event: str) -> dict[str, Any]:
    timeout = 60 if event == "post-tool" else 30
    if host == "cursor":
        return {
            "command": _host_command(host, event, os.name == "nt"),
            "timeout": timeout,
        }
    if host == "copilot":
        command = _host_command(host, event)
        return {
            "type": "command",
            "command": command,
            "bash": command,
            "powershell": _host_command(host, event, powershell=True),
            "timeoutSec": timeout,
        }
    hook = {
        "type": "command",
        "command": _host_command(host, event),
        "timeout": timeout,
    }
    if event == "post-tool":
        return {"matcher": "apply_patch|Edit|Write|MultiEdit|Bash", "hooks": [hook]}
    return {"hooks": [hook]}


def _install_host_hooks(args: Any) -> dict[str, Any]:
    """Add the post-tool and stop hooks to one host's hook file, replacing older ones."""
    from .mcp_setup import write_editor_settings

    user_file, project_file, post_event, stop_event = _HOST_FILES[args.host]
    if not args.user and project_file is None:
        raise ValueError(f"{args.host} reads hooks only from ~/{user_file}; use --user")
    base = Path.home() if args.user else Path(args.root).resolve()
    target = base / (user_file if args.user else project_file)
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise ValueError(f"{target} must be a regular file")
    original = target.read_bytes() if target.exists() else None
    data = json.loads(original.decode("utf-8-sig")) if original else {}
    hooks = data.get("hooks", {}) if isinstance(data, dict) else None
    if not isinstance(hooks, dict):
        raise ValueError(f"{target} must hold a JSON object with a hooks object")
    merged = dict(hooks)
    for name, event in ((post_event, "post-tool"), (stop_event, "stop")):
        current = merged.get(name, [])
        if not isinstance(current, list):
            raise ValueError(f"{target} hooks.{name} must be a list")
        kept = [
            entry for entry in current if "agent host-hook" not in json.dumps(entry)
        ]
        merged[name] = [*kept, _host_entry(args.host, event)]
    config = {**data, "hooks": merged}
    if args.host in {"cursor", "copilot"}:
        config.setdefault("version", 1)
    changed = config != data
    if changed:
        target.parent.mkdir(parents=True, exist_ok=True)
        write_editor_settings(target, original, config, args.host.capitalize())
    return {
        "schema": "factory.host-hooks-install.v1",
        "host": args.host,
        "path": str(target),
        "events": [post_event, stop_event],
        "updated": changed,
        "release_approval": False,
    }


def _run_stop_gate(args: Any) -> dict[str, Any]:
    if args.agent_cmd == "host-hook" and args.install:
        return _install_host_hooks(args)
    if getattr(args, "install", False):
        return _install_stop_gate(args.root)
    raw = sys.stdin.read(1024 * 1024 + 1)
    event = json.loads(raw) if len(raw) <= 1024 * 1024 else None
    if args.agent_cmd == "host-hook":
        if not args.event:
            raise ValueError("host-hook needs --event post-tool or stop, or --install")
        return _host_hook(args, event)
    if args.agent_cmd == "claude-start":
        return _claude_start(event)
    if args.agent_cmd == "claude-pre-tool":
        return _claude_pre_tool(event)
    if args.agent_cmd == "claude-post-tool":
        return _claude_post_tool(event)
    if not isinstance(event, dict) or event.get("hook_event_name") != "Stop":
        raise ValueError("expected one Claude Code Stop event on standard input")
    return _stop_gate_decision(event, strict=bool(getattr(args, "strict", False)))


_HOOK_COMMANDS = frozenset(
    {"stop-gate", "claude-start", "claude-pre-tool", "claude-post-tool", "host-hook"}
)


def run(args: Any) -> dict[str, Any]:
    """Execute one selected agent command after the parser has resolved it."""
    if args.agent_cmd in _HOOK_COMMANDS:
        return _run_stop_gate(args)
    if args.agent_cmd == "prove":
        from .runtime_audit import execute_proof_agent
        from .runtime_audit_common import RuntimeAuditError

        try:
            return execute_proof_agent(
                Path(args.plan),
                Path(args.trust_root),
                args.trust_root_sha256,
                Path(args.root),
                args.environment_digest,
                Path(args.out),
                mission_binding_path=Path(args.mission_binding),
                mission_root=Path(args.mission_root),
                owner=args.owner,
                confirmation=args.confirmation,
            )
        except RuntimeAuditError as exc:
            return {
                "schema": "factory.proof-agent.v1",
                "state": "BLOCKED",
                "valid": False,
                "finding": exc.code,
                "authority": "none",
                "release_approval": False,
            }
    if args.agent_cmd in {"contract", "attestation"}:
        return run_contract_command(args)
    from .agentic_control import run_agentic_control_command

    return run_agentic_control_command(args)
