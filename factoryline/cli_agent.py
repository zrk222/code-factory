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
import subprocess
import tempfile
import time
from functools import partial
from pathlib import Path
from typing import Any
import sys

from . import __version__
from .cli_wrap import add_contract_parsers, run_contract_command, unchanged_check
from .platform_adapters import (
    governor_host_event,
    run_governor_shadow_hook as _run_governor_shadow_hook,
)
from .repo_coordination import (
    _check_digest,
    _check_dirty,
    _check_git,
    _check_snapshot,
    _staged_blob_digests,
    workspace_path_without_links,
)
from .failure_guidance import (
    _remember_run,
    _repeat_guard,
    _unchanged_message,
    _running_check as _running_check,
)
from .ide_playbook import (
    _ASSEMBLY_HINT,
    _live_child,
    _live_module,
    _host_live_start,
    _cd_check_rerun,
    _blocks,
    _claude_prompt,
    _claude_start,
    _deny,
    _git_out,
    _runs_checks_directly,
    _edits_nothing,
    _REDIRECT,
    _shell_text,
    _without_heredocs,
    _HOSTS,
    _p0_decision,
    RepairInputError,
    record_repair,
    _failure_text,  # noqa: F401 - read by the runtime gate
    _open_failure,  # noqa: F401 - read by the runtime gate
    _open_failure_stop,
    _failed_check_label,
    _final_text,
    _host_inputs,
    _host_output,
    _PATCH_FILES,
    _HOST_EDITS,
    _HOST_SHELLS,
    _host_reply,
    _host_hooks_plan,
    _install_codex_plan_skill,
    _ledger,
    _ledger_add,
    _ledger_events,
    _repo_root,
    _stop_gate_plan,
    _verified_detail,
)

COMMAND_GROUP = "agent"
OWNER = "agent-governance"


def _note_not_run():
    """Record a refusal before execution, never a failed or successful stage."""
    live = _live_module()
    name = os.environ.get("FACTORY_LIVE_OPERATION", "")
    try:
        path = live._DIRECT.get() or live.live_directory(Path.cwd()) / name
        if live._OPERATION_FILE.fullmatch(path.name) and live.live_record(path):
            live.write_live_record(path.with_suffix(".current"), {"not_run": "usage"})
    except (OSError, ValueError):
        pass  # Without the note, Live keeps the exit as an open issue.


def add_parser(sub: Any) -> None:
    """Register the agent command family without loading verifier engines."""
    agent = sub.add_parser("agent", help="validate agent contracts and receipts")
    commands = agent.add_subparsers(dest="agent_cmd", required=True)
    add_contract_parsers(commands, _HOSTS)


# Stop hooks check transcript evidence after the last edit and never run commands.
# Repeated stops pass through with a visible warning to avoid loops.
_TRANSCRIPT_LIMIT = 64 * 1024 * 1024
_EDIT_TOOLS = dict.fromkeys(("Edit", "Write", "MultiEdit"), "file_path")
_EDIT_TOOLS["NotebookEdit"] = "notebook_path"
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
    r"\bfactory(?:\.exe|\.cmd)?\s+(?:check|scan|audit\s+(?:patterns|guard-paths|all|"
    r"fingerprint|security|evals|governance|workflows|data))\b|\bpytest\b|\b(?:npm|pnpm|yarn|bun)\s+"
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
    r"\bsed\s+(?:-[a-zA-Z]+\s+)*(?:-[a-zA-Z]*i|--in-place)|\btee\b|\bpatch\s+-|\bwrite_(?:text|bytes)\b"
    r"|(?<![<>0-9&|=-])>{1,2}(?!\s*(?:/dev/null|&|\$null\b|nul\b))\s*[\w./\"'$~\\-]"
    r"|\b(?:mv|cp|rm|rmdir|mkdir|touch|truncate)\s"
    r"|\bgit\s+(?:apply|am|checkout|switch|reset|merge(?!-(?:base|tree)\b)|pull|rebase|cherry-pick"
    r"|revert|restore|stash\s+(?:pop|apply))\b"
    r"|\b(?:Set-Content|Out-File|Add-Content|Remove-Item|New-Item|Move-Item"
    r"|Copy-Item)\b"
)
_STDERR_JOIN = re.compile(r"[ \t]+2>&1\s*$")  # keeps the exit code and the output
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
        content = "\n".join(
            str(item.get("text", "")) for item in content if isinstance(item, dict)
        )
    return str(content or "")[-200_000:]


def _verification_name(command: str) -> str | None:
    """Accept direct checks only. Never echo raw shell arguments into chat."""
    command = _STDERR_JOIN.sub("", command)
    if re.search(
        r"[\n\r;&\x60]|\|\||\$\(|(?:^|\s)(?:--help|-h|--version|--collect-only|--dry-run)\b",
        command,
    ):
        return None
    head = re.sub(
        r"^(?:timeout\s+\d+\s+)?(?:rtk\s+(?:proxy\s+)?)?"
        r'(?:(?:"[^"]*[\\/]|[^\s"]*[\\/])?factory-live(?:\.cmd|\.exe)?"?(?=\s)'
        r"[^|]*?\s--\s+)?",
        "",
        command.strip(),
    )
    head = re.sub(r"^(?:uv\s+run\s+|npx\s+|python(?:3(?:\.\d+)?)?\s+-m\s+)+", "", head)
    head = re.sub(r"^factoryline\.cli(?=\s)", "factory", head)
    match = _VERIFY.match(head)
    if not match:
        return None
    label = re.sub(r"(?i)^factory(?:\.exe|\.cmd)?", "factory", match.group(0).lower())
    tool = label.split()[0]
    return " ".join(label.split()) if tool in {"factory", "forge"} else tool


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
        if (
            not error
            and check_name == "factory check"
            and unchanged_check(output, _unchanged_message)
        ):
            return None
        passed = _check_passed(check_name, output) and not error
        clean = not (passed or error) and _found_nothing(check_name, output)
        kind = "audit" if check_name.startswith("factory audit ") else "verify"
        if clean and "|" not in command:
            kind = "clean"
        if check_name.split()[0] in _CF_CHECK_TOOLS and not passed:
            check_name = _failed_check_label(check_name, output)
        return (kind, check_name, passed and "|" not in command)
    if _edits_nothing(command, _MUTATE):
        return None
    if _MUTATE.search(text := _shell_text(command)):
        targets = tuple(target.strip("\"'") for target in _REDIRECT.findall(text))
        only = targets and not _MUTATE.search(_REDIRECT.sub(" ", text))
        return ("edit", f"{name} {short}", targets if only else "")
    return None


def _found_nothing(name: str, output: str) -> bool:
    """A `factory check` that reported NO_CHANGES, which verifies no code."""
    with contextlib.suppress(ValueError, AttributeError, RecursionError):
        report = json.loads(output[output.find("{") :])
        return name == "factory check" and report.get("verdict") == "NO_CHANGES"
    return False


def _repo_untouched(edit: tuple, root: Path) -> bool:
    """A shell edit that left no tracked, untracked or unpushed change behind."""
    if edit[2] or edit[1].split()[0] not in _SHELL_TOOLS:
        return False  # an editor tool, or a redirect into a project file
    git = partial(_git_out, root)
    with contextlib.suppress(OSError, ValueError, subprocess.SubprocessError):
        ahead = git("rev-list", "-n1", "HEAD", "--not", "--remotes")
        return not (ahead or _check_dirty(git, "HEAD"))
    return False


def _check_passed(name, output, response=None):
    if not output.strip():
        return False
    if name.split()[0] not in _CF_CHECK_TOOLS:
        return not _FAILED.search(output)
    from .agentic_control import cf_verification_passed, tool_failed

    if isinstance(response, dict) and tool_failed(response):
        return False
    return cf_verification_passed(name, output)


_JS_SUFFIXES = (".js", ".mjs", ".cjs")


def _js_edits(root, events):
    """Include shell changes even when the command gives no literal target."""
    edits = {}
    shell = False
    for index, event in enumerate(events):
        if not _code_edit(event, root):
            continue
        shell |= event[1].split()[0] in _SHELL_TOOLS
        for path in (event[2],) if isinstance(event[2], str) else event[2]:
            if Path(path).suffix.lower() in _JS_SUFFIXES:
                with contextlib.suppress(ValueError):
                    edits[(root / path).relative_to(root).as_posix()] = index
    if edits or shell:
        try:
            status = _check_git(
                root,
                time.monotonic() + 5,
                "status",
                "--porcelain=v1",
                "-z",
                "--no-renames",
                "--untracked-files=all",
                "--",
                *(":(icase)*" + suffix for suffix in _JS_SUFFIXES),
            )
            edits.update(
                (row[3:].decode(), len(events)) for row in status.split(b"\0") if row
            )
        except (ValueError, OSError):
            edits[""] = len(
                events
            )  # unreadable scope cannot prove an unidentified edit
    return edits


def _js_worktree_matches(root, inputs):
    for name, digest in inputs.items():
        path = workspace_path_without_links(root, Path(name))
        if not path.is_file() or path.stat().st_size > 262144:
            return False
        with path.open("rb") as stream:
            if hashlib.sha256(stream.read(262145)).hexdigest() != digest:
                return False
    return True


def _js_receipt(output):
    report = json.loads(output[output.index("{") :])
    if report.get("scope") != "staged" or report.get("schema") != "factory.check.v1":
        raise ValueError("Expected staged check")
    _check_digest(report, "receipt_sha256")
    (scan,) = [lane for lane in report["lanes"] if lane.get("lane") == "scan"]
    js = scan["javascript"]
    if scan.get("omitted") != 0 or js.get("profile") != "isolated-syntax-check":
        raise ValueError("Incomplete JavaScript evidence")
    paths = set(report["snapshot"]["paths"])
    names = {p for p in paths if Path(p).suffix.lower() in _JS_SUFFIXES}
    if (
        len(names) > 32
        or names != js["inputs"].keys()
        or (names != paths and scan.get("complete") is not True)
    ):
        raise ValueError("Incomplete staged coverage")
    return report["snapshot"], js["inputs"]


def _committed_js(root, missing, edits, checks, head, deadline):
    """Earlier receipts cover only unchanged, committed bytes after the last edit."""
    covered = {}
    for index, output in reversed(checks):
        with contextlib.suppress(ValueError, TypeError, LookupError, RecursionError):
            snapshot, inputs = _js_receipt(output)
            if snapshot["head"] != head:
                covered.update(
                    {p: inputs[p] for p in missing & inputs.keys() if edits[p] < index}
                )
                missing -= covered.keys()
        if not missing:
            break
    if missing or not _js_worktree_matches(root, covered):
        return False
    raw = _check_git(
        root, deadline, "--literal-pathspecs", "ls-tree", "-z", head, "--", *covered
    )
    rows = []
    for entry in raw.split(b"\0")[:-1]:
        meta, path = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if mode in (b"100644", b"100755") and kind == b"blob":
            rows.append((path.decode(), oid.decode()))
    hashes = _staged_blob_digests(root, deadline, rows, 262144, 32 * 262144)
    return covered == {path: hashes[oid] for path, oid in rows}


def _current_js_check(root, output, edits, checks):
    """Bind Claude's staged JS proof to both the index and the edited paths."""
    with contextlib.suppress(
        OSError, ValueError, TypeError, LookupError, RecursionError
    ):
        reported, inputs = _js_receipt(output)
        deadline, rows = time.monotonic() + 5, []
        snapshot = _check_snapshot(root, deadline, None, False, rows)
        if snapshot != reported:
            return False
        missing = edits.keys() - inputs.keys()
        if missing and not _committed_js(
            root, missing, edits, checks, snapshot["head"], deadline
        ):
            return False
        selected = [(path, oid) for path, oid in rows if path in inputs]
        hashes = _staged_blob_digests(root, deadline, selected, 262144, 32 * 262144)
        return inputs == {
            path: hashes[oid] for path, oid in selected
        } and _js_worktree_matches(root, inputs)
    return False


def _session_events(rows: list[dict[str, Any]], root=None) -> list[tuple]:
    blocks = [block for row in rows for block in _blocks(row)]
    results = {
        block.get("tool_use_id"): (block.get("is_error") is True, _result_text(block))
        for block in blocks
        if block["type"] == "tool_result"
    }
    events, last, checks = [], None, []
    for block in blocks:
        if block["type"] != "tool_use" or not (event := _tool_event(block, results)):
            continue
        if _cf_check(event) or event[0] == "clean":
            last = (len(events), results.get(block.get("id"), (True, ""))[1])
            if event == ("verify", "factory check", True):
                checks.append(last)
        events.append(event)
    if root and last and events[last[0]][2] and (edits := _js_edits(root, events)):
        kind, name, _ = events[last[0]]
        if name != "factory check" or not _current_js_check(
            root, last[1], edits, checks[:-1]
        ):
            events[last[0]] = (kind, name, False)
    return events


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
    last = events[edits[-1]]
    checks = [e for e in events[edits[-1] + 1 :] if _cf_check(e) or e[0] == "clean"]
    if not checks:
        return f"{_NO_CF_CHECK} ({last[1]})"
    if checks[-1][0] == "clean" and not _repo_untouched(last, root):
        return f"the last Code Factory check found nothing to check, not your edit ({last[1]})"
    if checks[-1][0] != "clean" and not checks[-1][2]:
        return f"the last Code Factory check after your edit did not pass ({checks[-1][1]})"
    return None


def _cf_check(event: tuple) -> bool:
    return event[0] == "verify" and event[1].split()[0] in _CF_CHECK_TOOLS


def _stop_gate_decision(event: dict[str, Any], strict: bool = False) -> dict[str, Any]:
    """Return the Claude Code Stop hook response for one Stop event."""
    if stop := _open_failure_stop(event, "claude"):
        return stop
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
    events = _session_events(rows, root if strict else None) if claims or strict else []
    problem = (_cf_check_problem(events, root) if strict else None) or (
        (_unverified(events, root) or _hollow_survivors(root)) if claims else None
    )
    shadow = _governor_hook(
        event, "stop_gate", failure_sig=(problem or "")[:120], record_certificate=True
    )
    if shadow.get("enforced"):
        return {"decision": "block", "reason": shadow["message"]}
    if not problem:
        if shadow.get("message"):
            return _governor_reply(shadow, {})
        check = _verified_by(events, root)
        return (
            {
                "systemMessage": f"\u2705 [CF VERIFIED] {check} passed after the last code edit."
            }
            if check
            else {}
        )
    problem += " " + shadow["message"] if shadow.get("message") else ""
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
# A failed check admits diagnostics, declared repair files and verification.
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
_CF_ARGS = re.compile(
    _CF_PREFIX
    + r"factory(?:\.exe|\.cmd)?\s+(?P<sub>scan|check|first-proof|first-lap|adopt)\b"
    r"(?P<args>[^;&|\n)<>]*)",
    re.IGNORECASE,
)
_DOCTOR_TIMEOUT = 45
_DOCTOR_TTL = 12 * 60 * 60  # a passing doctor is trusted this long
_NO_CF_CHECK = "no Code Factory check ran after your last code edit"
_HOOKS_OFF = frozenset({"off", "0", "false"})


def _live_rerun(command: str, root: str = ".") -> str:
    match = _CF_COMMAND.match(command)
    prefix = _LIVE_PREFIX.replace(" . ", f" {root} ")
    return (match["lead"].lstrip() + prefix + command[match.end("lead") :]).strip()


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
    found = _CF_ARGS.search(re.sub(r"\s\d>{1,2}(?=[&\s/\w])", " >", command))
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
    command = _without_heredocs(command)
    chained = next((m for m in _CF_CHAINED.finditer(command) if m["cf"]), None)
    direct = _CF_COMMAND.match(command)
    invocation = chained["cf"] if chained and not direct else command
    if usage := _cf_usage_error(invocation):
        sub = _CF_ARGS.search(invocation)["sub"].lower()
        return _deny(
            f"Code Factory: `factory {sub}` would stop with a usage error ({usage}). "
            f"Run `factory {sub} --help` "
            "for its options, then retry with valid ones."
        )
    found = _CHECK_ARGS.search(invocation)
    own = _ROOT_ARG.search(found["args"]) if found else None
    marks = (_CD_LEAD.match(command), own or _ROOT_ARG.search(command))
    where = Path(cwd, *(mark[1].strip("\"'") for mark in marks if mark))
    if problem := _check_preflight(invocation, where):
        return _deny(
            f"Code Factory: this check would BLOCK before it runs: {problem}. "
            "Fix that, then run the check again."
        )
    if rerun := _cd_check_rerun(command):
        return _deny(
            "Code Factory: a check after `cd` is not counted, because the gate cannot "
            f"tell which folder it covered. Run it alone: {rerun}"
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


def _ensure_doctor(root: Path, *hosts: str) -> tuple[bool, dict[str, Any]]:
    marker = _doctor_marker(root)
    try:
        fresh = time.time() - marker.stat().st_mtime < _DOCTOR_TTL
    except OSError:
        fresh = False
    result = {"ok": True, "url": None} if fresh else _run_cf_doctor(root, *hosts)
    if not fresh and result["ok"]:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    return fresh, result


def _doctor_gate(event: dict[str, Any]) -> dict[str, Any]:
    """Run strict doctor before code edits until a pass is recorded for this setup."""
    key = _EDIT_TOOLS[event["tool_name"]]
    raw = str((event.get("tool_input") or {}).get(key) or "")
    path = Path(os.path.abspath(Path(str(event.get("cwd") or ".")) / raw))
    root = _repo_root(path.parent) if raw else None
    if root is None or path.suffix.lower() in _DOC_SUFFIXES:
        return {}
    fresh, result = _ensure_doctor(root)
    if fresh:
        return {}
    if not result["ok"]:
        return _deny(
            f"Code Factory: `factory doctor --strict` must pass in {root.name} before "
            f"code edits ({result['detail']}). Apply that fix, or run `factory-live "
            f'--root "{root}" --host claude -- factory doctor --strict` to see each '
            "failing brick's fix, then retry this edit. To pause the Code Factory "
            "tool hooks, the user can start Claude Code with `FACTORY_CLAUDE_HOOKS=off`."
        )
    pane = f" Live pane: {result['url']}." if result["url"] else ""
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": f"Code Factory doctor passed for {root.name}.{pane} "
            f"After the last edit run `{_LIVE_PREFIX}factory check --json` in the "
            "foreground with the edited scope." + _ASSEMBLY_HINT,
        }
    }


def _cf_check_first(event: dict[str, Any], command: str) -> dict[str, Any]:
    """Refuse direct tests and linters until CF has checked the latest code edit."""
    if not _runs_checks_directly(command):
        return {}
    problem, root = "", Path(str(event.get("cwd") or ".")).resolve()
    with contextlib.suppress(OSError):
        events = _session_events(_read_session(event.get("transcript_path")))
        problem = _cf_check_problem(events, root) or ""
    if not problem.startswith(_NO_CF_CHECK):
        return {}
    return _deny(
        f"Code Factory: {problem}. Run `{_LIVE_PREFIX}factory check --json` first; on a "
        "commit, `--since BASE --trust-tests` runs the tests. Direct runs work after it."
    )


def _governor_hook(event, phase, **options):
    result = governor_host_event(_run_governor_shadow_hook, event, phase, **options)
    verdict = result.get("advisory_verdict")
    if verdict in {"DENY", "HALT"} or result.get("enforced"):
        repair = (
            "Stop the repeated attempt. Review the failing step with the owner."
            if verdict == "HALT"
            else "Check the affected paths and policy before retrying the operation."
        )
        result.setdefault("message", f"Code Factory Governor {verdict}. {repair}")
    return result


def _governor_reply(shadow, reply):
    if message := shadow.get("message"):
        prior = reply.get("systemMessage", "")
        return {**reply, "systemMessage": f"{prior} {message}".strip()}
    return reply


def _claude_pre_tool(event: object) -> dict[str, Any]:
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        raise ValueError("expected a Claude Code PreToolUse event")
    name = event.get("tool_name")
    guard = _p0_decision(event, "claude", Path(event.get("cwd") or ".").resolve())
    off = os.environ.get("FACTORY_CLAUDE_HOOKS", "").lower() in _HOOKS_OFF
    if off or "permissionDecision" in guard.get("hookSpecificOutput", {}):
        return guard
    shadow = {}
    if name in _EDIT_TOOLS or name in _SHELL_TOOLS:
        shadow = _governor_hook(event, "pre_tool_use")
        if shadow.get("enforced"):
            return _deny(shadow["message"])
    if name in _SHELL_TOOLS:
        command = str((event.get("tool_input") or {}).get("command") or "")
        routed = _route_cf_command(command, str(event.get("cwd") or "."))
        return _governor_reply(
            shadow,
            (
                routed
                or _cf_check_first(event, command)
                or guard
                or _repeat_guard(event, _verification_name(command))
            ),
        )
    return _governor_reply(
        shadow, (_doctor_gate(event) if name in _EDIT_TOOLS else {}) or guard
    )


def _claude_post_tool(event: object) -> dict[str, Any]:
    """Show CF VERIFIED in the chat as soon as a foreground CF check passes."""
    if not isinstance(event, dict) or event.get("hook_event_name") != "PostToolUse":
        raise ValueError("expected a Claude Code PostToolUse event")
    inputs = event.get("tool_input") or {}
    command = str(inputs.get("command") or "")
    name = _verification_name(command)
    off = os.environ.get("FACTORY_CLAUDE_HOOKS", "").lower() in _HOOKS_OFF
    if off or event.get("tool_name") not in _SHELL_TOOLS:
        return {}
    failed, fail_line = _host_output(event.get("tool_response"), _FAILED)
    shadow = _governor_hook(
        event, "post_tool_use", failure_sig=fail_line[:120] if failed else ""
    )
    if alert := _open_failure_stop(event, "claude", post=True):
        return _governor_reply(shadow, alert)
    if shadow.get("message"):
        return _governor_reply(shadow, {})
    if not name or failed:
        return {}
    _remember_run(event, name, _check_passed)
    background = inputs.get("run_in_background")
    if name.split()[0] not in _CF_CHECK_TOOLS or background or "|" in command:
        return {}
    response = event.get("tool_response")
    output = response.get("stdout") if isinstance(response, dict) else response
    if not _check_passed(name, str(output or ""), response):
        return {}
    folder = Path(str(event.get("cwd") or ".")).name
    detail = _verified_detail(str(output or ""))
    message = f"\u2705 [CF VERIFIED] {name} passed in {folder}{detail}."
    if name.startswith("factory audit "):
        return _host_reply("claude", "post-tool", message)
    return {"systemMessage": message}


def _host_events(raw: dict[str, Any]) -> list[tuple]:
    """Classify one host tool call with the rules the Claude stop gate uses."""
    inputs = _host_inputs(raw)
    tool = str(raw.get("tool_name") or raw.get("toolName")).lower()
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
        known = tool in _HOST_SHELLS or (tool == "none" and "command" in raw)
        shell = {
            "command": str(command),
            "run_in_background": inputs.get("run_in_background"),
        }
        uses = [{"name": "Bash", "input": shell}] if command and known else []
    keys = "tool_response tool_result toolResult tool_output output".split()
    response = next((raw[k] for k in keys if k in raw), None)
    results = {None: _host_output(response, _FAILED)}
    return [event for event in (_tool_event(use, results) for use in uses) if event]


def _host_engage(host: str, root: Path) -> str:
    """Strict doctor unless a recent pass is cached; name the Live pane."""
    _, result = _ensure_doctor(root, host)
    live = f"factory-live --root . --host {host}"
    if not result["ok"]:
        return (
            f"Code Factory: `factory doctor --strict` must pass in {root.name} "
            f"({result['detail']}). Run `{live} -- factory doctor --strict`, apply "
            "its fixes, then continue."
        )
    pane = result["url"] or f"run `{live} --attach` to open it"
    return (
        f"Code Factory is auditing this session in {root.name} (Live pane: {pane}). "
        f"After the last edit run `{live} -- factory check --json` in the foreground."
        + _ASSEMBLY_HINT
    )


def _host_stop(host: str, raw: dict, events: list[tuple], root: Path, ledger: Path):
    problem = _cf_check_problem(events, root)
    if not problem:
        edited = any(_code_edit(event, root) for event in events)
        checks = [e for e in events if _cf_check(e) or e[0] == "clean"]
        passed = edited and checks and checks[-1][0] == "verify" and checks[-1][2]
        stamp = passed and f"\u2705 [CF VERIFIED] {checks[-1][1]} passed"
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
    roots = raw.get("workspace_roots")
    folder = raw.get("cwd") or raw.get("project_path") or (roots or ["."])[0]
    path = Path(str(folder)).resolve()
    if args.event == "pre-tool":
        return _p0_decision(raw, args.host, path)
    if args.event == "stop" and (
        stop := _open_failure_stop({**raw, "cwd": folder}, args.host)
    ):
        return stop
    if os.environ.get("FACTORY_AGENT_HOOKS", "").lower() in _HOOKS_OFF:
        return {}
    root = _live_child(path) or _repo_root(path)
    if root is None:
        return {}
    session = (
        raw.get("session_id") or raw.get("sessionId") or raw.get("conversation_id")
    )
    if args.event == "start":
        return _host_live_start(root, args.host, session)
    ledger = _ledger(args.host, f"{os.path.normcase(root)}\0{session or ''}")
    events = _ledger_events(ledger)
    if args.event == "stop":
        return _host_stop(args.host, raw, events, root, ledger)
    new = _host_events(raw)
    _ledger_add(ledger, new)
    if alert := _open_failure_stop({**raw, "cwd": folder}, args.host, post=True):
        return alert
    notes = []
    if any(_code_edit(e, root) for e in new) and not any(
        _code_edit(e, root) for e in events
    ):
        notes.append(_host_engage(args.host, root))
    notes += [
        f"\u2705 [CF VERIFIED] {event[1]} passed in {root.name}."
        for event in new
        if (_cf_check(event) or event[0] == "audit") and event[2]
    ]
    return _host_reply(args.host, args.event, " ".join(notes))


def _install_settings(plan: tuple) -> dict[str, Any]:
    """Write one planned hook settings file; mcp_setup loads only to install."""
    from .mcp_setup import write_editor_settings

    target, original, config, editor, report = plan
    if report.get("host") == "codex":
        report["plan_skill"] = _install_codex_plan_skill(target.parent.parent)
        report["updated"] |= report["plan_skill"]["updated"]
    if config is not None:
        target.parent.mkdir(parents=True, exist_ok=True)
        write_editor_settings(target, original, config, editor)
    return report


def _install_stop_gate(root: str) -> dict[str, Any]:
    return _install_settings(_stop_gate_plan(root))


def _run_stop_gate(args: Any) -> dict[str, Any]:
    if getattr(args, "host", None) == "opencode" and (
        args.install or args.event != "pre-tool"
    ):
        raise ValueError("OpenCode supports --event pre-tool through its plugin")
    if args.agent_cmd == "host-hook" and args.install:
        try:
            return _install_settings(_host_hooks_plan(args))
        except (ValueError, OSError) as exc:
            raise SystemExit(str(exc)) from None
    if getattr(args, "install", False):
        return _install_stop_gate(args.root)
    raw = sys.stdin.read(1024 * 1024 + 1)
    event = json.loads(raw) if len(raw) <= 1024 * 1024 else None
    if args.agent_cmd == "host-hook":
        if not args.event:
            raise ValueError("host-hook needs --event or --install")
        return _host_hook(args, event)
    claude = (_claude_start, _claude_prompt, _claude_pre_tool, _claude_post_tool)
    if hook := dict(zip(_CLAUDE_COMMANDS, claude)).get(args.agent_cmd):
        return hook(event)
    if not isinstance(event, dict) or event.get("hook_event_name") != "Stop":
        raise ValueError("expected one Claude Code Stop event on standard input")
    return _stop_gate_decision(event, strict=bool(getattr(args, "strict", False)))


_CLAUDE_COMMANDS = "claude-start claude-prompt claude-pre-tool claude-post-tool".split()
_HOOK_COMMANDS = frozenset({"stop-gate", "host-hook", *_CLAUDE_COMMANDS})


def run(args: Any) -> dict[str, Any]:
    """Execute one selected agent command after the parser has resolved it."""
    if args.agent_cmd == "repair":
        try:
            correction = getattr(args, "correct_protected", None)
            if correction and (
                len(correction) != 1
                or not _live_module().protected_repair_pin(
                    str(Path.cwd()), *correction[0]
                )
            ):
                raise RepairInputError("Expected a prior reference and protected path.")
            return record_repair(args.failure, args.paths)
        except RepairInputError as exc:
            _note_not_run()
            print(f"Repair declaration refused. {exc}", file=sys.stderr)
            raise SystemExit(2) from None
    if args.agent_cmd in _HOOK_COMMANDS:
        return _run_stop_gate(args)
    if args.agent_cmd == "prove":
        from .runtime_audit import RuntimeAuditError, execute_proof_agent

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
