"""Vendor-neutral, low-vocabulary onboarding map for IDEs and coding agents.

It also writes the hook entries that wire Code Factory into each agent host
and keeps the per-session hook ledger that ``cli_agent`` reads.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .failure_guidance import _deny, _failure_text, _ledger, _ledger_add
from .failure_guidance import _ledger_events

SUPPORTED_JOURNEYS = ("solo", "team", "enterprise")


class AdoptionGuideError(ValueError):
    """A stable refusal for an unsupported adoption journey."""

    code = "E_GUIDE_JOURNEY"


ADOPTION_JOURNEYS = (
    {
        "id": "solo",
        "label": "Individual developer",
        "question": "Can this test actually fail?",
        "problem": "AI-generated tests can stay green even when the behavior they claim to protect is missing.",
        "first_command": "factory first-proof --root . --mine",
        "primary": True,
        "maturity": "locally_verified_core",
        "verification": [
            "tests/test_adoption.py",
            "tests/test_e2e_proof.py",
            "tests/test_adoption_guide.py",
        ],
        "expected_local_evidence": "One of your tests run against a deliberately broken copy of the function it calls: caught or missed, the exact line, and the fix to make.",
        "next_safe_action": "Add the missing assertion, re-check it with your project tests and factory first-proof --test <file>::<test>, then check each PR with --since origin/main. Run factory scan --root . for security findings.",
        "authority_boundary": "First Proof runs tests in temporary copies; your files are not changed. factory scan runs applicable local checks and authorized configured workers. Use --static-only for Python source checks without workers; neither mode grants release approval.",
    },
    {
        "id": "team",
        "label": "Engineering team",
        "question": "Did the agent build what we asked for?",
        "problem": "An agent summary does not prove the exact file delta matched the original intent or that its tests could detect failure.",
        "first_command": "factory oracle status --root .",
        "primary": False,
        "maturity": "controlled_pilot",
        "verification": [
            "tests/test_oracle_firewall.py",
            "tests/test_evidence_supply_line.py",
            "tests/test_continuity.py",
        ],
        "expected_local_evidence": "A source-bound intent chain, observed file delta, independent validation, and explicit review state.",
        "next_safe_action": "Seal the original intent before the next coding run, then observe that admitted run with factory wrap.",
        "authority_boundary": "Agents cannot approve intent, weaken a blocking gate, change scope, or grant release authority.",
    },
    {
        "id": "enterprise",
        "label": "Enterprise evaluator",
        "question": "Can we govern agent work without trusting the agent's story?",
        "problem": "Teams need reviewable evidence, policy boundaries, and expiring authority without turning governance into hidden automation.",
        "first_command": "factory graph ops --root . --json",
        "primary": False,
        "maturity": "reference_pilot",
        "verification": [
            "tests/test_enterprise_enforcement.py",
            "tests/test_graph_ops.py",
        ],
        "expected_local_evidence": "A read-only source-to-decision graph with blockers, unknowns, receipts, and retained human authority.",
        "next_safe_action": "Run a controlled pilot on one repository and one reviewed workflow before considering broader enforcement.",
        "authority_boundary": "The guide and Graph Ops do not execute, approve, publish, deploy, sign, message, or access credentials.",
    },
)


def adoption_guide(journey: str | None = None) -> dict[str, Any]:
    """Return the three read-only adoption journeys or one selected journey."""
    if journey is not None and journey not in SUPPORTED_JOURNEYS:
        supported = ", ".join(SUPPORTED_JOURNEYS)
        raise AdoptionGuideError(
            f"unsupported journey {journey!r}; choose one of: {supported}"
        )
    selected = [
        dict(item)
        for item in ADOPTION_JOURNEYS
        if journey is None or item["id"] == journey
    ]
    return {
        "schema": "factory.adoption-guide.v1",
        "marker": "TEAM_GUIDE_RENDERED"
        if journey == "team"
        else "ADOPTION_GUIDE_RENDERED",
        "action_summary": "Choose one question, see the smallest safe workflow, and keep advanced controls hidden until needed.",
        "recommended": "solo",
        "selected_journey": journey,
        "journeys": selected,
        "triggered_capabilities": [
            {
                "id": "mobile_delivery",
                "label": "AppForge",
                "when": "The work explicitly includes mobile release preparation.",
                "maturity": "candidate_bound_preflight",
                "boundary": "Surfaces candidate-bound evidence and avoidable gaps; it does not guarantee store approval.",
            }
        ],
        "actions_executed": False,
        "action_count": 0,
        "authority": {
            "execution": False,
            "approval": False,
            "publication": False,
            "deployment": False,
            "credential_access": False,
        },
        "claim_boundary": "Read-only guidance. It does not run tests or agents, control an IDE, or change local or provider state.",
        "battle_testing": "No independent production-scale or adoption claim is made by this guide; inspect the linked tests and run a bounded pilot.",
    }


PLAYBOOK = (
    {
        "id": "quality_harness",
        "when": "Substantial full-stack code or a product-facing UI is being built, refactored, or prepared for release review.",
        "use": "Full-Stack Code & UX Harness",
        "outcome": "bound architecture, production, accessibility, interaction and ethical-UX evidence plus six human judgments; not certification",
        "next": "factory quality-harness template --ui --out .factory/quality-harness/manifest.json",
    },
    {
        "id": "deep_audit",
        "when": "Independent analyzer reports exist for nested defects, leaks or risky code paths.",
        "use": "Deep audit evidence review",
        "outcome": "signed-rule evaluation, canary checks and prioritized repair guidance; not release approval",
        "next": "factory.deep_audit_status",
    },
    {
        "id": "start",
        "when": "Before changing code or when intent is unclear.",
        "use": "Intake Grill + SpecLine",
        "outcome": "reviewable intent, forbidden outcomes, and approved gates",
        "next": "factory.intake_status",
    },
    {
        "id": "prove",
        "when": "After an agent changes implementation or tests.",
        "use": "First Proof + Oracle Firewall",
        "outcome": "tests challenged and oracle weakening surfaced",
        "next": "factory.verifier_status",
    },
    {
        "id": "challenge",
        "when": "A change is risky, autonomous, or release-bound.",
        "use": "Gauntlet + independent challenge lane",
        "outcome": "counterfactual cases without changing production code",
        "next": "factory.gauntlet_status",
    },
    {
        "id": "runtime_assurance",
        "when": "A service, workflow, API, database, tenant boundary, or performance-sensitive change is release-bound.",
        "use": "Six-lane Runtime Assurance",
        "outcome": "stateful, tenant, recovery, compatibility, migration, performance, and memory-retention evidence with exact repair actions",
        "next": "factory.runtime_audit_status",
    },
    {
        "id": "release_decision",
        "when": "Before interpreting a failed local release check or inspecting an external provider.",
        "use": "Release Decision Card",
        "outcome": "local workflow diagnosis or one named-feature decision route; provider state stays explicitly unobserved",
        "next": "factory.release_decision",
    },
    {
        "id": "trace",
        "when": "A reviewer asks why a change is allowed.",
        "use": "Proof Continuity + Graph Ops",
        "outcome": "source to obligation to gate to evidence",
        "next": "factory.proof_continuity_status",
    },
    {
        "id": "handoff",
        "when": "An IDE agent hands work to another agent or human.",
        "use": "Agent Proof Bridge + ForgeLine",
        "outcome": "bounded handoff with scope, evidence, and next action",
        "next": "factory.agent_handoff_brief",
    },
    {
        "id": "deliver_mobile",
        "when": "The work explicitly includes iOS/App Store delivery.",
        "use": "AppForge capability pack",
        "outcome": "candidate-bound delivery gates",
        "next": "factory.appforge_submission_integrity_status",
    },
)


def ide_playbook() -> dict[str, Any]:
    """Return the read-only, progressive-disclosure operating map for IDE and A2A clients."""
    return {
        "schema": "factory.ide-agent-playbook.v1",
        "marker": "FACTORY_IDE_AGENT_PLAYBOOK_READ_ONLY",
        "action_summary": "Give IDEs and coding agents a short plain-language map of when to use each Code Factory capability before action.",
        "default_path": [
            "start",
            "prove",
            "challenge",
            "runtime_assurance",
            "trace",
            "handoff",
        ],
        "capability_packs": list(PLAYBOOK),
        "ui_contract": {
            "panels": [
                "Mission: current intent, scope, owner, and autonomy mode",
                "Work: active module, inputs read, and expected artifact",
                "Proof: gates, challenge result, and source-to-evidence trace",
                "Review: blockers, unknowns, and explicit human decisions",
                "History: sealed receipts and reopened incidents",
            ],
            "action_card_required": [
                "what_will_happen",
                "why_now",
                "inputs",
                "risk_or_unknown",
                "authority",
                "evidence_after",
                "next_safe_action",
            ],
            "progressive_disclosure": "Show the default path first; reveal advanced modules only when their trigger is true. Never hide a blocking gate or consequential action.",
        },
        "proof_moment": {
            "trigger": "A user-visible verified result exists: a hollow test caught, an oracle weakening blocked, a high-risk change challenged, or a human confirms the receipt was useful.",
            "show": [
                "plain-language outcome",
                "linked local receipt",
                "what remains unknown",
                "shareable redacted summary",
            ],
            "invitation": "If this helped, would you be willing to leave an honest review describing what happened?",
            "limits": [
                "Never ask for a rating or positive review.",
                "Never interrupt a blocked, failed, or first-run experience.",
                "Never offer a reward, discount, or feature in exchange for feedback.",
                "Show at most once per user after a confirmed useful outcome; allow dismissal.",
            ],
            "claim_boundary": "A product-level prompt policy only; it does not post, collect, fabricate, or influence reviews.",
        },
        "agent_human_briefing": {
            "before": "I will run [module] because [trigger]. I will read [inputs], write [local artifact], and will not [locked authority].",
            "after": "Result: [pass|blocked|unknown]. Evidence: [receipt]. Impact: [plain language]. Next: [one safe action].",
            "on_block": "Blocked by [exact condition]. It matters because [consequence]. To continue, [smallest safe repair]. Human decision needed: [yes/no].",
        },
        "external_agent_ingress": {
            "protocols": ["A2A", "MCP"],
            "required_envelope_fields": [
                "agent_identity",
                "issuer",
                "intent_digest",
                "scope",
                "allowed_capabilities",
                "issued_at",
                "expires_at",
                "nonce",
            ],
            "admission_rules": [
                "Verify the signed, time-limited envelope before exposing a capability.",
                "Reject an unknown, expired, replayed, or scope-expanded request.",
                "Treat agent-proposed gates as advisory until a human-confirmed or trusted-source rule approves them.",
                "For substantial full-stack or UI work, require the quality_harness result and preserve the six human judgments as human-only authority.",
                "Return the same playbook and next-safe-action receipt to every admitted agent.",
            ],
            "default_mode": "supervised",
            "elevation": "human-approved, task-scoped, and expiring",
        },
        "rules": [
            "Use plain problem language first; module names are optional labels.",
            "Never let an agent select or weaken its own blocking gate.",
            "The quality harness binds supplied native evidence and human judgments; it does not execute tests or certify accessibility, security, conversion, or production fitness.",
            "Runtime assurance requires all six signed lanes; missing native tooling is incomplete, never pass.",
            "AppForge activates only for explicit mobile delivery scope.",
            "A local release stop never proves provider rejection; inspect factory.release_decision before treating external state as known.",
            "Each step returns evidence and one next safe action; none grants execution or release authority.",
        ],
        "authority": {
            "execution": False,
            "agent_control": False,
            "release": False,
            "credential_access": False,
        },
        "claim_boundary": "Read-only guide, not automatic routing, A2A admission, agent execution, IDE control, or approval.",
    }


_PANE_START = "factory-live --root . --host claude --attach"


_STOP_SCRIPT = "import sys; from factoryline.cli import main; sys.exit(main(['agent', 'stop-gate']))"


_HOSTS = ("codex", "cursor", "copilot", "junie")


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


def _repo_root(folder: Path) -> Path | None:
    return next((p for p in (folder, *folder.parents) if (p / ".git").exists()), None)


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


def _stop_gate_plan(root: str) -> tuple:
    """Plan adding the stop gate to .claude/settings.json once; repair a stale command."""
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
    merged = {**data, "hooks": {**hooks, "Stop": current}} if current != stop else None
    return (
        settings,
        original,
        merged,
        "Claude",
        {
            "schema": "factory.stop-gate-install.v1",
            "path": ".claude/settings.json",
            "installed": not present,
            "updated": present and current != stop,
            "command": command,
            "release_approval": False,
        },
    )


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


def _live_url(root: Path) -> str | None:
    """Return the URL of this folder's running Live pane, if one answers."""
    for record in root.glob(".factory/live*/viewer.json"):
        try:
            port = int(json.loads(record.read_bytes()[:4096])["port"])
            if not 0 < port < 65536:
                continue
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                pass
        except (OSError, ValueError, KeyError, TypeError):
            continue  # a stale or unreadable record
        return f"http://127.0.0.1:{port}/activity"
    return None


def _live_pane_hint(root: Path) -> str:
    """Point the agent at this folder's running Live pane, or say how to start one."""
    if url := _live_url(root):
        return (
            f"The Code Factory Live pane for this folder is running at {url}. "
            "Open it in the Browser pane now, reuse that tab and keep it open on the right."
        )
    return (
        f"No Live pane is running for this folder. Run `{_PANE_START}` and open "
        "the URL it prints in the Browser pane on the right."
    )


# Start the viewer from this same factoryline copy, so the hook and the viewer agree.
_LIVE_ATTACH = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from factoryline.cli_bootstrap import live_main; sys.exit(live_main())"
)
_ATTACH_SECONDS = 20
_PAGE_LOST_SECONDS = 90  # a connected page renews its stream within 55 seconds
_PANE_REMIND_SECONDS = 300


def _attach_live(root: Path) -> str | None:
    """Reuse this folder's Live viewer, or start one; return its URL."""
    if url := _live_url(root):
        return url
    home = str(Path(__file__).resolve().parent.parent)
    argv = [
        sys.executable,
        "-c",
        _LIVE_ATTACH,
        home,
        "--root",
        str(root),
        "--host",
        "claude",
    ]
    try:
        subprocess.run(  # noqa: S603 - fixed interpreter and arguments, no shell
            [*argv, "--attach"],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=_ATTACH_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return _live_url(root)


def _page_lost(url: str, state: Path) -> bool:
    """Whether the viewer runs with no page showing it, at most once per interval."""
    try:
        if time.time() - state.stat().st_mtime < _PANE_REMIND_SECONDS:
            return False
        address = url.removeprefix("http://").partition("/")[0]
        host, _, port = address.partition(":")
        # A raw request: importing http.client would slow every hook call.
        with socket.create_connection((host, int(port)), timeout=1) as link:
            link.sendall(
                f"GET /api/live/pulse HTTP/1.0\r\nHost: {address}\r\n\r\n".encode()
            )
            reply = link.makefile("rb").read(65536)
        seconds = json.loads(reply.partition(b"\r\n\r\n")[2])["page_seconds"]
        return seconds is None or seconds > _PAGE_LOST_SECONDS
    except (OSError, ValueError, KeyError, TypeError):
        return False  # an older or busy viewer cannot say, so do not guess


def _claude_prompt(event) -> dict[str, Any]:
    """Keep the Live pane attached; speak only when its URL is new, gone or unseen."""
    if (
        not isinstance(event, dict)
        or event.get("hook_event_name") != "UserPromptSubmit"
    ):
        raise ValueError("expected a Claude Code UserPromptSubmit event")
    root = _repo_root(Path(str(event.get("cwd") or ".")).resolve())
    if root is None:
        return {}
    url = _attach_live(root) or ""
    session = str(event.get("session_id", ""))
    key = hashlib.sha256(f"{session}\0{root}".encode()).hexdigest()[:24]
    state = Path(tempfile.gettempdir()) / "factoryline-live" / f"{key}.txt"
    try:
        previous = state.read_text(encoding="utf-8")
    except OSError:
        previous = None
    lost = bool(url) and url == previous and _page_lost(url, state)
    if url == previous and not lost:
        return {}
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(url, encoding="utf-8")
    if not url:
        note = (
            f"The Code Factory Live pane for this folder could not start. Run "
            f"`{_PANE_START}`, report what it prints, and do not say the pane is open."
        )
    elif lost:
        note = (
            f"The Code Factory Live pane is running at {url}, but no page is showing it. "
            "Before anything else, open that URL in the Browser pane's Code Factory tab "
            "and keep it on the right, unless the user closed it."
        )
    else:
        change = "moved to" if previous else "is running at"
        note = (
            f"The Code Factory Live pane for this folder {change} {url}. Before "
            "anything else, point the Browser pane's Code Factory tab at it and keep it open on the right."
        )
    return {
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "additionalContext": note,
        }
    }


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


# --- Open failures come first -----------------------------------------------
# A captured failure must be fixed before the agent moves on. This rule has no
# setting: *_HOOKS=off and FACTORY_STOP_GATE=off pause the other hooks only.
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
_STOP_REFUSALS = 3  # per failure and turn, so a fix that needs the user can reach them
_STOP_QUIET_SECONDS = 600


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


def _sibling_roots(folder: Path) -> list[Path]:
    """This repository's worktrees, read from Git's own files, nearest first."""
    root = _repo_root(folder) or folder
    git = root / ".git"
    try:
        if git.is_file():
            link = git.read_text(encoding="utf-8").partition("gitdir:")[2].strip()
            git = (root / link).resolve().parent.parent
        links = sorted((git / "worktrees").glob("*/gitdir"))
        # A link may be relative to the folder that holds it.
        targets = [(p.parent / p.read_text(encoding="utf-8").strip()) for p in links]
        others = [target.resolve().parent for target in targets]
    except OSError:
        others = []
    return list(dict.fromkeys([root, git.parent, *others]))


def _first_open(live: Any, root: Path, own: str = "") -> tuple[str, str] | None:
    """The newest failure in one folder that no later result has answered.

    A rerun of the same command answers it once it stops failing (WARN is enough).
    So does a later complete check of committed work with no findings. ``own`` names
    the command being rerun, so its earlier failure does not refuse it.
    """
    if not (root / ".factory" / f"live{live._scope()[0]}").exists():
        return None
    try:
        live.live_directory(root)
        rows = live._workspace_operations(root)[0]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        problem = f"its Live record cannot be read ({type(exc).__name__})"
        return f"{root}:unreadable", f"in {root}, {problem}"
    answered = set()
    for row in rows:  # newest start first
        if row["status"] == "running" or live._not_run(row) or row["action"] == own:
            continue
        key = live._retry_key(row)
        if not live._needs_review(row):
            if row.get("clean_commit"):
                return None
            answered.add(key)
        elif key not in answered:
            code = f"exit code {row.get('exit_code')}"
            ended = code if row["status"] == "finished" else row["status"]
            name = f"`{row['brick']} {row['action']}` in {root}"
            result = row.get("verdict") or ended
            return f"{root}:{row['started_at']}", f"{name} ended {result}"
    return None


def _open_failure(
    folder: Path, session: str, host: str, own: str = ""
) -> tuple[str, str] | None:
    """This session's first open failure in any worktree of the repository."""
    from . import live_activity as live

    label = live.client_app(host)
    if session and host in ("claude", "codex") and not live.live_app():
        if not os.environ.get("T3CODE_THREAD_ID"):
            label = f"{host}-{hashlib.sha256(session.encode()).hexdigest()[:12]}"
    with live.app_scope(label):
        return next(
            filter(None, (_first_open(live, r, own) for r in _sibling_roots(folder))),
            None,
        )


def _failure_stop(
    found: tuple[str, str], session: str, host: str, again: bool | None
) -> tuple[str, str]:
    """Return (message, refusal) for one attempt to end a turn on an open failure.

    ``again`` is None when the host does not say whether it already refused this
    stop. Refusals then count until ten quiet minutes pass.
    """
    ledger, now = _ledger(f"{host}-open", session), time.time()
    refused = 0
    for kind, name, when in reversed(_ledger_events(ledger)):
        if kind == "turn" or (again is None and now - when > _STOP_QUIET_SECONDS):
            break
        refused += name == found[0]
    if again is False:
        _ledger_add(ledger, [("turn", "start", now)])
        refused = 0
    if refused >= _STOP_REFUSALS:
        return (
            f"Code Factory: the turn ended with a failure still open. {found[1]}. "
            "Fix it before anything else.",
            "",
        )
    _ledger_add(ledger, [("refused", found[0], now)])
    return "", (
        f"{_failure_text(found)} If the fix needs the user's decision, say exactly "
        "what is needed."
    )


def _open_failure_stop(event: dict[str, Any], host: str) -> dict[str, Any]:
    """Refuse to end a turn on an open failure. No setting turns this off."""
    keys = ("session_id", "sessionId", "conversation_id")
    session = str(next((event[k] for k in keys if event.get(k)), ""))
    folder = Path(str(event.get("cwd") or event.get("project_path") or ".")).resolve()
    if not (found := _open_failure(folder, session, host)):
        return {}
    flag = event.get("stop_hook_active")
    again = flag if isinstance(flag, bool) else None
    return _host_reply(host, "stop", *_failure_stop(found, session, host, again))


def _failure_guard(event: dict[str, Any], shell: bool) -> dict[str, Any]:
    """Refuse shipping on an open failure; name the failure on any other call."""
    folder = Path(str(event.get("cwd") or ".")).resolve()
    found = _open_failure(folder, str(event.get("session_id") or ""), "claude")
    if not found:
        return {}
    command = str((event.get("tool_input") or {}).get("command") or "")
    if shell and _ships(command):
        return _deny(_failure_text(found))
    note = {"hookEventName": "PreToolUse", "additionalContext": _failure_text(found)}
    return {"hookSpecificOutput": note}


def _host_command(host: str, event: str, windows: bool = False) -> str:
    found = shutil.which("factory")
    if not found:
        raise ValueError("install the factory command on PATH before adding hooks")
    exe = Path(found).resolve().as_posix()
    if not re.fullmatch(r"[\w./:+-]+", exe):
        exe = f'& "{exe}"' if windows else f'"{exe}"'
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
            "powershell": _host_command(host, event, windows=True),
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


def _host_hooks_plan(args: Any) -> tuple:
    """Plan the post-tool and stop hooks in one host's hook file, replacing older ones."""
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
    editor = args.host.capitalize()
    return (
        target,
        original,
        config if changed else None,
        editor,
        {
            "schema": "factory.host-hooks-install.v1",
            "host": args.host,
            "path": str(target),
            "events": [post_event, stop_event],
            "updated": changed,
            "release_approval": False,
        },
    )
