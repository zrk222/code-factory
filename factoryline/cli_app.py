"""Lazy CLI boundary for deterministic app scaffolding."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import json
from pathlib import Path

from .cli_foundations import add_app_parser as add_parser  # noqa: F401 - compatibility


def run(a) -> int:
    """Dispatch app scaffolding without granting merge, release, or deploy authority."""
    from .app_builder import STACKS, app_from_prd, app_from_prompt, app_handoff

    if a.app_cmd == "handoff":
        return _handoff(a, app_handoff)
    if a.app_cmd == "stacks":
        print(json.dumps({"stacks": STACKS}, indent=2))
        return 0
    build, source = (
        (app_from_prd, Path(a.prd))
        if a.app_cmd == "from-prd"
        else (app_from_prompt, a.prompt)
    )
    try:
        result = build(
            source,
            out_dir=Path(a.out) if a.out else None,
            name=a.name,
            stack=a.stack,
            purpose=a.purpose,
        )
    except (OSError, ValueError) as exc:  # unreadable PRD or existing output
        from .cli_evidence_chain import _input_error

        return _input_error(a, f"app {a.app_cmd}", exc, "factory.app.error.v1")
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"app scaffolded: {result['out_dir']}")
        print(f"files         : {len(result['files'])}")
        print("next:")
        for command in result["next_commands"]:
            print(f"  {command}")
    return 0


# --- factory launch --------------------------------------------------------


def _emit(text: str) -> None:
    """Print text that may hold emoji, even on a legacy Windows console code page."""
    try:
        sys.stdout.write(text)
    except UnicodeEncodeError:
        sys.stdout.flush()
        sys.stdout.buffer.write(text.encode("utf-8"))
    sys.stdout.flush()


def _show(payload, as_json: bool, text: str) -> None:
    _emit(json.dumps(payload, indent=2) + "\n" if as_json else text)


def run_launch(a) -> int:
    """Dispatch ``factory launch``."""
    from .app_builder import execute_launch, plan_launch, render_plan, render_result
    from .redteam_bridge import run_command

    plan = plan_launch(
        a.idea,
        base_dir=Path(a.out).resolve(),
        name=a.name,
        stack=a.stack,
        public=a.public,
    )
    if not a.yes:
        _show(plan, a.json, render_plan(plan))
        return 0
    result = execute_launch(plan, run_command)
    _show(result, a.json, render_result(result))
    return 0 if result["status"] == "opened" else 1


def _editor_binary(editor, root):
    name = editor + ".exe" if os.name == "nt" else editor
    path = shutil.which(name)
    if path and Path(path).is_absolute():
        target = Path(path).resolve(strict=True)
        if target.is_file() and not target.is_relative_to(root):
            return target
    raise ValueError("Use a trusted editor executable on PATH outside the app folder.")


def _open_editor(editor, root):
    binary = _editor_binary(editor, root)
    # Use the running CF installation, even for uvx. Do not import the app as CF.
    args = ["-I", "-m", "factoryline.cli", "mcp", "serve", "--root", str(root)]
    if editor == "codex":
        command = json.dumps(sys.executable, ensure_ascii=False)
        options = json.dumps(args, ensure_ascii=False)
        config = f"mcp_servers.code-factory={{command={command},args={options},required=true}}"
        argv = [str(binary), "--sandbox", "read-only", "-c", config]
    else:
        server = {"command": sys.executable, "args": args}
        config = json.dumps({"mcpServers": {"code-factory": server}})
        argv = [str(binary), "--permission-mode", "plan", "--mcp-config", config]
    sys.stdout.flush()
    return subprocess.call(argv, cwd=root, shell=False)


def _handoff_text(report):
    source = " + ".join(report["builders"]) or "Local app"
    static = report["static_checks"]
    labels = {
        "js_ts": "JS/TS",
        "cpp": "C++",
        "csharp": "C#",
        "php": "PHP",
        "powershell": "PowerShell",
    }
    checked = [
        f"{count} {labels.get(lang, lang.title())}"
        for lang, count in sorted(static.items())
        if lang != "incomplete" and count
    ]
    summary = [
        f"{source}  /  {report['files_checked']} files checked, {report['skipped']} skipped",
        "Static checks on captured source: "
        + (", ".join(checked) or "none completed")
        + f", {static['incomplete']} incomplete",
        f"{report['routes']} routes found, {report['test_files']} test files found (not run)",
        f"{report['blockers']} blockers, {report['warnings']} warnings",
    ]
    if report["review"]:
        summary.append("Review " + ", ".join(report["review"]))
    summary.extend(["", report["next_step"], "", "Still to verify on the host"])
    summary.extend("  - " + item for item in report["verify_separately"])
    return "\n".join(summary) + "\n"


def _handoff(a, app_handoff):
    try:
        root = Path(a.path).resolve(strict=True)
        report = app_handoff(root)
    except (OSError, ValueError, RuntimeError):
        msg = "Choose a readable exported app folder."
        _show({"error": msg}, a.json, msg + "\n")
        return 2
    _show(report, a.json, _handoff_text(report))
    code = 2 if report["coverage"] != "OK" else int(bool(report["blockers"]))
    if a.json or code == 2 or "secrets" in report["review"]:
        return code
    if not a.open:
        _emit(
            "\nFrom the app folder, open a session with Code Factory\n"
            "  factory app handoff --open codex\n"
            "  factory app handoff --open claude\n"
        )
        return code
    _emit(
        "\nAsk your editor to use Code Factory's context brief before making changes.\n"
    )
    try:
        return _open_editor(a.open, root) or code
    except (OSError, ValueError):
        print(
            f"Cannot open {a.open}. Check the native client on PATH outside the app folder.",
            file=sys.stderr,
        )
        return 2
