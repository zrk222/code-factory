"""Install portable repository integrations from the existing CF client templates."""

import json
import subprocess
import sys
from pathlib import Path

from . import __version__, mcp_setup
from .cli_runtime_proof import _agent_hooks_payload
from .cli_setup_plan import apply_setup, git_output

_EDITORS = ("claude", "cursor", "codex", "t3", "vscode", "jetbrains")
# Same immutable revision for the hook catalog and reusable First Proof action.
_REVISION = "b221078d69bc00253642fd878ced490a5eb68425"


def add_parser(sub):
    """Register reversible setup options for local editors and GitHub CI."""
    parser = sub.add_parser(
        "setup", help="Install reversible local checks and GitHub CI"
    )
    parser.add_argument("--root", default=".")
    parser.add_argument("--hooks", choices=("pre-commit",), default="pre-commit")
    parser.add_argument("--ci", choices=("github",), default="github")
    parser.add_argument(
        "--editor", default="claude", help="Comma separated: " + ", ".join(_EDITORS)
    )
    parser.add_argument(
        "--mcp", action="store_true", help="Also prepare editor MCP settings"
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--remove",
        action="store_true",
        help="Remove only unchanged files installed here",
    )
    parser.add_argument("--json", action="store_true")


def _json(data):
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def _editor_files(editor, hooks):
    if editor in {"claude", "cursor"}:
        item = hooks["claude_code" if editor == "claude" else editor]
        return {item["path"]: _json(item["config"])}
    if editor == "codex":
        return {
            "AGENTS.md": (
                "# Code Factory\n\nAfter edits, run "
                + hooks["codex"]["command"]
                + " in the trusted project. Report the receipt and any missing evidence.\n"
            ).encode()
        }
    if editor == "t3":
        actions = [
            {
                "name": "Check staged files",
                "command": "factory check --staged",
                "icon": "lint",
            },
            {
                "name": "Preview Assembly",
                "command": "factory continue --root . --dry-run --summary-json",
                "icon": "play",
            },
            {
                "name": "First Proof on checkpoint",
                "command": hooks["t3_code"]["command"],
                "icon": "test",
            },
        ]
        for action in actions:
            action["command"] = "factory live --root . -- " + action["command"]
        return {hooks["t3_code"]["path"]: _json({"scripts": actions})}
    if editor == "vscode":
        task = dict(
            label="Code Factory: check staged",
            type="process",
            command="factory",
            args=["check", "--staged"],
            group="test",
        )
        return {".vscode/tasks.json": _json({"version": "2.0.0", "tasks": [task]})}
    return {
        ".run/Code Factory.run.xml": b"""<component name="ProjectRunConfigurationManager">
  <configuration default="false" name="Code Factory" type="ShConfigurationType">
    <option name="SCRIPT_TEXT" value="factory check --staged" />
    <option name="INDEPENDENT_SCRIPT_PATH" value="true" />
    <option name="SCRIPT_WORKING_DIRECTORY" value="$PROJECT_DIR$" />
    <option name="EXECUTE_IN_TERMINAL" value="true" />
  </configuration>
</component>
"""
    }


def _mcp_files(root, editor):
    if editor == "codex":
        return {
            ".codex/config.toml": b'[mcp_servers.code-factory]\ncommand = "factory"\nargs = ["mcp", "serve", "--root", "."]\n'
        }
    payload = mcp_setup.mcp_connection_config(root, editor)
    config = payload["config"]
    entry = config["servers" if editor == "vscode" else "mcpServers"]["code-factory"]
    transport = entry.get("transport", entry)
    transport.update(command="factory", args=["mcp", "serve", "--root", "."])
    if editor == "vscode":
        return {".vscode/mcp.json": _json(config)}
    if editor in {"jetbrains", "t3"}:
        # These clients require the user to import settings in the host.
        return {f"code-factory-{editor}-mcp.json": _json(config)}
    return {payload["target"]: mcp_setup._merged_project_config({}, entry)}


def _templates(root, editors, mcp):
    hooks = _agent_hooks_payload()
    catalog = hooks["pre_commit"]
    hook = git_output(root, "rev-parse", "--git-path", "hooks/pre-commit")
    hook_path = Path(hook)
    if hook_path.is_absolute():
        hook_path = hook_path.relative_to(root)
    if ".." in hook_path.parts or hook_path.name != "pre-commit":
        raise ValueError("Git hook must belong to this checkout")
    files = {
        ".pre-commit-config.yaml": f"""repos:
  - repo: {catalog["repo"]}
    rev: {_REVISION}
    hooks:
      - id: code-factory-check
        args: [--reject-hollow]
      - id: code-factory-first-proof
        stages: [manual]
""".encode(),
        ".github/workflows/code-factory.yml": f"""name: Code Factory
on: [pull_request]
permissions:
  contents: read
jobs:
  proof:
    # The pinned workflow restricts its proof job to contents: read and skips
    # its separately permissioned comment job when comment is false.
    permissions:
      contents: read
      pull-requests: write
    uses: zrk222/code-factory/.github/workflows/first-proof-action.yml@{_REVISION}
    with:
      factory-version: "{__version__}"
      comment: false
""".encode(),
        hook_path.as_posix(): b"#!/bin/sh\nexec factory check --staged --reject-hollow\n",
    }
    for editor in editors:
        files.update(_editor_files(editor, hooks))
        if mcp:
            files.update(_mcp_files(root, editor))
    return files


def run(args):
    """Plan and apply the requested setup changes in the selected repository."""
    try:
        root = Path(args.root).resolve(strict=True)
        editors = sorted({name.strip() for name in args.editor.split(",")})
        if not set(editors) <= set(_EDITORS):
            raise ValueError("Choose editor names from " + ", ".join(_EDITORS))
        files = {} if args.remove else _templates(root, editors, args.mcp)
        report = apply_setup(root, files, remove=args.remove, dry_run=args.dry_run)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        if args.json:
            print(json.dumps({"error": str(exc), "written": 0, "removed": 0}))
        else:
            print(f"setup failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report["artifacts"]:
            print(item["action"], item["path"], item.get("note", ""))
    return 0
