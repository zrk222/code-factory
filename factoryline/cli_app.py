"""Lazy CLI boundary for deterministic app scaffolding."""

from __future__ import annotations

import sys

import json
from pathlib import Path

from .cli_foundations import add_app_parser as add_parser  # noqa: F401 - compatibility


def run(a) -> int:
    """Dispatch app scaffolding without granting merge, release, or deploy authority."""
    from .app_builder import STACKS, app_from_prd, app_from_prompt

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
