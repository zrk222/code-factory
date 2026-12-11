"""Lazy CLI boundary for deterministic app scaffolding."""

from __future__ import annotations

import json
from pathlib import Path

from .cli_foundations import add_app_parser as add_parser  # noqa: F401 - compatibility


def run(a) -> int:
    """Dispatch app scaffolding without granting merge, release, or deploy authority."""
    from .app_builder import STACKS, app_from_prd, app_from_prompt

    if a.app_cmd == "stacks":
        print(json.dumps({"stacks": STACKS}, indent=2))
        return 0
    if a.app_cmd == "from-prd":
        result = app_from_prd(
            Path(a.prd),
            out_dir=Path(a.out) if a.out else None,
            name=a.name,
            stack=a.stack,
            purpose=a.purpose,
        )
    else:
        result = app_from_prompt(
            a.prompt,
            out_dir=Path(a.out) if a.out else None,
            name=a.name,
            stack=a.stack,
            purpose=a.purpose,
        )
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"app scaffolded: {result['out_dir']}")
        print(f"files         : {len(result['files'])}")
        print("next:")
        for command in result["next_commands"]:
            print(f"  {command}")
    return 0
