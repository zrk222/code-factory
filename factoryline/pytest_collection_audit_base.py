"""Lower-layer helpers re-exported by :mod:`factoryline.pytest_collection_audit`."""

from __future__ import annotations

from pathlib import Path


def _captured_pytest_inputs(module):
    explicit = getattr(module, "_security_oracle_context", {}).get(
        "_security_launch_configs"
    )
    if explicit is not None:
        return None, explicit
    context = getattr(module, "_security_source_context", None)
    match context:
        case (Path() as root, dict() as captured) if isinstance(context, tuple):
            return root, captured
        case _:
            return None, None
