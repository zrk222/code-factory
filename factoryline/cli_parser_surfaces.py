"""Parser registrar for assurance, authority, agent, update, ops, and studio commands."""

from __future__ import annotations

from typing import Any


def add_assurance_parser(sub: Any) -> None:
    """Register assurance command parsers."""
    from .cli_assurance import add_parser

    add_parser(sub)


def add_saas_parser(sub: Any) -> None:
    """Register SaaS assurance command parsers."""
    from .cli_assurance import add_saas_parser as register

    register(sub)


def add_authority_parser(sub: Any) -> None:
    """Register proof-continuity, oracle, and semantic-authority parsers."""
    from .cli_authority import add_parser

    add_parser(sub)


def add_surface_parsers(
    sub: Any,
    *,
    add_blueprint_parser: Any,
    add_telemetry_parser: Any,
    add_verifier_parser: Any,
    add_targets_parser: Any,
) -> None:
    """Register agent, blueprint, update, telemetry, ops, verifier, targets, and studio parsers."""
    from .cli_agent import add_parser as add_agent_parser
    from .update_notifier import add_parser as add_update_parser
    from .cli_ops import add_parser as add_ops_parser
    from .cli_studio import add_parser as add_studio_parser

    add_agent_parser(sub)
    add_blueprint_parser(sub)
    add_update_parser(sub)
    add_telemetry_parser(sub)
    add_ops_parser(sub)
    add_verifier_parser(sub)
    add_targets_parser(sub)
    add_studio_parser(sub)
