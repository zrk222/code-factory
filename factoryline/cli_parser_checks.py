"""Parser registrar for audit, review, wrap, governance-surface, enterprise, and RED-TEAM commands."""

from __future__ import annotations

from typing import Any


def add_quality_and_review_parsers(sub: Any) -> None:
    """Register quality, audit, review-surface, precision, runtime-proof, and wrap parsers."""
    from .cli_quality import add_evidence_parser, add_quality_parser
    from .cli_audit import add_parser as add_audit_parser
    from .cli_review_surfaces import add_parser as add_review_surface_parsers
    from .platform_adapters import add_parser as add_precision_parser
    from .cli_runtime_proof import add_parser as add_runtime_proof_parsers
    from .cli_wrap import add_parser as add_wrap_parser

    add_quality_parser(sub)
    add_audit_parser(sub)
    add_evidence_parser(sub)
    add_review_surface_parsers(sub)
    add_precision_parser(sub)
    add_runtime_proof_parsers(sub)
    add_wrap_parser(sub)


def add_governance_surface_parser(sub: Any) -> None:
    """Register license and combine parsers."""
    from .cli_governance_surfaces import add_parser

    add_parser(sub)


def add_enterprise_and_redteam_parsers(sub: Any) -> None:
    """Register enterprise, commercial, RED-TEAM, and control parsers."""
    from .cli_enterprise import (
        add_commercial_parser,
        add_parser as add_enterprise_parser,
    )
    from .redteam_bridge import add_parser as add_redteam_parser
    from .cli_controls import add_parser as add_control_parser

    add_enterprise_parser(sub)
    add_commercial_parser(sub)
    add_redteam_parser(sub)
    add_control_parser(sub)
