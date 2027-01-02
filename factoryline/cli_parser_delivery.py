"""Parser registrar for coordination, domain, blueprint, evidence-chain, revenue, governance, IDE, and release commands."""

from __future__ import annotations

from typing import Any


def add_delivery_parsers(
    sub: Any,
    *,
    add_deep_audit_parser: Any,
    add_github_parser: Any,
    add_integrations_parser: Any,
    add_app_parser: Any,
    add_launch_parser: Any,
    add_telemetry_parser: Any,
) -> None:
    """Register coordination, domain, blueprint, evidence-chain, revenue, governance, IDE, release, and surface parsers."""
    from .cli_coordination import add_parser as add_coordination_parser
    from .cli_domain import add_parser as add_domain_parser
    from .cli_blueprint import (
        add_pack_parser,
        add_parser as add_blueprint_parser,
        add_proofsearch_parser,
        add_targets_parser,
    )
    from .cli_evidence_chain import (
        add_artifacts_parser,
        add_parser as add_evidence_chain_parser,
        add_pr_parser,
        add_verifier_parser,
    )
    from .cli_revenue import add_parser as add_revenue_parser
    from .cli_governance import add_parser as add_governance_parser
    from .cli_ide import add_parser as add_ide_parser
    from .cli_release import add_parser as add_release_parser
    from .cli_parser_surfaces import add_saas_parser, add_surface_parsers

    add_coordination_parser(sub)
    add_domain_parser(sub)
    add_deep_audit_parser(sub)
    add_proofsearch_parser(sub)
    add_evidence_chain_parser(sub)
    add_revenue_parser(sub)
    add_saas_parser(sub)
    add_governance_parser(sub)
    add_github_parser(sub)
    add_ide_parser(sub)
    add_release_parser(sub)
    add_integrations_parser(sub)
    add_artifacts_parser(sub)
    add_pr_parser(sub)
    add_app_parser(sub)
    add_launch_parser(sub)
    add_pack_parser(sub)
    add_surface_parsers(
        sub,
        add_blueprint_parser=add_blueprint_parser,
        add_telemetry_parser=add_telemetry_parser,
        add_verifier_parser=add_verifier_parser,
        add_targets_parser=add_targets_parser,
    )
