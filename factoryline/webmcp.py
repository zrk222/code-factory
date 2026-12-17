"""Canonical read-only WebMCP contract for the local Graph Ops page."""

from __future__ import annotations

from typing import Any


WEBMCP_SPEC_STATUS = "draft-community-group-report"
WEBMCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "factory.first_lap_status",
        "title": "Read First Lap readiness",
        "description": "Read the initialized mission, journey, holdout, and integrity status already visible on this page. No journey or holdout is executed.",
    },
    {
        "name": "factory.agui_review_events",
        "title": "Render controlled review events",
        "description": "Read a bounded AGUI-style event stream for Mission Control cards and human interrupts derived from the local First Lap status. It never executes work or grants authority.",
    },
    {
        "name": "factory.graph_summary",
        "title": "Read proof graph summary",
        "description": "Read a bounded summary of the Graph Ops snapshot already visible on this page. No work is executed.",
    },
    {
        "name": "factory.next_action",
        "title": "Read next proof action",
        "description": "Read the current fact-derived recommendation already visible on this page. It is not authorization to execute it.",
    },
    {
        "name": "factory.revenue_status",
        "title": "Read purchase evidence status",
        "description": "Read bounded RevenueForge status already visible on this page. It never contacts Apple or changes provider state.",
    },
    {
        "name": "factory.appforge_status",
        "title": "Read design evidence status",
        "description": "Read bounded AppForge design-receipt status already visible on this page. It never creates, approves, renders, or releases a design.",
    },
    {
        "name": "factory.oracle_firewall_status",
        "title": "Read sealed intent and gate authority",
        "description": "Read bounded Oracle Firewall facts already visible on this page. It never changes a contract, candidate, agent, or release.",
    },
    {
        "name": "factory.atomic_status",
        "title": "Read imported Atomic mechanics",
        "description": "Read bounded Atomic DAG, scoped handoff, checkpoint, and source-precondition facts already visible on this page. It never runs Atomic, resumes a checkpoint, or approves work.",
    },
    {
        "name": "factory.operations_control_status",
        "title": "Read operating envelope",
        "description": "Read bounded local isolation, reproduction, change-envelope, proof-tier, architecture-zone, and coordination facts. It never starts work.",
    },
    {
        "name": "factory.lifecycle_status",
        "title": "Read session trace",
        "description": "Read hash-linked local harness session traces already visible on this page. It never resumes a session or grants authority.",
    },
    {
        "name": "factory.repair_loop_status",
        "title": "Read proof-gated repair loop",
        "description": "Read exact failure, consequence, candidate, and independent re-check packet facts. It never attempts a repair.",
    },
    {
        "name": "factory.mission_control_status",
        "title": "Read human and agent mission control",
        "description": "Read one bounded, hash-linked supervision view. It never grants approval, execution, repair, merge, publication, deployment, or credential access.",
    },
    {
        "name": "factory.context_efficiency_status",
        "title": "Read context packet efficiency",
        "description": "Read bounded packet/cache metadata and estimated token budgets already visible on this page. It never executes sources or grants authority.",
    },
    {
        "name": "factory.intake_parameters_status",
        "title": "Read intake parameter envelope",
        "description": "Read bounded intake parameters, provenance, expiry, and canonical six-lane coverage already visible on this page. It never changes intent or grants authority.",
    },
    {
        "name": "factory.appforge_oracle_status",
        "title": "Read AppForge policy authority",
        "description": "Read candidate-bound AppForge authority state already visible on this page. It never contacts Apple or changes a submission.",
    },
    {
        "name": "factory.appforge_device_reality_status",
        "title": "Read supervised device evidence",
        "description": "Read sealed AppForge Device Reality intent and supervised-capture state already visible on this page. It never starts Phone Harness, controls a device, accesses credentials, or contacts Apple.",
    },
    {
        "name": "factory.appforge_release_rehearsal_status",
        "title": "Read release rehearsal",
        "description": "Read candidate-bound Fastlane, App Store Connect CLI, Cider, Swiftlane, or Zealot rehearsal state already visible on this page. It never invokes a provider, accesses credentials, uploads a build, contacts Apple, or submits a release.",
    },
    {
        "name": "factory.appforge_native_surface_status",
        "title": "Read adaptive native-surface proof",
        "description": "Read candidate-bound AppForge adaptive native-surface state already visible on this page. It never builds, runs, renders, downloads Apple assets, contacts Apple, uploads media, or submits a release.",
    },
    {
        "name": "factory.appforge_surface_matrix_status",
        "title": "Read iPhone and iPad proof plan",
        "description": "Read candidate-bound AppForge iPhone/iPad accessibility configuration plans already visible on this page. It never starts a simulator, controls hardware, accesses credentials, contacts Apple, uploads media, or submits a release.",
    },
    {
        "name": "factory.appforge_mobile_evidence_status",
        "title": "Read mobile evidence readiness",
        "description": "Read candidate-bound iOS and Android tool-evidence state already visible on this page. It never runs Xcode, XCTest, Gradle, ADB, Fastlane, a device cloud, telemetry vendor, or store console.",
    },
    {
        "name": "factory.appforge_storefront_story_status",
        "title": "Read storefront story proof",
        "description": "Read candidate-bound AppForge screenshot story and local claim-reference state already visible on this page. It never generates images, downloads Apple assets, uploads Store media, contacts Apple, or submits a release.",
    },
    {
        "name": "factory.saas_status",
        "title": "Read SaaS promise-to-permission status",
        "description": "Read bounded provider-neutral OAuth/OIDC-to-entitlement status already visible on this page. It never contacts or mutates a provider.",
    },
    {
        "name": "factory.jetbrains_handshake_status",
        "title": "Read agent and analyzer proof handshake",
        "description": "Read the latest bounded coding-agent and Qodana-or-SonarQube handshake already visible on this page. It never runs or approves an agent, analyzer, or test.",
    },
    {
        "name": "factory.audit_convergence_status",
        "title": "Read review convergence",
        "description": "Read verified local review and A2A correlation facts. No message is sent.",
    },
    {
        "name": "factory.deep_audit_status",
        "title": "Read native audit evidence",
        "description": "Read bounded deep-audit state, finding counts and receipt identity from the loaded page. Missing execution stays unavailable; no scanner or repair runs.",
    },
    {
        "name": "factory.runtime_audit_status",
        "title": "Read runtime audit evidence",
        "description": "Read bounded runtime assurance state and counts from the loaded page. This is local receipt evidence, not accuracy, freshness, certification or release authority.",
    },
)


def webmcp_manifest() -> dict[str, Any]:
    """Return the deterministic progressive-enhancement contract."""
    return {
        "schema": "factory.webmcp.manifest.v1",
        "marker": "FACTORY_WEBMCP_PROGRESSIVE_READ_ONLY",
        "spec_status": WEBMCP_SPEC_STATUS,
        "transport": "window.toolManager",
        "fallback_transport": "document.modelContext",
        "live_tools": [
            {
                "name": "factory.live_status",
                "description": "Read active bricks, current evidence and the last workspace Jev advisory. Never executes work.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"since": {"type": "string", "maxLength": 64}},
                    "additionalProperties": False,
                },
                "outputSchema": {"type": "object"},
                "annotations": {"readOnlyHint": True, "untrustedContentHint": True},
            }
        ],
        "tools": [
            {
                **tool,
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "untrustedContentHint": True},
            }
            for tool in WEBMCP_TOOLS
        ],
        "authority": {
            "execution": False,
            "approval": False,
            "publication": False,
            "deployment": False,
            "signing": False,
            "messaging": False,
            "credential": False,
            "connector": False,
        },
        "claim_boundary": "Read-only page snapshots. Live shows the last workspace Jev trial separately from current checks. Unsupported browsers retain the normal UI.",
    }
