from __future__ import annotations
from factoryline import __version__
from io import StringIO
import hashlib
import json
from pathlib import Path
from factoryline.graph_ops import graph_ops_impact, graph_ops_snapshot
from factoryline.langgraph_assurance import LangGraphTransitionRecorder
from factoryline.mcp import MCP_PROTOCOL_VERSION, dispatch, mcp_status, serve_stdio
import pytest
import factoryline.mcp as mcp
from factoryline.mcp_mrt import (
    McpMrtError,
    release_gate_completed,
    release_gate_input_required,
)
from factoryline.cli import main
from factoryline.mcp_setup import (
    McpSetupError,
    install_project_mcp_config,
    mcp_connection_config,
)


def _content(response: dict[str, object]) -> dict[str, object]:
    result = response["result"]
    assert isinstance(result, dict)
    content = result["content"]
    assert isinstance(content, list)
    return json.loads(content[0]["text"])


def _files(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }


def test_devin_profile_is_compact_and_preserves_full_inventory(tmp_path):
    from factoryline.mcp_setup import DEVIN_TOOLS

    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    inputs, outputs = StringIO(json.dumps(request) + "\n"), StringIO()
    assert (
        serve_stdio(
            tmp_path, input_stream=inputs, output_stream=outputs, profile="devin"
        )
        == 0
    )
    tools = json.loads(outputs.getvalue())["result"]["tools"]
    assert len(tools) == 8 and {tool["name"] for tool in tools} == set(DEVIN_TOOLS)
    assert all(tool["annotations"]["readOnlyHint"] for tool in tools)
    full = dispatch(request, tmp_path)["result"]["tools"]
    assert len(full) > len(tools)
    assert tools == [tool for tool in full if tool["name"] in DEVIN_TOOLS]


@pytest.mark.parametrize(
    "method,params",
    [
        ("tools/call", {"name": "factory.github_overview", "arguments": {}}),
        ("tools/call", {"name": "factory.execute_audit_lane", "arguments": {}}),
        ("resources/read", {"uri": "factory://graph"}),
        ("resources/list", {}),
    ],
)
def test_devin_profile_rejects_omitted_operations_before_dispatch(
    tmp_path, monkeypatch, method, params
):
    from factoryline.mcp_setup import dispatch_evidence_profile

    def forbidden(*args):
        pytest.fail("hidden operation reached full dispatcher")

    monkeypatch.setattr(mcp, "dispatch", forbidden)
    response = dispatch_evidence_profile(
        {"jsonrpc": "2.0", "id": 2, "method": method, "params": params}, tmp_path
    )
    assert response["error"]["data"]["marker"] == "MCP_PROFILE_REJECTED"


def test_devin_profile_status_and_initialize_match_enforced_surface(tmp_path):
    from factoryline.mcp_setup import DEVIN_TOOLS, dispatch_evidence_profile

    status = dispatch_evidence_profile(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "factory.status", "arguments": {}},
        },
        tmp_path,
    )
    assert _content(status)["tools"] == list(DEVIN_TOOLS)
    assert _content(status)["resources"] == []
    initialized = dispatch_evidence_profile(
        {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}}, tmp_path
    )
    assert initialized["result"]["capabilities"] == {"tools": {}}
    invalid = dispatch_evidence_profile({"method": "tools/list"}, tmp_path)
    assert "error" in invalid


def test_devin_setup_and_native_plugin_are_copy_only_and_workspace_explicit(tmp_path):
    before = _files(tmp_path)
    setup = mcp_connection_config(tmp_path, "devin")
    assert setup["connection"]["args"][-2:] == ["--profile", "devin"]
    assert str(tmp_path.resolve()) in setup["connection"]["args"]
    assert not setup["writes"] and before == _files(tmp_path)
    root = Path(__file__).resolve().parents[1]
    plugin = json.loads(
        (root / "plugins/code-factory-devin/.devin-plugin/plugin.json").read_text()
    )
    server = plugin["mcpServers"]["code-factory"]
    assert 60 <= len(plugin["description"]) <= 130
    assert plugin["setup"]["steps"] and "cannot run audits" in plugin["setup"]["notice"]
    assert plugin["skills"] == [] and server["command"] == "factory"
    assert "${FACTORY_WORKSPACE_ROOT}" in server["args"]
    assert server["args"][-2:] == ["--profile", "devin"]


def test_devin_config_cli_routes_profile_without_installation(tmp_path, capsys):
    before = _files(tmp_path)
    assert (
        main(["mcp", "config", "--root", str(tmp_path), "--client", "devin", "--json"])
        == 0
    )
    assert json.loads(capsys.readouterr().out)["connection"]["args"][-2:] == [
        "--profile",
        "devin",
    ]
    assert before == _files(tmp_path)


@pytest.mark.parametrize("profile", ["full", "devin"])
def test_real_mcp_cli_stdio_never_records_lifecycle(
    tmp_path, monkeypatch, capsys, profile
):
    import sys
    from factoryline.ops_telemetry import is_read_only_command

    before = _files(tmp_path)
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    monkeypatch.setattr(sys, "stdin", StringIO(json.dumps(request) + "\n"))
    argv = ["mcp", "serve", "--root", str(tmp_path), "--profile", profile]
    assert is_read_only_command(argv)
    assert not is_read_only_command(["mcp", "install", "--root", str(tmp_path)])
    assert main(argv) == 0
    assert "result" in json.loads(capsys.readouterr().out)
    assert before == _files(tmp_path)


def test_mcp_status_declares_default_stdio_and_zero_authority_boundary(tmp_path: Path):
    status = mcp_status(tmp_path)

    assert status["schema"] == "factory.mcp.status.v1"
    assert status["marker"] == "FACTORY_MCP_LOCAL_READ_ONLY"
    assert status["markers"] == ["FACTORY_MCP_LOCAL_READ_ONLY", "MCP_STDLIB_ONLY"]
    assert status["transport"] == "stdio"
    assert status["available_transports"] == [
        "stdio",
        "stateless-streamable-http-local-only",
    ]
    assert status["server"]["streamable_http_protocol_version"] == "2026-07-28"
    assert status["workspace_root"] == str(tmp_path.resolve())
    assert status["tools"] == [
        "verify_claim",
        "factory.status",
        "factory.first_lap_status",
        "factory.agui_review_events",
        "factory.graph_ops",
        "factory.journey_status",
        "factory.evaluate_trace",
        "factory.graph_impact",
        "factory.developer_memory",
        "factory.intent_ledger",
        "factory.judgment_status",
        "factory.judgment_safety_case",
        "factory.langgraph_assurance",
        "factory.next_action",
        "factory.list_receipts",
        "factory.get_receipt",
        "factory.verifier_status",
        "factory.proof_reuse",
        "factory.proof_delta_status",
        "factory.cdte_status",
        "factory.prd_grill_status",
        "factory.intake_status",
        "factory.gauntlet_status",
        "factory.agent_license_status",
        "factory.combine_status",
        "factory.workspace_advisor",
        "factory.ide_playbook",
        "factory.revenue_status",
        "factory.revenue_memory",
        "factory.appforge_status",
        "factory.project_scope_review",
        "factory.oracle_firewall_status",
        "factory.semantic_authority_status",
        "factory.enterprise_enforcement_status",
        "factory.atomic_status",
        "factory.operations_control_status",
        "factory.agentic_control_status",
        "factory.model_route_audit",
        "factory.task_board_status",
        "factory.task_handoff_status",
        "factory.candidate_alignment_status",
        "factory.task_evidence_status",
        "factory.senior_control_status",
        "factory.blueprint_status",
        "factory.update_status",
        "factory.lifecycle_status",
        "factory.repair_loop_status",
        "factory.mission_control_status",
        "factory.context_efficiency_status",
        "factory.intake_parameters_status",
        "factory.deep_audit_status",
        "factory.runtime_audit_status",
        "factory.audit_status",
        "factory.search_audit_rules",
        "factory.audit_convergence_status",
        "factory.agent_bridge_status",
        "factory.agent_handoff_brief",
        "factory.proof_worklog_status",
        "factory.codex_metadata_audit",
        "factory.appforge_oracle_status",
        "factory.appforge_device_reality_status",
        "factory.appforge_release_rehearsal_status",
        "factory.appforge_native_surface_status",
        "factory.appforge_surface_matrix_status",
        "factory.appforge_mobile_evidence_status",
        "factory.release_readiness",
        "factory.release_decision",
        "factory.appforge_storefront_story_status",
        "factory.appforge_fastlane_capture_status",
        "factory.appforge_submission_integrity_status",
        "factory.proof_continuity_status",
        "factory.saas_status",
        "factory.github_overview",
        "factory.audit_taxonomy",
        "factory.audit_agent_context",
        "factory.junie_taxonomy",
        "factory.junie_contribution",
        "factory.junie_review",
        "factory.runtime_coverage_status",
        "factory.agent_proof_mission",
        "factory.jetbrains_handshake",
        "factory.jetbrains_handshake_status",
        "factory.lease_status",
        "factory.verify_receipt",
    ]
    assert status["resources"] == ["factory://status", "factory://graph"]
    assert all(value is False for value in status["authority"].values())


def test_mcp_protocol_parity_is_read_only(tmp_path: Path, monkeypatch):
    initialized = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": MCP_PROTOCOL_VERSION},
        },
        tmp_path,
    )
    assert initialized == {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "marker": "MCP_INITIALIZED",
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "serverInfo": {"name": "code-factory", "version": __version__},
            "capabilities": {"tools": {}, "resources": {}},
        },
    }

    inventory = dispatch({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, tmp_path)
    assert inventory["result"]["marker"] == "FACTORY_MCP_TOOL_INVENTORY"
    assert [tool["name"] for tool in inventory["result"]["tools"]] == mcp_status(
        tmp_path
    )["tools"]
    for tool in inventory["result"]["tools"]:
        annotations = tool["annotations"]
        assert annotations["readOnlyHint"] is True
        assert annotations["destructiveHint"] is False
        assert annotations["idempotentHint"] is True
        assert annotations["openWorldHint"] is (
            tool["name"] == "factory.github_overview"
        )

    junie = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 29,
                "method": "tools/call",
                "params": {"name": "factory.junie_taxonomy"},
            },
            tmp_path,
        )
    )
    assert junie["marker"] == "MCP_JUNIE_TAXONOMY_READ_ONLY"
    assert junie["taxonomy"]["tool_count"] == len(mcp_status(tmp_path)["tools"])
    assert all(value is False for value in junie["taxonomy"]["authority"].values())

    shared_taxonomy = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 2900,
                "method": "tools/call",
                "params": {"name": "factory.audit_taxonomy"},
            },
            tmp_path,
        )
    )
    assert shared_taxonomy["marker"] == "MCP_AUDIT_TAXONOMY_READ_ONLY"
    registry = shared_taxonomy["taxonomy"]
    assert registry["schema"] == "factory.audit-domain-taxonomy.v1"
    assert (
        registry["agent_usage_contract"]["primary_mcp_tool"] == "factory.audit_taxonomy"
    )
    assert (
        registry["agent_usage_contract"]["cli_fallback"]
        == "factory audit taxonomy --json"
    )
    harness = registry["agent_usage_contract"]["native_harness"]
    assert set(harness["capabilities"]) == {
        "context_shards",
        "runtime_audit",
        "repair_branches",
        "incident_triage",
        "activation_experiment",
        "durable_incident_driver",
    }
    assert "unauthenticated" in harness["capabilities"]["context_shards"]["boundary"]
    assert (
        "legacy plans remain serial"
        in harness["capabilities"]["runtime_audit"]["boundary"]
    )
    assert (
        "unknown outcomes never relaunch"
        in harness["capabilities"]["durable_incident_driver"]["boundary"]
    )
    assert any(
        route["route"] == "factory.github_overview"
        for route in registry["agent_usage_contract"]["agent_routes"]
    )
    assert (
        registry["agent_usage_contract"]["connected_repository_context"]["mcp_tool"]
        == "factory.github_overview"
    )
    assert (
        "Before scoping"
        in registry["agent_usage_contract"]["connected_repository_context"]["use_when"]
    )
    assert (
        "account-wide open pull requests and issues"
        in registry["agent_usage_contract"]["connected_repository_context"]["scope"]
    )
    assert {
        route["capability"]
        for route in registry["agent_usage_contract"]["agent_routes"]
    } == {"mcp", "local_cli", "platform_adapter"}
    assert (
        "candidate.candidate_sha256"
        in registry["agent_usage_contract"]["required_report_fields"]
    )
    assert (
        "specialist_role"
        in registry["agent_usage_contract"]["required_agent_action_fields"]
    )
    assert registry["taxonomy_sha256"]
    assert {
        domain_id
        for role in registry["specialist_roles"]
        for domain_id in role["measurement_ids"]
    } == {row["measurement_id"] for row in registry["domains"]}
    assert any(
        row["measurement_id"] == "agent_workflow_effectiveness"
        for row in registry["domains"]
    )
    assert junie["taxonomy"]["audit_taxonomy"] == registry

    agent_context = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 2903,
                "method": "tools/call",
                "params": {
                    "name": "factory.audit_agent_context",
                    "arguments": {"specialist_role": "specialty_ai_security_reviewer"},
                },
            },
            tmp_path,
        )
    )
    assert agent_context["marker"] == "MCP_AUDIT_AGENT_CONTEXT_READ_ONLY"
    assert agent_context["context"]["taxonomy_sha256"] == registry["taxonomy_sha256"]
    assert (
        agent_context["context"]["role_resolution_state"]
        == "RESOLVED_FROM_CANONICAL_REGISTRY"
    )
    assert "not an authentication claim" in agent_context["context"]["identity_scope"]
    assert all(
        value is False for value in agent_context["context"]["authority"].values()
    )
    assert all(
        row["specialist_role"] == "specialty_ai_security_reviewer"
        for row in agent_context["context"]["domains"]
    )

    from factoryline import github_account_overview

    monkeypatch.setattr(
        github_account_overview,
        "build_github_account_overview",
        lambda root, *, limit: {
            "schema": "factory.github-account-overview.v1",
            "state": "COMPLETE",
            "limit": limit,
            "repository": {"hostname": "github.com", "owner": "owner", "name": "repo"},
            "sections": {},
            "authority": {"merge": False},
        },
    )
    github = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 2904,
                "method": "tools/call",
                "params": {
                    "name": "factory.github_overview",
                    "arguments": {"limit": 12},
                },
            },
            tmp_path,
        )
    )
    assert github["marker"] == "MCP_GITHUB_OVERVIEW_READ_ONLY"
    assert github["overview"]["limit"] == 12
    assert "current workspace origin" in github["scope"].lower()
    assert "pull requests/issues visible" in github["scope"]
    invalid_github = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 2905,
            "method": "tools/call",
            "params": {"name": "factory.github_overview", "arguments": {"limit": 0}},
        },
        tmp_path,
    )
    assert invalid_github["error"]["data"]["marker"] == "MCP_INVALID_PARAMS_REJECTED"

    coverage = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 2901,
                "method": "tools/call",
                "params": {"name": "factory.runtime_coverage_status"},
            },
            tmp_path,
        )
    )
    assert coverage["marker"] == "MCP_RUNTIME_COVERAGE_STATUS_READ_ONLY"
    assert coverage["summary"]["state"] == "NOT_RUN"
    assert "files" not in coverage["summary"]
    assert "do not establish assertion strength" in coverage["scope"]
    invalid_coverage = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 2902,
            "method": "tools/call",
            "params": {
                "name": "factory.runtime_coverage_status",
                "arguments": {"module": "../outside.py"},
            },
        },
        tmp_path,
    )
    assert (
        invalid_coverage["error"]["data"]["marker"]
        == "RUNTIME_COVERAGE_MODULE_REJECTED"
    )

    agentic = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 290,
                "method": "tools/call",
                "params": {"name": "factory.agentic_control_status"},
            },
            tmp_path,
        )
    )
    assert agentic["marker"] == "AGENTIC_CONTROL_MCP_READ_ONLY"
    assert agentic["status"]["features"]["capability_registry"]["status"] == "available"
    assert (
        agentic["status"]["features"]["durable_task_cards"]["schema"]
        == "factory.task-card.v1"
    )
    assert all(value is False for value in agentic["status"]["authority"].values())

    board = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 2910,
                "method": "tools/call",
                "params": {"name": "factory.task_board_status", "arguments": {}},
            },
            tmp_path,
        )
    )
    assert board["marker"] == "TASK_BOARD_MCP_READ_ONLY"
    assert board["status"]["task_count"] == 0
    assert board["status"]["dispatcher"] == {
        "poll_interval_seconds": 60,
        "started": False,
    }

    handoff = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 2911,
            "method": "tools/call",
            "params": {"name": "factory.task_handoff_status", "arguments": {}},
        },
        tmp_path,
    )
    assert handoff["error"]["data"]["marker"] == "TASK_HANDOFF_INPUT_REFUSED"

    candidate = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 2912,
            "method": "tools/call",
            "params": {"name": "factory.candidate_alignment_status", "arguments": {}},
        },
        tmp_path,
    )
    assert candidate["error"]["data"]["marker"] == "CANDIDATE_INPUT_REFUSED"

    evidence = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 2913,
            "method": "tools/call",
            "params": {"name": "factory.task_evidence_status", "arguments": {}},
        },
        tmp_path,
    )
    assert evidence["error"]["data"]["marker"] == "TASK_EVIDENCE_INPUT_REFUSED"

    senior = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 2914,
                "method": "tools/call",
                "params": {"name": "factory.senior_control_status", "arguments": {}},
            },
            tmp_path,
        )
    )
    assert senior["marker"] == "SENIOR_CONTROL_MCP_READ_ONLY"
    assert senior["status"]["readiness"] == "AWAITING_BUNDLE"

    blueprint = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 292,
                "method": "tools/call",
                "params": {"name": "factory.blueprint_status"},
            },
            tmp_path,
        )
    )
    assert blueprint["marker"] == "BLUEPRINT_MCP_READ_ONLY"
    assert blueprint["status"]["schema"] == "factory.ai-native-blueprint.v1"

    update = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 293,
            "method": "tools/call",
            "params": {
                "name": "factory.update_status",
                "arguments": {"manifest_path": "missing-update-manifest.json"},
            },
        },
        tmp_path,
    )
    assert update["error"]["data"]["marker"] == "UPDATE_CHECK_REFUSED"

    evidence_path = tmp_path / "junie-evidence.json"
    evidence_path.write_text('{"local": true}\n', encoding="utf-8")
    contribution = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 291,
                "method": "tools/call",
                "params": {
                    "name": "factory.junie_contribution",
                    "arguments": {
                        "taxonomy_sha256": junie["taxonomy"]["taxonomy_sha256"],
                        "tools_called": ["factory.junie_taxonomy", "factory.graph_ops"],
                        "evidence_paths": ["junie-evidence.json"],
                        "changed_paths": [],
                        "change_rationales": {},
                        "contribution": "Mapped the change review to local FactoryLine evidence.",
                        "unknowns": [
                            "A human reviewer still decides whether the change is acceptable."
                        ],
                    },
                },
            },
            tmp_path,
        )
    )
    assert contribution["marker"] == "MCP_JUNIE_CONTRIBUTION_READ_ONLY"
    assert (
        contribution["contribution"]["marker"]
        == "JUNIE_FACTORYLINE_CONTRIBUTION_DECLARED"
    )
    assert contribution["contribution"]["credit_line"].startswith(
        "FactoryLine contribution declared:"
    )
    assert "cannot authenticate Junie" in contribution["contribution"]["claim_boundary"]

    graph = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "factory.graph_ops"},
            },
            tmp_path,
        )
    )
    assert graph == {
        "marker": "MCP_GRAPH_OPS_PARITY",
        "graph": graph_ops_snapshot(tmp_path),
    }

    summary = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {
                    "name": "factory.graph_ops",
                    "arguments": {"format": "summary"},
                },
            },
            tmp_path,
        )
    )
    assert summary["marker"] == "MCP_GRAPH_OPS_PARITY"
    assert (
        summary["summary"]["graph_sha256"]
        == graph_ops_snapshot(tmp_path)["graph_sha256"]
    )

    metadata = tmp_path / "run.json"
    metadata.write_text(
        json.dumps({"status": "complete", "intent_id": "mission-1"}), encoding="utf-8"
    )
    before = _files(tmp_path)
    audit = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {
                    "name": "factory.codex_metadata_audit",
                    "arguments": {"paths": ["run.json"]},
                },
            },
            tmp_path,
        )
    )
    assert audit["marker"] == "MCP_CODEX_METADATA_AUDIT_READ_ONLY"
    assert audit["audit"]["status"] == "REVIEW_REQUIRED"
    assert audit["scope"].startswith("Read-only local metadata integrity")

    impact = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "factory.graph_impact",
                    "arguments": {"changed_paths": ["input.txt"]},
                },
            },
            tmp_path,
        )
    )
    assert impact == {
        "marker": "MCP_GRAPH_IMPACT_PARITY",
        "impact": graph_ops_impact(tmp_path, ["input.txt"]),
    }

    memory = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {
                    "name": "factory.developer_memory",
                    "arguments": {"changed_paths": ["input.txt"]},
                },
            },
            tmp_path,
        )
    )
    assert memory["marker"] == "MCP_DEVELOPER_MEMORY_READ_ONLY"
    assert memory["brief"]["schema"] == "factory.developer-memory-brief.v1"
    assert memory["brief"]["authority"]["external_effects"] is False

    intent_ledger = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {
                    "name": "factory.intent_ledger",
                    "arguments": {
                        "change_list": "Billing cancellation",
                        "changed_paths": ["input.txt"],
                    },
                },
            },
            tmp_path,
        )
    )
    assert intent_ledger["marker"] == "MCP_INTENT_LEDGER_READ_ONLY"
    assert intent_ledger["ledger"]["state"] == "uncontracted"
    assert all(
        value is False for value in intent_ledger["ledger"]["authority"].values()
    )

    judgment = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 43,
                "method": "tools/call",
                "params": {"name": "factory.judgment_status"},
            },
            tmp_path,
        )
    )
    assert judgment["marker"] == "MCP_JUDGMENT_STATUS_READ_ONLY"
    assert judgment["status"]["state"] == "empty"

    safety_case = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 44,
                "method": "tools/call",
                "params": {
                    "name": "factory.judgment_safety_case",
                    "arguments": {"changed_paths": ["input.txt"]},
                },
            },
            tmp_path,
        )
    )
    assert safety_case["marker"] == "MCP_JUDGMENT_SAFETY_CASE_READ_ONLY"
    assert safety_case["safety_case"]["route"] == "GREEN"
    assert all(
        value is False for value in safety_case["safety_case"]["authority"].values()
    )

    next_action = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "factory.next_action"},
            },
            tmp_path,
        )
    )
    snapshot = graph_ops_snapshot(tmp_path)
    assert next_action == {
        "marker": "MCP_GRAPH_OPS_PARITY",
        "graph_sha256": snapshot["graph_sha256"],
        "recommendation": snapshot["recommendation"],
        "daily_action": snapshot["mission_control"]["daily_action"],
        "authority": snapshot["authority"],
    }
    assert next_action["daily_action"]["execution"] == "NOT_RUN"
    assert next_action["daily_action"]["audit_state"] == "NOT_REQUESTED"
    assert not any(next_action["daily_action"]["authority"].values())

    resources = dispatch(
        {"jsonrpc": "2.0", "id": 6, "method": "resources/list"}, tmp_path
    )
    assert resources["result"]["marker"] == "MCP_RESOURCES_PARITY"
    assert [item["uri"] for item in resources["result"]["resources"]] == mcp_status(
        tmp_path
    )["resources"]
    resource = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "resources/read",
            "params": {"uri": "factory://graph"},
        },
        tmp_path,
    )
    assert resource["result"]["marker"] == "MCP_RESOURCES_PARITY"
    assert json.loads(resource["result"]["contents"][0]["text"]) == graph_ops_snapshot(
        tmp_path
    )
    assert _files(tmp_path) == before


def test_mcp_project_scope_review_routes_matching_prd_scopes_read_only(tmp_path: Path):
    appforge_prd = tmp_path / "specs" / "mobile-app-prd.md"
    saas_spec = tmp_path / "specs" / "saas-spec.md"
    appforge_prd.parent.mkdir()
    appforge_prd.write_text(
        "# iOS mobile app requirements\nThe app uses SwiftUI and TestFlight.",
        encoding="utf-8",
    )
    saas_spec.write_text(
        "# SaaS specification\nOAuth/OIDC login, subscriptions, billing and entitlements.",
        encoding="utf-8",
    )
    result = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {
                    "name": "factory.project_scope_review",
                    "arguments": {
                        "source_paths": [
                            "specs/mobile-app-prd.md",
                            "specs/saas-spec.md",
                        ]
                    },
                },
            },
            tmp_path,
        )
    )
    assert result["schema"] == "factory.project-scope-review.v1"
    assert result["marker"] == "MCP_PROJECT_SCOPE_REVIEW_READ_ONLY"
    assert result["state"] == "routed"
    assert result["sources"] == ["specs/mobile-app-prd.md", "specs/saas-spec.md"]
    assert result["routes"]["appforge"]["implementation"] == "factory.appforge_status"
    assert (
        result["routes"]["appforge"]["status"]["marker"] == "APPFORGE_DESIGN_READ_ONLY"
    )
    assert result["routes"]["saasforge"]["implementation"] == (
        "factory.saas_status (provider-neutral saas_proof)"
    )
    assert result["routes"]["saasforge"]["status"]["marker"] == "SAAS_PROOF_READ_ONLY"
    assert all(value is False for value in result["authority"].values())


def test_mcp_project_scope_review_does_not_route_unmatched_specs(tmp_path: Path):
    source = tmp_path / "specs" / "generic.md"
    source.parent.mkdir()
    source.write_text(
        "# Static documentation\nNo app, billing, or identity requirements.",
        encoding="utf-8",
    )
    result = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {
                    "name": "factory.project_scope_review",
                    "arguments": {"source_paths": ["specs/generic.md"]},
                },
            },
            tmp_path,
        )
    )
    assert result["state"] == "no_matching_scope"
    assert result["routes"] == {}


def test_mcp_project_scope_review_rejects_paths_outside_workspace(tmp_path: Path):
    response = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 43,
            "method": "tools/call",
            "params": {
                "name": "factory.project_scope_review",
                "arguments": {"source_paths": ["../outside.md"]},
            },
        },
        tmp_path,
    )
    assert response["error"]["data"]["marker"] == "MCP_INVALID_PARAMS_REJECTED"


def test_mcp_first_lap_status_is_integrity_checked_and_read_only(tmp_path: Path):
    from factoryline.first_lap import initialize_first_lap

    initialize_first_lap(
        tmp_path,
        mission="Ship the approved outcome",
        journeys=["User can complete the flow"],
        holdouts=["Invalid input is rejected"],
    )
    before = _files(tmp_path)
    status = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 901,
                "method": "tools/call",
                "params": {"name": "factory.first_lap_status"},
            },
            tmp_path,
        )
    )
    assert status["marker"] == "MCP_FIRST_LAP_STATUS_READ_ONLY"
    assert status["status"]["marker"] == "FIRST_LAP_INITIALIZED"
    assert status["status"]["state"] == "INITIALIZED"
    assert status["status"]["journey_count"] == 1
    assert all(item["state"] == "VERIFIED" for item in status["status"]["artifacts"])
    assert all(value is False for value in status["status"]["authority"].values())
    events = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 902,
                "method": "tools/call",
                "params": {"name": "factory.agui_review_events"},
            },
            tmp_path,
        )
    )
    assert events["marker"] == "MCP_AGUI_REVIEW_EVENTS_READ_ONLY"
    assert [event["type"] for event in events["events"]] == [
        "RUN_STARTED",
        "STATE_SNAPSHOT",
        "REVIEW_CARD",
        "RUN_FINISHED",
    ]
    assert all(
        event["payload"].get("authority", {}).get("release") is False
        for event in events["events"]
        if isinstance(event.get("payload"), dict) and "authority" in event["payload"]
    )
    assert _files(tmp_path) == before


def test_mcp_revenue_appforge_saas_and_memory_tools_are_read_only(tmp_path: Path):
    before = _files(tmp_path)
    revenue = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 80,
                "method": "tools/call",
                "params": {"name": "factory.revenue_status"},
            },
            tmp_path,
        )
    )
    assert revenue["marker"] == "MCP_REVENUEFORGE_READ_ONLY"
    assert revenue["status"]["marker"] == "GRAPH_OPS_REVENUEFORGE_READ_ONLY"

    memory = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 81,
                "method": "tools/call",
                "params": {
                    "name": "factory.revenue_memory",
                    "arguments": {"app_id": "example.app", "journey": "purchase"},
                },
            },
            tmp_path,
        )
    )
    assert memory["marker"] == "MCP_REVENUEFORGE_MEMORY_READ_ONLY"
    assert memory["status"]["status"] == "empty"

    appforge = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 82,
                "method": "tools/call",
                "params": {"name": "factory.appforge_status"},
            },
            tmp_path,
        )
    )
    assert appforge["marker"] == "MCP_APPFORGE_READ_ONLY"
    assert appforge["status"]["marker"] == "APPFORGE_DESIGN_READ_ONLY"
    assert all(value is False for value in appforge["status"]["authority"].values())
    oracle = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 821,
                "method": "tools/call",
                "params": {"name": "factory.oracle_firewall_status"},
            },
            tmp_path,
        )
    )
    assert oracle["marker"] == "MCP_ORACLE_FIREWALL_READ_ONLY"
    assert oracle["status"]["marker"] == "ORACLE_FIREWALL_READ_ONLY"
    semantic = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 8210,
                "method": "tools/call",
                "params": {"name": "factory.semantic_authority_status"},
            },
            tmp_path,
        )
    )
    assert semantic["marker"] == "MCP_SEMANTIC_AUTHORITY_READ_ONLY"
    assert semantic["status"]["marker"] == "SEMANTIC_AUTHORITY_READ_ONLY"
    assert all(value is False for value in semantic["status"]["authority"].values())
    enterprise = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 82101,
                "method": "tools/call",
                "params": {"name": "factory.enterprise_enforcement_status"},
            },
            tmp_path,
        )
    )
    assert enterprise["marker"] == "MCP_ENTERPRISE_ENFORCEMENT_READ_ONLY"
    assert enterprise["status"]["marker"] == "ENTERPRISE_ENFORCEMENT_READ_ONLY"
    assert all(value is False for value in enterprise["status"]["authority"].values())
    assert (
        enterprise["status"]["runner_admission"]["marker"]
        == "RUNNER_ADMISSION_READ_ONLY"
    )
    assert all(
        value is False
        for value in enterprise["status"]["runner_admission"]["authority"].values()
    )
    atomic = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 8211,
                "method": "tools/call",
                "params": {"name": "factory.atomic_status"},
            },
            tmp_path,
        )
    )
    assert atomic["marker"] == "ATOMIC_MCP_READ_ONLY"
    assert atomic["status"]["marker"] == "ATOMIC_MCP_READ_ONLY"
    assert all(value is False for value in atomic["status"]["authority"].values())
    appforge_oracle = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 822,
                "method": "tools/call",
                "params": {"name": "factory.appforge_oracle_status"},
            },
            tmp_path,
        )
    )
    assert appforge_oracle["marker"] == "MCP_APPFORGE_ORACLE_READ_ONLY"
    assert appforge_oracle["status"]["marker"] == "APPFORGE_ORACLE_AUTHORITY_READ_ONLY"
    device_reality = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 8221,
                "method": "tools/call",
                "params": {"name": "factory.appforge_device_reality_status"},
            },
            tmp_path,
        )
    )
    assert device_reality["marker"] == "MCP_APPFORGE_DEVICE_REALITY_READ_ONLY"
    assert device_reality["status"]["marker"] == "APPFORGE_DEVICE_REALITY_READ_ONLY"
    rehearsal = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 8222,
                "method": "tools/call",
                "params": {"name": "factory.appforge_release_rehearsal_status"},
            },
            tmp_path,
        )
    )
    assert rehearsal["marker"] == "MCP_APPFORGE_RELEASE_REHEARSAL_READ_ONLY"
    assert rehearsal["status"]["marker"] == "APPFORGE_RELEASE_REHEARSAL_READ_ONLY"
    native_surface = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 8223,
                "method": "tools/call",
                "params": {"name": "factory.appforge_native_surface_status"},
            },
            tmp_path,
        )
    )
    assert native_surface["marker"] == "MCP_APPFORGE_NATIVE_SURFACE_READ_ONLY"
    assert native_surface["status"]["marker"] == "APPFORGE_NATIVE_SURFACE_READ_ONLY"
    surface_matrix = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 8224,
                "method": "tools/call",
                "params": {"name": "factory.appforge_surface_matrix_status"},
            },
            tmp_path,
        )
    )
    assert surface_matrix["marker"] == "MCP_APPFORGE_SURFACE_MATRIX_READ_ONLY"

    mobile_evidence = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 82241,
                "method": "tools/call",
                "params": {"name": "factory.appforge_mobile_evidence_status"},
            },
            tmp_path,
        )
    )
    assert mobile_evidence["marker"] == "MCP_APPFORGE_MOBILE_EVIDENCE_READ_ONLY"
    assert mobile_evidence["status"]["marker"] == "APPFORGE_MOBILE_EVIDENCE_READ_ONLY"
    assert surface_matrix["status"]["marker"] == "APPFORGE_SURFACE_MATRIX_READ_ONLY"
    storefront_story = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 8225,
                "method": "tools/call",
                "params": {"name": "factory.appforge_storefront_story_status"},
            },
            tmp_path,
        )
    )
    assert storefront_story["marker"] == "MCP_APPFORGE_STOREFRONT_STORY_READ_ONLY"
    assert storefront_story["status"]["marker"] == "APPFORGE_STOREFRONT_STORY_READ_ONLY"
    fastlane_capture = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 8226,
                "method": "tools/call",
                "params": {"name": "factory.appforge_fastlane_capture_status"},
            },
            tmp_path,
        )
    )
    assert fastlane_capture["marker"] == "MCP_APPFORGE_FASTLANE_CAPTURE_READ_ONLY"
    assert fastlane_capture["status"]["marker"] == "APPFORGE_FASTLANE_CAPTURE_READ_ONLY"
    assert all(
        value is False for value in fastlane_capture["status"]["authority"].values()
    )
    saas = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 83,
                "method": "tools/call",
                "params": {"name": "factory.saas_status"},
            },
            tmp_path,
        )
    )
    assert saas["marker"] == "MCP_SAAS_PROOF_READ_ONLY"
    assert saas["status"]["marker"] == "SAAS_PROOF_READ_ONLY"
    assert all(value is False for value in saas["status"]["authority"].values())
    assert _files(tmp_path) == before


def test_mcp_judgment_safety_case_accepts_only_a_hash_bound_declared_change_profile(
    tmp_path: Path,
):
    core = {
        "schema": "factory.judgment.change-profile.v1",
        "changed": [{"path": "src/service.py", "change_kinds": ["public-api"]}],
    }
    profile = {
        **core,
        "profile_sha256": hashlib.sha256(
            json.dumps(
                core, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("utf-8")
        ).hexdigest(),
    }
    (tmp_path / "change-profile.json").write_text(json.dumps(profile), encoding="utf-8")
    before = _files(tmp_path)

    result = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 45,
                "method": "tools/call",
                "params": {
                    "name": "factory.judgment_safety_case",
                    "arguments": {
                        "changed_paths": ["src/service.py"],
                        "change_profile": "change-profile.json",
                    },
                },
            },
            tmp_path,
        )
    )

    safety_case = result["safety_case"]
    assert result["marker"] == "MCP_JUDGMENT_SAFETY_CASE_READ_ONLY"
    assert safety_case["route"] == "GREEN"
    assert safety_case["profile"]["state"] == "valid"
    assert safety_case["facts"]["source_semantics_inferred"] is False
    assert _files(tmp_path) == before


def test_mcp_langgraph_assurance_reads_existing_receipts_without_execution(
    tmp_path: Path,
):
    def record(run_id: str, outcome: str) -> Path:
        recorder = LangGraphTransitionRecorder("agent-graph", run_id)
        recorder.record_transition(
            "route",
            superstep=1,
            checkpoint_id="cp-1",
            before_state={"request": "secret"},
            after_state={"request": "secret", "outcome": outcome},
            decision={"route": outcome, "reason": "private reason"},
        )
        recorder.seal(tmp_path, f".factory/langgraph/{run_id}.json")
        return tmp_path / ".factory" / "langgraph" / f"{run_id}.json"

    reference = record("reference", "allow")
    resumed = record("resumed", "deny")
    before = _files(tmp_path)
    result = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 88,
                "method": "tools/call",
                "params": {
                    "name": "factory.langgraph_assurance",
                    "arguments": {
                        "reference": reference.relative_to(tmp_path).as_posix(),
                        "resumed": resumed.relative_to(tmp_path).as_posix(),
                    },
                },
            },
            tmp_path,
        )
    )

    assert result["marker"] == "LANGGRAPH_MCP_READ_ONLY"
    assert result["assurance"]["verdict"] == "REVIEW_REQUIRED"
    assert all(value is False for value in result["assurance"]["authority"].values())
    assert '"secret"' not in json.dumps(result)
    assert _files(tmp_path) == before


def test_mcp_receipt_poll_binds_filters_and_bytes_in_one_read(tmp_path, monkeypatch):
    import os

    receipt = tmp_path / "receipts" / "a.json"
    receipt.parent.mkdir()
    receipt.write_bytes(b'{"feature":"app","result":1}')
    initial = receipt.stat()
    original = Path.open
    reads = []

    def track(path, *args, **kwargs):
        if path == receipt and args and args[0] == "rb":
            reads.append(path)
        return original(path, *args, **kwargs)

    def call(name="list_receipts", **arguments):
        reads.clear()
        response = dispatch(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "factory." + name, "arguments": arguments},
            },
            tmp_path,
        )
        assert reads == [receipt]
        return _content(response)

    monkeypatch.setattr(Path, "open", track)
    first = call(feature="app")
    digest = first["catalog_sha256"]
    assert len(digest) == 64
    assert call(feature="app", if_catalog_sha256=digest) == {
        "marker": "MCP_RECEIPTS_UNCHANGED",
        "catalog_sha256": digest,
        "verification": "not_run",
    }
    assert call(if_catalog_sha256=digest)["catalog_sha256"] != digest
    assert (
        call(feature="app", limit=1, if_catalog_sha256=digest)["catalog_sha256"]
        != digest
    )
    raw = b'{"feature":"app","result":2}'
    receipt.write_bytes(raw)
    os.utime(receipt, ns=(initial.st_atime_ns, initial.st_mtime_ns))
    changed = call(feature="app", if_catalog_sha256=digest)
    assert changed["catalog_sha256"] != digest
    for query in [{"feature": "app"}, {"path": "receipts/a.json"}]:
        result = call("get_receipt", **query)
        assert result["receipt"]["result"] == 2
        assert result["metadata"] == changed["entries"][0]
        assert result["metadata"]["content_sha256"] == hashlib.sha256(raw).hexdigest()
    for bad in [b"invalid", b"[" * 10000, b" " * (mcp._MAX_RECEIPT_BYTES + 1)]:
        receipt.write_bytes(bad)
        assert call(if_catalog_sha256=digest)["catalog_sha256"] is None


@pytest.mark.parametrize(
    "invalid", [None, 1, True, "A" * 64, "0" * 63, "0" * 64 + "\n"]
)
def test_mcp_rejects_malformed_catalog_digest(tmp_path, invalid):
    response = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "factory.list_receipts",
                "arguments": {"if_catalog_sha256": invalid},
            },
        },
        tmp_path,
    )
    assert response["error"]["code"] == -32602


def test_mcp_read_only_receipt_and_gate_status_tools(tmp_path: Path):
    receipt = tmp_path / "receipts" / "build.json"
    receipt.parent.mkdir()
    receipt.write_text(
        json.dumps(
            {
                "schema": "factory.receipt.v1",
                "feature": "checkout",
                "created_at": "2026-08-08T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    session = tmp_path / ".factory" / "verifier-sessions" / "checkout.session.json"
    session.parent.mkdir(parents=True)
    session.write_text(
        json.dumps(
            {
                "schema": "factory.verifier-session.v1",
                "mission_id": "checkout",
                "session_sha256": "a" * 64,
                "budgets": {
                    "max_attempts": 5,
                    "max_wall_seconds": 3600,
                    "max_tokens": 100000,
                    "max_cost_usd": 25.0,
                },
            }
        ),
        encoding="utf-8",
    )
    prd = tmp_path / "PRD.md"
    prd.write_text("# Checkout", encoding="utf-8")
    before = _files(tmp_path)

    listed = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "factory.list_receipts",
                    "arguments": {"feature": "checkout"},
                },
            },
            tmp_path,
        )
    )
    assert listed["marker"] == "MCP_RECEIPTS_UNASSESSED"
    assert listed["entries"][0]["assessment"] == "unassessed"

    loaded = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "factory.get_receipt",
                    "arguments": {"path": "receipts/build.json"},
                },
            },
            tmp_path,
        )
    )
    assert loaded["receipt"]["feature"] == "checkout"
    assert loaded["metadata"]["verification"] == "not_run"

    verifier = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "factory.verifier_status",
                    "arguments": {"mission": "checkout"},
                },
            },
            tmp_path,
        )
    )
    assert verifier["worker"]["result"] == "not_supplied"
    assert verifier["budget"]["remaining"] == "unobserved"

    reuse = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "factory.proof_reuse",
                    "arguments": {"gate": "python-tests"},
                },
            },
            tmp_path,
        )
    )
    assert reuse["disposition"] == "BLOCK"

    cdte = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "factory.cdte_status"},
            },
            tmp_path,
        )
    )
    assert cdte["marker"] == "MCP_CDTE_SCAN_REQUIRED"

    advisor = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "factory.workspace_advisor"},
            },
            tmp_path,
        )
    )
    assert advisor["marker"] == "MCP_WORKSPACE_ADVISOR_READ_ONLY"
    assert advisor["report"]["marker"] == "WORKSPACE_ADVISOR_LOCAL_READ_ONLY"
    assert advisor["scope"].startswith("In-memory local")
    assert _files(tmp_path) == before

    grill = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "factory.prd_grill_status",
                    "arguments": {"prd_path": "PRD.md"},
                },
            },
            tmp_path,
        )
    )
    assert grill["marker"] == "MCP_PRD_GRILL_REQUIRED"
    assert _files(tmp_path) == before

    intake = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "factory.intake_status",
                    "arguments": {"prd_path": "PRD.md"},
                },
            },
            tmp_path,
        )
    )
    assert intake["marker"] == "MCP_INTAKE_READ_ONLY"
    assert intake["status"]["marker"] == "INTAKE_CONFIRMATION_REQUIRED"
    assert _files(tmp_path) == before

    gauntlet = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "factory.gauntlet_status", "arguments": {}},
            },
            tmp_path,
        )
    )
    assert gauntlet["marker"] == "MCP_GAUNTLET_READ_ONLY"
    assert gauntlet["status"]["entries"] == []

    licenses = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "factory.agent_license_status", "arguments": {}},
            },
            tmp_path,
        )
    )
    assert licenses["marker"] == "MCP_AGENT_LICENSE_READ_ONLY"
    assert licenses["status"]["licenses"] == []

    combine = _content(
        dispatch(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "factory.combine_status", "arguments": {}},
            },
            tmp_path,
        )
    )
    assert combine["marker"] == "MCP_COMBINE_READ_ONLY"
    assert combine["status"]["scoreboards"] == []
    assert _files(tmp_path) == before


def test_mcp_rejects_malformed_and_unsafe_requests_without_writing(tmp_path: Path):
    before = _files(tmp_path)
    requests = [
        {"id": 1, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "unknown"},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "factory.graph_impact",
                "arguments": {"changed_paths": ["../outside.txt"]},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "factory.graph_impact",
                "arguments": {"changed_paths": [str(tmp_path / "outside.txt")]},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "factory.get_receipt",
                "arguments": {"path": "../outside.json"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "factory.prd_grill_status",
                "arguments": {"prd_path": "../outside.md"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "factory.intake_status",
                "arguments": {"prd_path": "../outside.md"},
            },
        },
    ]
    for request in requests:
        response = dispatch(request, tmp_path)
        invalid_request = request.get("jsonrpc") != "2.0"
        assert response["error"]["code"] == (-32600 if invalid_request else -32602)
        assert response["error"]["data"]["marker"] == "MCP_INVALID_PARAMS_REJECTED"

    unknown_method = dispatch(
        {"jsonrpc": "2.0", "id": 7, "method": "factory/nope"}, tmp_path
    )
    assert unknown_method["error"]["code"] == -32601
    assert unknown_method["error"]["data"]["marker"] == "MCP_UNKNOWN_METHOD_REJECTED"
    missing_root = dispatch(
        {"jsonrpc": "2.0", "id": 8, "method": "tools/list"}, tmp_path / "missing"
    )
    assert missing_root["error"]["code"] == -32602
    assert missing_root["error"]["data"]["marker"] == "MCP_INVALID_PARAMS_REJECTED"
    assert _files(tmp_path) == before


def test_mcp_stdio_emits_only_newline_delimited_json_rpc(tmp_path: Path):
    incoming = StringIO(
        '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'
        "this is not json\n"
        '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
    )
    outgoing = StringIO()

    assert serve_stdio(tmp_path, input_stream=incoming, output_stream=outgoing) == 0
    lines = outgoing.getvalue().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["result"]["marker"] == "FACTORY_MCP_TOOL_INVENTORY"
    assert (
        json.loads(lines[1])["error"]["data"]["marker"] == "MCP_INVALID_PARAMS_REJECTED"
    )


@pytest.mark.parametrize("method", ["tools/list", "resources/list"])
@pytest.mark.parametrize(
    "params",
    [
        None,
        {},
        {"cursor": None},
        {"_meta": {}},
        {"_meta": None},
        {"cursor": None, "_meta": {"progressToken": "probe"}},
    ],
)
def test_mcp_empty_list_params_and_request_metadata_allow_discovery(
    tmp_path, method, params
):
    request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    baseline = dispatch({**request, "params": {}}, tmp_path)
    assert dispatch(request, tmp_path) == baseline


@pytest.mark.parametrize("method", ["tools/list", "resources/list"])
@pytest.mark.parametrize(
    "params",
    [
        {"cursor": "unknown"},
        {"root": "/other"},
        {"_meta": []},
        {"_meta": "invalid"},
        {"cursor": False},
        [],
    ],
)
def test_mcp_request_metadata_preserves_rejection_of_state_and_unknown_params(
    tmp_path, method, params
):
    result = dispatch(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, tmp_path
    )
    assert result["error"]["code"] == -32602
    assert result["error"]["data"]["marker"] == "MCP_INVALID_PARAMS_REJECTED"


@pytest.mark.parametrize(
    "method, params",
    [
        ("tools/call", {"name": "factory.status", "arguments": {}}),
        ("resources/read", {"uri": "factory://status"}),
    ],
)
def test_mcp_request_metadata_is_transport_only_and_cannot_retarget_workspace(
    tmp_path, method, params
):
    request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    baseline = dispatch(request, tmp_path)
    actual = dispatch(
        {
            **request,
            "params": {
                **params,
                "_meta": {"progressToken": "probe", "root": "/other", "approval": True},
            },
        },
        tmp_path,
    )
    assert actual == baseline
    payload = (
        _content(actual)
        if method == "tools/call"
        else json.loads(actual["result"]["contents"][0]["text"])
    )
    assert payload["workspace_root"] == str(tmp_path.resolve())
    assert not any(payload["authority"].values())


def test_mcp_protocol_metadata_stdio_initialize_discover_and_read_status(tmp_path):
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "Codex-compatible-probe", "version": "1"},
                "_meta": {},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {"cursor": None, "_meta": {"progressToken": "probe"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "factory.status",
                "arguments": {},
                "_meta": {"progressToken": "probe"},
            },
        },
    ]
    before = _files(tmp_path)
    incoming = StringIO("\n".join(json.dumps(row) for row in requests) + "\n")
    outgoing = StringIO()
    assert serve_stdio(tmp_path, input_stream=incoming, output_stream=outgoing) == 0
    replies = [json.loads(line) for line in outgoing.getvalue().splitlines()]
    assert len(replies) == 3
    assert all("error" not in reply for reply in replies)
    assert "factory.status" in {row["name"] for row in replies[1]["result"]["tools"]}
    assert _content(replies[2])["workspace_root"] == str(tmp_path.resolve())
    assert _files(tmp_path) == before


def test_mcp_request_metadata_cannot_relax_tool_arguments(tmp_path):
    response = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "factory.status",
                "arguments": {"root": "/other"},
                "_meta": {},
            },
        },
        tmp_path,
    )
    assert response["error"]["code"] == -32602


def test_mcp_protocol_metadata_stateless_keeps_original_request_binding(tmp_path):
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {"_meta": {"progressToken": "probe"}},
    }
    response = mcp.dispatch_stateless(request, tmp_path)
    assert response["response"] == dispatch({**request, "params": {}}, tmp_path)
    assert (
        response["request_sha256"]
        == hashlib.sha256(mcp._canonical(request).encode()).hexdigest()
    )
    assert not any(response["authority"].values())


def test_mcp_protocol_metadata_real_stdio_process(tmp_path):
    import subprocess
    import sys

    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "probe", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {"cursor": None, "_meta": {"progressToken": "probe"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "factory.status",
                "arguments": {},
                "_meta": {"root": "/other"},
            },
        },
    ]
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "factoryline.cli",
            "mcp",
            "serve",
            "--root",
            str(tmp_path),
        ],
        cwd=Path(mcp.__file__).resolve().parent.parent,
        input="\n".join(json.dumps(row) for row in requests) + "\n",
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0 and not result.stderr
    replies = [json.loads(line) for line in result.stdout.splitlines()]
    assert [row["id"] for row in replies] == [1, 2, 3]
    assert all("error" not in row for row in replies)
    assert len(replies[1]["result"]["tools"]) == len(mcp._tool_definitions())
    status = _content(replies[2])
    assert status["workspace_root"] == str(tmp_path.resolve())
    assert not any(status["authority"].values())
    assert _files(tmp_path) == {}


def test_release_gate_input_required_is_deterministic_and_authority_free() -> None:
    card = {
        "feature": "payments",
        "state": "LOCAL_EVIDENCE_BLOCKED",
        "classification": "local_evidence_failure",
        "blockers": [
            {
                "source": "strict_release_verification",
                "code": "RELEASE_CONTRACT_MISSING",
                "detail": "contract absent",
            }
        ],
        "next_action": {"action": "create_or_restore_release_contract"},
    }
    first = release_gate_input_required(card)
    second = release_gate_input_required(card)
    assert first == second
    assert first["type"] == "input_required"
    assert first["toolCallId"].startswith("release-gate:")
    assert first["context"]["proofCardHash"].startswith("sha256:")
    assert first["context"]["hasUnresolvedProofDebt"] is True
    assert first["context"]["proofDebt"] == ["RELEASE_CONTRACT_MISSING"]
    assert first["inputSchema"]["required"] == ["decision", "reviewerIdentity"]
    assert all(value is False for value in first["authority"].values())
    assert "does not" in first["claim_boundary"]


def test_release_gate_input_required_preserves_empty_proof_debt() -> None:
    card = {
        "feature": "payments",
        "state": "EXTERNAL_GATES_UNOBSERVED",
        "next_action": {"action": "review_external_publish_gates"},
    }
    result = release_gate_input_required(card)
    assert result["context"]["hasUnresolvedProofDebt"] is False
    assert result["context"]["proofDebt"] == []
    assert result["context"]["nextFactDerivedAction"] == "review_external_publish_gates"


def test_release_gate_input_required_projects_explicit_failed_lane() -> None:
    card = {
        "feature": "payments",
        "state": "LOCAL_EVIDENCE_BLOCKED",
        "blockers": [
            {
                "lane": "authorization_tenant_isolation",
                "rejectionCondition": "CF-RULE-AUTH-04",
                "evidenceDigest": "sha256:evidence_456",
                "riskSeverity": "HIGH",
                "code": "AUTH_TENANT_SCOPE",
            }
        ],
    }
    result = release_gate_input_required(card)
    assert "1 failed audit lane(s)" in result["prompt"]
    assert result["context"]["failedLanes"] == [
        {
            "lane": "authorization_tenant_isolation",
            "rejectionCondition": "CF-RULE-AUTH-04",
            "evidenceDigest": "sha256:evidence_456",
            "riskSeverity": "HIGH",
        }
    ]


def test_release_gate_completed_is_deterministic_and_authority_free() -> None:
    card = {"feature": "payments", "state": "EXTERNAL_GATES_UNOBSERVED"}
    challenge = release_gate_input_required(card)
    human_input = {
        "decision": "APPROVE_RELEASE",
        "reviewerIdentity": "dev-lead@company.com",
        "reviewerNotes": "Local evidence reviewed.",
    }
    first = release_gate_completed(
        card,
        human_input,
        tool_call_id=challenge["toolCallId"],
        proof_card_hash=challenge["context"]["proofCardHash"],
    )
    second = release_gate_completed(
        card,
        human_input,
        tool_call_id=challenge["toolCallId"],
        proof_card_hash=challenge["context"]["proofCardHash"],
    )
    assert first == second
    assert first["type"] == "completed"
    assert first["status"] == "RELEASE_APPROVED"
    assert first["receiptHash"].startswith("sha256:")
    assert "permanently sealed by dev-lead@company.com" in first["summary"]
    assert all(value is False for value in first["authority"].values())
    assert "does not approve" in first["claim_boundary"]


def test_release_gate_completed_requires_proof_debt_acknowledgement() -> None:
    card = {
        "feature": "payments",
        "state": "LOCAL_EVIDENCE_BLOCKED",
        "blockers": [{"code": "RELEASE_CONTRACT_MISSING"}],
    }
    challenge = release_gate_input_required(card)
    with pytest.raises(McpMrtError, match="acknowledgement") as exc_info:
        release_gate_completed(
            card,
            {"decision": "APPROVE_RELEASE", "reviewerIdentity": "lead"},
            tool_call_id=challenge["toolCallId"],
            proof_card_hash=challenge["context"]["proofCardHash"],
        )
    assert exc_info.value.marker == "MCP2_RELEASE_DEBT_UNACKNOWLEDGED"
    result = release_gate_completed(
        card,
        {
            "decision": "APPROVE_RELEASE",
            "reviewerIdentity": "lead",
            "acknowledgedProofDebt": ["RELEASE_CONTRACT_MISSING"],
        },
        tool_call_id=challenge["toolCallId"],
        proof_card_hash=challenge["context"]["proofCardHash"],
    )
    assert result["status"] == "RELEASE_APPROVED"


def test_release_gate_completed_rejects_invalid_input_and_binding_mismatch() -> None:
    card = {"feature": "payments", "state": "EXTERNAL_GATES_UNOBSERVED"}
    with pytest.raises(McpMrtError, match="decision"):
        release_gate_completed(
            card, {"decision": "INVALID", "reviewerIdentity": "lead"}
        )
    with pytest.raises(McpMrtError) as exc_info:
        release_gate_completed(
            card,
            {"decision": "REJECT_RELEASE", "reviewerIdentity": "lead"},
            tool_call_id="release-gate:wrong",
            proof_card_hash=release_gate_input_required(card)["context"][
                "proofCardHash"
            ],
        )
    assert exc_info.value.marker == "MCP2_RELEASE_GATE_BINDING_MISMATCH"


def test_release_gate_completed_requires_both_stateless_bindings() -> None:
    card = {"feature": "payments", "state": "EXTERNAL_GATES_UNOBSERVED"}
    challenge = release_gate_input_required(card)
    with pytest.raises(McpMrtError) as exc_info:
        release_gate_completed(
            card,
            {"decision": "REJECT_RELEASE", "reviewerIdentity": "lead"},
            tool_call_id=challenge["toolCallId"],
        )
    assert exc_info.value.marker == "MCP2_RELEASE_GATE_BINDING_MISMATCH"


def test_factory_release_decision_bridges_both_stateless_mrt_legs(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    card = {"feature": "payments", "state": "EXTERNAL_GATES_UNOBSERVED"}
    monkeypatch.setattr(mcp, "release_decision_card", lambda _root, _feature: card)
    challenge = mcp._release_decision_status(tmp_path, {"feature": "payments"})
    challenge_payload = challenge["mcp2"]
    completed = mcp._release_decision_status(
        tmp_path,
        {
            "feature": "payments",
            "tool_call_id": challenge_payload["toolCallId"],
            "proof_card_hash": challenge_payload["context"]["proofCardHash"],
            "human_input": {"decision": "REJECT_RELEASE", "reviewerIdentity": "lead"},
        },
    )
    assert challenge["marker"] == "MCP_RELEASE_DECISION_READ_ONLY"
    assert completed["marker"] == "MCP_RELEASE_DECISION_COMPLETED"
    assert completed["mcp2"]["status"] == "RELEASE_REJECTED"


def test_mcp_setup_renders_copy_only_configs_for_supported_clients(tmp_path: Path):
    generic = mcp_connection_config(tmp_path)
    cursor = mcp_connection_config(tmp_path, "cursor")
    opencode = mcp_connection_config(tmp_path, "opencode")
    codex = mcp_connection_config(tmp_path, "codex")
    junie = mcp_connection_config(tmp_path, "junie")
    copilot = mcp_connection_config(tmp_path, "copilot")

    for payload in (generic, cursor, opencode, codex, junie, copilot):
        assert payload["schema"] == "factory.mcp.setup.v1"
        assert payload["marker"] == "FACTORY_MCP_CONFIG_READY"
        assert payload["markers"] == [
            "FACTORY_MCP_CONFIG_READY",
            "MCP_CLIENT_RENDERED",
            "MCP_COMMAND_BOUND",
            "MCP_COPY_ONLY",
            "MCP_CLIENT_CONFIG_COPYABLE",
        ]
        assert payload["transport"] == "stdio"
        assert payload["writes"] is False
        assert all(value is False for value in payload["authority"].values())
        assert "factory.audit_taxonomy" in payload["next_action"]
        assert "factory audit taxonomy --json" in payload["next_action"]
        assert "agent_usage_contract.operations_reference" in payload["next_action"]
        assert "does not prove execution or coverage" in payload["next_action"]
        assert payload["connection"] == {
            "command": "factory",
            "args": ["mcp", "serve", "--root", str(tmp_path.resolve())],
        }

    assert generic["target"] == "any stdio MCP client"
    assert cursor["target"] == ".cursor/mcp.json"
    assert opencode["config"]["mcp"]["code-factory"]["enabled"] is True
    assert (
        codex["command_line"]
        == f"codex mcp add code-factory -- factory mcp serve --root {tmp_path.resolve()}"
    )
    assert junie["target"] == ".junie/mcp/mcp.json"
    assert copilot["target"] == ".github/agents/factoryline-proof.agent.md"
    assert "mcp-servers:" in copilot["agent_profile"]
    assert "code-factory/factory.agent_proof_mission" in copilot["agent_profile"]
    assert "code-factory/factory.audit_taxonomy" in copilot["agent_profile"]
    assert (
        "docs/AGENT_CONTRACTS.md#current-audit-operations" in copilot["agent_profile"]
    )
    assert (
        'tools: ["read", "edit", "search", "code-factory/*"]'
        in copilot["agent_profile"]
    )
    assert "native and normalized evidence hashes" in copilot["agent_profile"]
    assert "coverage gaps" in copilot["agent_profile"]
    assert "exact rerun" in copilot["agent_profile"]
    assert "semgrep-pattern-limited.json" not in copilot["agent_profile"]


def test_shared_agent_context_discovers_detached_canonical_workers():
    from factoryline.audit_taxonomy import agent_taxonomy_context, audit_taxonomy

    taxonomy = audit_taxonomy()
    context = agent_taxonomy_context()
    assert context["native_workers"] == taxonomy["native_workers"]
    assert context["native_worker_contract"] == taxonomy["native_worker_contract"]
    assert context["taxonomy_sha256"] == taxonomy["taxonomy_sha256"]
    assert (
        "not readiness, execution, coverage or PASS"
        in context["native_worker_contract"]["discovery"]
    )
    assert "never launch workers" in context["native_worker_contract"]["execution"]
    assert all(value is False for value in context["authority"].values())
    role = taxonomy["specialist_roles"][0]["specialist_role"]
    routed = agent_taxonomy_context(role)
    assert routed["native_workers"] == taxonomy["native_workers"]
    context["native_workers"]["semgrep"]["version"] = "mutated"
    context["native_worker_contract"]["discovery"] = "mutated"
    context["agent_usage_contract"]["operations_reference"]["path"] = "mutated"
    refreshed = agent_taxonomy_context()
    assert refreshed["native_workers"] == taxonomy["native_workers"]
    assert refreshed["native_worker_contract"] == taxonomy["native_worker_contract"]
    assert refreshed["agent_usage_contract"] == taxonomy["agent_usage_contract"]


def test_cursor_install_preserves_servers_and_separates_worktrees(tmp_path):
    target = tmp_path / ".cursor/mcp.json"
    target.parent.mkdir()
    other = {"command": "retained"}
    target.write_text(json.dumps({"mcpServers": {"other": other}}), encoding="utf-8")
    with pytest.raises(McpSetupError, match="confirmation"):
        install_project_mcp_config(tmp_path, "cursor", "yes")
    args = (tmp_path, "cursor", "INSTALL Cursor MCP")
    first = install_project_mcp_config(*args)
    assert first["marker"] == "FACTORY_CURSOR_MCP_INSTALLED"
    assert not any(first["authority"].values())
    assert install_project_mcp_config(*args)["state"] == "already_current"
    servers = json.loads(target.read_bytes())["mcpServers"]
    assert servers["other"] == other
    client = servers["code-factory"]
    assert client["args"] == ["mcp", "serve", "--root", str(tmp_path.resolve())]
    assert client["env"] == {"FACTORY_LIVE_APP": "cursor"}
    client["args"][-1] = ".."
    target.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    before = target.read_bytes()
    with pytest.raises(McpSetupError, match="no overwrite"):
        install_project_mcp_config(*args)
    assert target.read_bytes() == before


def test_junie_project_install_is_confirmed_idempotent_and_never_overwrites_a_conflict(
    tmp_path: Path,
):
    with pytest.raises(McpSetupError, match="confirmation"):
        install_project_mcp_config(tmp_path, "junie", "yes")
    installed = install_project_mcp_config(tmp_path, "junie", "INSTALL Junie MCP")
    repeated = install_project_mcp_config(tmp_path, "junie", "INSTALL Junie MCP")
    config = json.loads((tmp_path / ".junie/mcp/mcp.json").read_text(encoding="utf-8"))
    assert installed["state"] == "installed"
    assert repeated["state"] == "already_current"
    assert config["mcpServers"]["code-factory"]["command"] == "factory"
    assert "factory.junie_taxonomy" in installed["next_action"]
    assert all(value is False for value in installed["authority"].values())

    config["mcpServers"]["code-factory"]["command"] = "other"
    (tmp_path / ".junie/mcp/mcp.json").write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(McpSetupError, match="no overwrite"):
        install_project_mcp_config(tmp_path, "junie", "INSTALL Junie MCP")


def test_copilot_project_install_is_confirmed_idempotent_and_never_overwrites_a_conflict(
    tmp_path: Path,
):
    with pytest.raises(McpSetupError, match="confirmation"):
        install_project_mcp_config(tmp_path, "copilot", "yes")
    installed = install_project_mcp_config(tmp_path, "copilot", "INSTALL Copilot MCP")
    repeated = install_project_mcp_config(tmp_path, "copilot", "INSTALL Copilot MCP")
    profile = (tmp_path / ".github/agents/factoryline-proof.agent.md").read_text(
        encoding="utf-8"
    )
    assert installed["marker"] == "FACTORY_COPILOT_MCP_INSTALLED"
    assert installed["state"] == "installed"
    assert repeated["state"] == "already_current"
    assert "target: github-copilot" in profile
    assert "command: factory" in profile
    assert "approval" in profile
    assert all(value is False for value in installed["authority"].values())

    (tmp_path / ".github/agents/factoryline-proof.agent.md").write_text(
        "owner content\n", encoding="utf-8"
    )
    with pytest.raises(McpSetupError, match="no overwrite"):
        install_project_mcp_config(tmp_path, "copilot", "INSTALL Copilot MCP")


def test_mcp_setup_rejects_unknown_clients_and_missing_roots(tmp_path: Path):
    with pytest.raises(McpSetupError, match="client must be one of") as client_error:
        mcp_connection_config(tmp_path, "unsafe-hosted")
    assert client_error.value.marker == "MCP_CLIENT_REJECTED"
    with pytest.raises(McpSetupError, match="existing directory") as root_error:
        mcp_connection_config(tmp_path / "missing")
    assert root_error.value.marker == "MCP_ROOT_REJECTED"


def test_mcp_config_cli_prints_a_copy_only_codex_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    assert main(["mcp", "config", "--client", "codex", "--root", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "Factory MCP config (codex)" in output
    assert (
        f"codex mcp add code-factory -- factory mcp serve --root {tmp_path.resolve()}"
        in output
    )
    assert "read-only local context" in output


@pytest.mark.parametrize(
    ("case_0", "case_1", "case_2", "case_3"),
    [
        pytest.param(
            "FACTORY_JUNIE_MCP_INSTALLED",
            ".junie/mcp/mcp.json",
            "junie",
            "INSTALL Junie MCP",
            id="test_mcp_install_cli_writes_only_the_confirmed_junie_project_entry",
        ),
        pytest.param(
            "FACTORY_COPILOT_MCP_INSTALLED",
            ".github/agents/factoryline-proof.agent.md",
            "copilot",
            "INSTALL Copilot MCP",
            id="test_mcp_install_cli_writes_only_the_confirmed_copilot_agent",
        ),
    ],
)
def test_mcp_install_cli_writes_only_the_confirmed(
    case_0, case_1, case_2, case_3, tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    assert (
        main(
            [
                "mcp",
                "install",
                "--client",
                case_2,
                "--root",
                str(tmp_path),
                "--confirmation",
                case_3,
                "--json",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["marker"] == case_0
    assert result["target"] == case_1


def test_t3_mcp_install_preserves_settings_and_pins_the_worktree(tmp_path, monkeypatch):
    import os
    import sysconfig

    executable = tmp_path / ("factory.exe" if os.name == "nt" else "factory")
    executable.touch()
    monkeypatch.setattr(sysconfig, "get_path", lambda _: str(tmp_path))
    home = tmp_path / "t3"
    workspace = tmp_path / "repo"
    workspace.mkdir()
    settings = home / "userdata/settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(
        '{"mcpServers":{"other":{"command":"example"}},"theme":"dark"}',
        encoding="utf-8",
    )

    def install(root):
        return install_project_mcp_config(
            root, "t3", "INSTALL T3 MCP", t3_home=home, t3_project_id="project:pilot"
        )

    payload = install(workspace)
    assert payload["state"] == "installed"
    saved = settings.read_bytes()
    value = json.loads(saved)
    assert value["mcpServers"] == {"other": {"command": "example"}}
    assert value["theme"] == "dark"
    server = value["projectSettingsOverrides"]["project:pilot"]["mcpServers"][
        "code-factory"
    ]
    preview = mcp_connection_config(workspace, "t3")
    assert server == preview["config"]["mcpServers"]["code-factory"]
    assert server["enabled"] is True
    argv = ["mcp", "serve", "--root", str(workspace.resolve())]
    assert server["transport"] == {
        "type": "stdio",
        "command": str(executable),
        "args": argv,
        "env": [],
    }
    assert preview["connection"] == payload["connection"]
    assert install(workspace)["state"] == "already_current"
    servers = value["projectSettingsOverrides"]["project:pilot"]["mcpServers"]
    for old in (
        {"command": "factory", "args": argv},
        {"enabled": True, "transport": {**server["transport"], "command": "factory"}},
    ):
        servers["code-factory"] = old
        settings.write_text(json.dumps(value), encoding="utf8")
        assert install(workspace)["state"] == "installed"
        assert settings.read_bytes() == saved
    servers["code-factory"] = {**server, "enabled": False}
    settings.write_text(json.dumps(value), encoding="utf8")
    with pytest.raises(McpSetupError, match="entry differs"):
        install(workspace)
    settings.write_bytes(saved)
    with pytest.raises(McpSetupError, match="entry differs"):
        install(tmp_path)
    assert settings.read_bytes() == saved


def test_appforge_stage_status_dispatch_is_bounded_and_read_only(tmp_path, monkeypatch):
    from factoryline import appforge_design

    calls = []

    def observe(root):
        calls.append(root)
        return {"canary": True}

    with pytest.raises(KeyError):
        appforge_design.appforge_stage_status(tmp_path, "unregistered")
    assert len(mcp._APPFORGE_READS) == 9
    for name in mcp._APPFORGE_READS:
        stage = name.removeprefix("factory.appforge_").removesuffix("_status")
        stage = "oracle_authority" if stage == "oracle" else stage
        monkeypatch.setitem(appforge_design._STAGES, stage, (observe, "test"))
        assert appforge_design.appforge_stage_status(tmp_path, stage) == {
            "canary": True
        }
        assert calls == [tmp_path]
        calls.clear()
        with pytest.raises(mcp.McpError, match="accepts no arguments"):
            mcp._appforge_read(tmp_path, name, {"execute": True})
        assert not calls
        result = mcp._tool_call(tmp_path, {"name": name, "arguments": {}})
        assert _content({"result": result})["status"] == {"canary": True}
        assert calls == [tmp_path]
        calls.clear()
    with pytest.raises(mcp.McpError, match="unknown MCP tool"):
        mcp._tool_call(
            tmp_path, {"name": "factory.appforge_init_status", "arguments": {}}
        )
    assert "factory.appforge_init_status" not in mcp._APPFORGE_READS


def test_tool_definitions_keep_catalogue_order_and_annotations_isolated():
    from factoryline.mcp_setup import tool_definitions

    policy = {"readOnlyHint": True, "openWorldHint": False}
    tools = tool_definitions(policy)
    names = [tool["name"] for tool in tools]
    assert len(names) == len(set(names)) and names[0] == "verify_claim"
    original = tool_definitions(policy)
    assert original == tools
    tools[0]["annotations"]["readOnlyHint"] = False
    tools[0]["inputSchema"]["type"] = "null"
    assert policy["readOnlyHint"] is True
    assert tools[1]["annotations"]["readOnlyHint"] is True
    assert tool_definitions(policy) == original
    assert any(tool["annotations"]["openWorldHint"] for tool in original)


def test_sqlite_wal_telemetry_policy_leases_and_pr_cockpit(tmp_path):
    import sqlite3

    from factoryline.mcp_replay import render_pr_cockpit_markdown
    from factoryline.ops_telemetry import (
        acquire_workspace_lease,
        active_workspace_leases,
        load_ops_policy,
        record_wal_event,
        release_workspace_lease,
        save_ops_policy,
    )

    saved = save_ops_policy(
        tmp_path,
        {
            "resolution_mode": "auto_resolve_safe",
            "paused": False,
            "breaker_open": False,
        },
    )
    assert saved["saved"] is True
    assert load_ops_policy(tmp_path)["resolution_mode"] == "auto_resolve_safe"

    db_file = tmp_path / ".factory" / "live" / "telemetry.sqlite3"
    assert db_file.is_file()
    with sqlite3.connect(str(db_file)) as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert str(mode).lower() == "wal"

    record_wal_event(
        tmp_path, brick="factory", action="scan", status="finished", elapsed_ms=142
    )

    lease_a = acquire_workspace_lease(
        tmp_path,
        "claude-code-1",
        ["factoryline/studio.py"],
        host="claude",
        ttl_seconds=60,
    )
    assert lease_a["acquired"] is True
    # Overlapping path for another agent must report conflict fail-closed
    conflict = acquire_workspace_lease(
        tmp_path, "codex-2", ["factoryline/studio.py"], host="codex", ttl_seconds=60
    )
    assert conflict["acquired"] is False
    assert conflict["conflicts"][0]["held_by"] == "claude-code-1"
    assert active_workspace_leases(tmp_path)["active_count"] == 1

    rel = release_workspace_lease(
        tmp_path, "claude-code-1", lease_id=lease_a["lease_id"]
    )
    assert rel["released_count"] == 1
    assert active_workspace_leases(tmp_path)["active_count"] == 0

    md = render_pr_cockpit_markdown(
        {"verdict": "PASS", "audit_sha256": "b" * 64, "findings": []},
        brick_router={
            "bricks": [
                {
                    "brick": "factory",
                    "label": "Code Factory",
                    "status": "passed",
                    "matched_count": 2,
                    "reason": "Core security scan",
                }
            ]
        },
        waiver_evaluation={
            "waived_count": 0,
            "expired_waivers": [],
            "invalid_waivers": [],
        },
        roi={"measured_pairs": 1, "token_delta": -1200, "elapsed_delta_ms": -450},
    )
    assert "<!-- code-factory-cockpit -->" in md
    assert "**Code Factory**" in md
    assert "Measured paired ROI" in md


def test_mcp_lease_and_verify_receipt_tools_are_fail_closed(tmp_path):
    import hashlib
    import json

    from factoryline import mcp
    from factoryline.ops_telemetry import (
        acquire_workspace_lease,
        release_workspace_lease,
    )

    # Acquire lease via local SQLite WAL coordinator and inspect read-only via MCP
    lease = acquire_workspace_lease(
        tmp_path,
        "antigravity-worker",
        ["factoryline/ops_telemetry.py"],
        host="antigravity",
        ttl_seconds=120,
    )
    assert lease["acquired"] is True
    status_res = mcp.dispatch(
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {"name": "factory.lease_status", "arguments": {}},
        },
        tmp_path,
    )
    status_body = _content(status_res)
    assert status_body["active_count"] == 1
    assert status_body["leases"][0]["agent_id"] == "antigravity-worker"
    assert (
        release_workspace_lease(
            tmp_path, "antigravity-worker", lease_id=lease["lease_id"]
        )["released_count"]
        == 1
    )

    # A self-hash cannot substitute for a verified signature.
    receipt_body = {"schema": "factory.demo.v1", "verdict": "PASS"}
    canonical = json.dumps(
        receipt_body, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    receipt_doc = {
        **receipt_body,
        "receipt_sha256": hashlib.sha256(canonical).hexdigest(),
    }
    receipt_path = tmp_path / ".factory" / "demo-receipt.json"
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(receipt_doc, indent=2).encode("utf-8")
    receipt_path.write_bytes(raw)

    ok = mcp.dispatch(
        {
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "factory.verify_receipt",
                "arguments": {
                    "path": ".factory/demo-receipt.json",
                    "expected_sha256": hashlib.sha256(raw).hexdigest(),
                },
            },
        },
        tmp_path,
    )
    ok_body = _content(ok)
    assert ok_body["verified"] is False
    assert ok_body["status"] == "UNSIGNED"
    assert ok_body["embedded_digest_verified"] is True

    # Tamper with verdict without updating receipt_sha256 -> MUST fail closed
    tampered = {**receipt_doc, "verdict": "FORGED_PASS"}
    receipt_path.write_text(json.dumps(tampered), encoding="utf-8")
    bad = mcp.dispatch(
        {
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "factory.verify_receipt",
                "arguments": {"path": ".factory/demo-receipt.json"},
            },
        },
        tmp_path,
    )
    bad_body = _content(bad)
    assert bad_body["verified"] is False
    assert bad_body["embedded_digest_verified"] is False


@pytest.mark.parametrize(
    "content",
    [b"{}", b'{"a": 1, "a": 2}', b"x" * 2_000_001],
    ids=["missing-digest", "duplicate", "oversized"],
)
def test_receipt_invalid_input_fails_closed(tmp_path, content):
    from factoryline.mcp_replay import verify_workspace_receipt

    (tmp_path / "input.json").write_bytes(content)
    result = verify_workspace_receipt(tmp_path, "input.json")
    assert result["verified"] is False
    assert result["status"] == "INVALID"


def test_receipt_refuses_in_workspace_symlink(tmp_path):
    from factoryline.mcp_replay import verify_workspace_receipt

    target = tmp_path / "target.json"
    target.write_text("{}", encoding="utf-8")
    try:
        (tmp_path / "alias.json").symlink_to(target)
    except OSError:
        pytest.skip("symbolic links unavailable")
    assert "linked" in verify_workspace_receipt(tmp_path, "alias.json")["reason"]


def test_pr_cockpit_treats_input_as_text():
    from factoryline.mcp_replay import render_pr_cockpit_markdown

    injected = "` @owner [label](https://example.org) | <script>\n## heading"
    markdown = render_pr_cockpit_markdown(
        {"verdict": injected},
        brick_router={"bricks": [{"label": injected, "reason": injected}]},
    )
    assert "@owner" not in markdown and "https://" not in markdown
    assert "<script>" not in markdown and "\n## heading" not in markdown
    assert "&#124;" in markdown and "&#96;" in markdown


def test_lease_status_is_read_only_even_when_expired(tmp_path):
    import sqlite3
    from factoryline.ops_telemetry import (
        acquire_workspace_lease,
        active_workspace_leases,
    )

    db = tmp_path / ".factory/live/telemetry.sqlite3"
    assert active_workspace_leases(tmp_path)["active_count"] == 0
    assert not db.parent.exists()
    assert acquire_workspace_lease(
        tmp_path, "ide", ["./src"], now_ts=1, ttl_seconds=10
    )["acquired"]
    assert active_workspace_leases(tmp_path, now_ts=11)["active_count"] == 0
    with sqlite3.connect(db.as_uri() + "?mode=ro", uri=True) as reader:
        assert reader.execute("SELECT COUNT(*) FROM agent_leases").fetchone() == (1,)
    assert active_workspace_leases(tmp_path, now_ts=9)["active_count"] == 1


def test_lease_status_rejects_linked_state_and_invalid_paths(tmp_path):
    import os
    from factoryline.ops_telemetry import (
        acquire_workspace_lease,
        active_workspace_leases,
    )

    for unsafe in (["C:/other"], ["src//x"], ["src/./a"], ["../a"], ["/home"], "abc"):
        with pytest.raises(ValueError):
            acquire_workspace_lease(tmp_path, "ide", unsafe)
    db = tmp_path / ".factory/live/telemetry.sqlite3"
    db.parent.mkdir(parents=True)
    other = tmp_path / "external"
    other.write_bytes(b"never read")
    os.link(other, db)
    assert active_workspace_leases(tmp_path)["state"] == "UNAVAILABLE"
    with pytest.raises(ValueError):
        acquire_workspace_lease(tmp_path, "ide", ["src"])
    assert other.read_bytes() == b"never read"


@pytest.mark.parametrize("scenario", ["short", "conflicting", "persistent", "other"])
def test_replace_t3_settings_preserves_newer_edits(tmp_path, monkeypatch, scenario):
    from factoryline.mcp_setup import _replace_t3_settings

    target = tmp_path / "settings.json"
    target.write_bytes(b"{}")
    temp = tmp_path / "pending"
    temp.write_bytes(b'{"new":true}')
    replace = type(target).replace
    delays = []
    attempts = []

    def locked(src, dst):
        attempts.append(dst)
        if scenario == "short" and len(attempts) > 1:
            return replace(src, dst)
        if scenario == "conflicting":
            target.write_bytes(b'{"operator":true}')
        error = PermissionError("test lock")
        error.winerror = {"short": 5, "persistent": 32, "conflicting": 33, "other": 87}[
            scenario
        ]
        raise error

    monkeypatch.setattr(type(target), "replace", locked)
    monkeypatch.setattr("time.sleep", delays.append)
    if scenario == "short":
        _replace_t3_settings(temp, target, b"{}")
        assert target.read_bytes() == b'{"new":true}' and len(attempts) == 2
    else:
        with pytest.raises(PermissionError if scenario == "other" else McpSetupError):
            _replace_t3_settings(temp, target, b"{}")
        assert len(attempts) == (6 if scenario == "persistent" else 1)
        assert target.read_bytes() == (
            b'{"operator":true}' if scenario == "conflicting" else b"{}"
        )
    assert sum(delays) <= 0.25


def test_receipt_helpers_have_one_definition_and_compat_digest(tmp_path):
    import json

    from factoryline import compat_sha, mcp_replay, ops_telemetry

    assert not hasattr(ops_telemetry, "RECEIPT_VERIFY_SCHEMA")
    assert not hasattr(ops_telemetry, "_SHA256_RE")
    assert mcp_replay._strip_dot_slash is ops_telemetry._strip_dot_slash
    body = {"schema": "x", "verdict": "PASS", "note": "caf\u00e9"}
    (tmp_path / "r.json").write_text(
        json.dumps({**body, "receipt_sha256": compat_sha(body)}), "utf-8"
    )
    result = mcp_replay.verify_workspace_receipt(tmp_path, "r.json")
    assert result["status"] == "UNSIGNED" and result["verified"] is False


def test_process_bound_workspace_lease(tmp_path):
    import subprocess
    import sys
    from factoryline import ops_telemetry as ops

    own = ops.acquire_workspace_lease(tmp_path, "same", ["src"])
    assert own["acquired"]
    child = """
from pathlib import Path
import sys
from factoryline import ops_telemetry as ops
root = Path(sys.argv[1])
assert not ops.acquire_workspace_lease(root, 'same', ['src/file'])['acquired']
assert not ops.release_workspace_lease(root, 'same', lease_id=sys.argv[2])['released_count']
assert not ops.release_workspace_lease(root, 'same')['released_count']
assert ops.acquire_workspace_lease(root, 'same', ['other'])['acquired']
"""
    subprocess.run(
        [sys.executable, "-c", child, str(tmp_path), own["lease_id"]],
        check=True,
        timeout=30,
    )
    assert ops.release_workspace_lease(tmp_path, "same")["released_count"] == 1
    status = ops.active_workspace_leases(tmp_path)
    assert status["active_count"] == 1
    assert "owner_token" not in str(status)


def test_lease_journal_fallback_and_immediate_transaction(tmp_path, monkeypatch):
    import sqlite3
    from factoryline import ops_telemetry as ops

    trace = []
    original = sqlite3.connect

    class RollbackOnly(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql.upper() == "PRAGMA JOURNAL_MODE=WAL":
                raise sqlite3.OperationalError("WAL unavailable")
            trace.append(sql.upper())
            return super().execute(sql, *args)

    def connect(*args, **kwargs):
        return original(*args, **kwargs, factory=RollbackOnly)

    monkeypatch.setattr(sqlite3, "connect", connect)
    result = ops.acquire_workspace_lease(tmp_path, "agent", ["src"])
    assert result["journal_mode"] == "delete"
    assert trace.index("PRAGMA BUSY_TIMEOUT=3000") < trace.index("BEGIN IMMEDIATE")
    assert trace.index("BEGIN IMMEDIATE") < next(
        i for i, v in enumerate(trace) if v.startswith("DELETE FROM AGENT_LEASES")
    )
    assert ops.active_workspace_leases(tmp_path)["journal_mode"] == "delete"
    assert ops.save_ops_policy(tmp_path, {})["journal_mode"] == "delete"


@pytest.mark.parametrize("persistent", [False, True])
def test_lease_wal_contention_never_downgrades_journal(
    tmp_path, monkeypatch, persistent
):
    import sqlite3
    from factoryline import ops_telemetry as ops

    original = sqlite3.connect
    attempts = []

    class Busy(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql.upper() == "PRAGMA JOURNAL_MODE=WAL":
                attempts.append(sql)
                if persistent or len(attempts) == 1:
                    raise sqlite3.OperationalError("database is locked")
            return super().execute(sql, *args)

    monkeypatch.setattr(
        sqlite3, "connect", lambda *a, **k: original(*a, **k, factory=Busy)
    )
    if persistent:
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            ops.acquire_workspace_lease(tmp_path, "agent", ["src"])
        assert 1 < len(attempts) <= 10
    else:
        result = ops.acquire_workspace_lease(tmp_path, "agent", ["src"])
        assert result["acquired"] and result["journal_mode"] == "wal"
        assert len(attempts) == 2


def test_lease_schema_upgrade_and_future_refusal(tmp_path):
    import sqlite3
    import pytest
    from factoryline import ops_telemetry as ops

    db = ops._telemetry_db_path(tmp_path)
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE agent_leases (lease_id TEXT PRIMARY KEY, agent_id TEXT, host TEXT, paths_json TEXT, acquired_at REAL, expires_at REAL)"
        )
        conn.execute(
            """INSERT INTO agent_leases VALUES ('legacy','same','ide','["src"]',1,50)"""
        )
    old = ops.acquire_workspace_lease(tmp_path, "same", ["src/x"], now_ts=2)
    assert not old["acquired"]
    assert ops.release_workspace_lease(tmp_path, "same")["released_count"] == 0
    assert ops.acquire_workspace_lease(tmp_path, "same", ["src/x"], now_ts=51)[
        "acquired"
    ]
    with sqlite3.connect(db) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        conn.execute("PRAGMA user_version=999")
    with pytest.raises(ValueError, match="schema"):
        ops.acquire_workspace_lease(tmp_path, "same", ["src/y"])
    assert ops.active_workspace_leases(tmp_path)["state"] == "UNAVAILABLE"
    with sqlite3.connect(db) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 999
        assert conn.execute("SELECT COUNT(*) FROM agent_leases").fetchone()[0] == 1


@pytest.mark.parametrize("journal", ["wal", "delete"])
def test_lease_simultaneous_writers_have_one_winner(tmp_path, monkeypatch, journal):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    import sqlite3
    from factoryline import ops_telemetry as ops

    barrier = Barrier(4, timeout=15)
    original = sqlite3.connect

    class Connection(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql.upper() == "PRAGMA JOURNAL_MODE=WAL" and journal == "delete":
                return super().execute("PRAGMA journal_mode")
            return super().execute(sql, *args)

    def race(n):
        barrier.wait()
        return ops.acquire_workspace_lease(tmp_path, f"worker-{n}", ["src"])

    monkeypatch.setattr(
        sqlite3, "connect", lambda *a, **k: original(*a, **k, factory=Connection)
    )
    with ThreadPoolExecutor(max_workers=4) as pool:
        attempts = list(pool.map(race, range(4)))
    winners = [row for row in attempts if row["acquired"]]
    assert len(winners) == 1
    assert {row["journal_mode"] for row in attempts} == {journal}
    assert all(
        row["conflicts"][0]["lease_id"] == winners[0]["lease_id"]
        for row in attempts
        if not row["acquired"]
    )
    assert ops._PROCESS_TOKEN not in json.dumps(attempts)
    assert ops.active_workspace_leases(tmp_path)["active_count"] == 1


def test_lease_migration_failure_is_atomic(tmp_path, monkeypatch):
    import sqlite3
    from factoryline import ops_telemetry as ops

    original = sqlite3.connect
    db = ops._telemetry_db_path(tmp_path)

    class Broken(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql.upper().startswith("PRAGMA USER_VERSION="):
                raise sqlite3.OperationalError("migration interrupted")
            return super().execute(sql, *args)

    monkeypatch.setattr(
        sqlite3, "connect", lambda *a, **k: original(*a, **k, factory=Broken)
    )
    with pytest.raises(sqlite3.OperationalError, match="migration interrupted"):
        ops.acquire_workspace_lease(tmp_path, "ide", ["src"])
    with original(db) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
        assert not conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()


def test_factoryd_status_is_read_only_and_parameterless(tmp_path):
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "factory.audit_status"},
    }
    before = list(tmp_path.iterdir())
    response = dispatch(request, tmp_path)
    data = json.loads(response["result"]["content"][0]["text"])
    assert data["status"] == {"state": "OFF", "authority": "advisory"}
    request["params"]["arguments"] = {"root": "../elsewhere"}
    assert "error" in dispatch(request, tmp_path)
    assert list(tmp_path.iterdir()) == before


def test_hollow_profile_serves_only_the_loop_tools(tmp_path, monkeypatch):
    from factoryline.mcp_setup import dispatch_hollow_profile

    monkeypatch.setenv("FACTORYLINE_CACHE_DIR", str(tmp_path / "cache"))
    root = tmp_path / "work"
    root.mkdir()

    def call(method, params=None):
        request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
        return dispatch_hollow_profile(request, root)

    hello = {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {}}
    init = call("initialize", hello)["result"]
    assert init["capabilities"] == {"tools": {}}
    assert "factory.verify_fix" in init["instructions"]
    tools = call("tools/list")["result"]["tools"]
    assert {tool["name"]: tool["annotations"]["readOnlyHint"] for tool in tools} == {
        "factory.hollow_status": True,
        "factory.mutant_diff": True,
        "factory.verify_fix": False,
    }
    hidden = call("tools/call", {"name": "factory.status", "arguments": {}})
    assert hidden["error"]["code"] == -32601
    assert call("resources/list")["error"]["data"]["marker"] == "MCP_PROFILE_REJECTED"
    bad_id = {"mutant_id": "XYZ", "snapshot_sha": "0" * 64}
    for name, arguments in (
        ("factory.mutant_diff", bad_id),
        ("factory.verify_fix", {}),
        ("factory.hollow_status", {"extra": 1}),
        ("factory.verify_fix", {"snapshot_sha": "0" * 64, "mutant_ids": "a"}),
    ):
        response = call("tools/call", {"name": name, "arguments": arguments})
        assert response["error"]["code"] == -32602, name
    empty = call("tools/call", {"name": "factory.hollow_status"})["result"]
    assert empty["isError"] is True
    assert (
        "factory check --lanes hollow"
        in json.loads(empty["content"][0]["text"])["error"]
    )
    monkeypatch.setattr(
        "factoryline.cli_deep_audit.hollow_status", lambda root: {"state": "clean"}
    )
    done = call("tools/call", {"name": "factory.hollow_status", "arguments": {}})[
        "result"
    ]
    assert done["structuredContent"] == {"state": "clean"}
    assert json.loads(done["content"][0]["text"]) == {"state": "clean"}
    output = StringIO()
    listing = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n"
    assert (
        serve_stdio(
            root, input_stream=StringIO(listing), output_stream=output, profile="hollow"
        )
        == 0
    )
    assert len(json.loads(output.getvalue())["result"]["tools"]) == 3


def test_mcp_stdio_keeps_serving_after_an_unexpected_handler_error(
    tmp_path, monkeypatch
):
    def broken(_root, _arguments):
        raise RuntimeError("boom")

    monkeypatch.setitem(mcp._TOOL_HANDLERS, "factory.graph_ops", broken)
    incoming = StringIO(
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"factory.graph_ops","arguments":{}}}\n'
        "{not json\n"
        '{"jsonrpc":"2.0","id":2,"method":"ping"}\n'
        '{"jsonrpc":"2.0","id":3,"method":"tools/list"}\n'
    )
    outgoing = StringIO()

    assert serve_stdio(tmp_path, input_stream=incoming, output_stream=outgoing) == 0
    replies = [json.loads(line) for line in outgoing.getvalue().splitlines()]
    assert replies[0]["id"] == 1 and replies[0]["error"]["code"] == -32603
    assert replies[0]["error"]["data"]["marker"] == "MCP_INTERNAL_ERROR"
    assert "boom" not in json.dumps(replies[0])
    assert replies[1]["error"]["code"] == -32700
    assert replies[2] == {"jsonrpc": "2.0", "id": 2, "result": {}}
    assert replies[3]["result"]["marker"] == "FACTORY_MCP_TOOL_INVENTORY"


@pytest.mark.parametrize("profile", ["devin", "hollow"])
def test_mcp_profiles_answer_ping_and_survive_handler_errors(
    tmp_path, monkeypatch, profile
):
    from factoryline import mcp_setup

    monkeypatch.setattr(
        mcp_setup, "_hollow_call", lambda *_a: (_ for _ in ()).throw(KeyError("x"))
    )
    incoming = StringIO(
        '{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"factory.hollow_status","arguments":{}}}\n'
        '{"jsonrpc":"2.0","id":3,"method":"tools/list"}\n'
    )
    outgoing = StringIO()

    assert (
        serve_stdio(
            tmp_path, input_stream=incoming, output_stream=outgoing, profile=profile
        )
        == 0
    )
    replies = [json.loads(line) for line in outgoing.getvalue().splitlines()]
    assert replies[0]["result"] == {}
    assert [reply["id"] for reply in replies] == [1, 2, 3]
    assert "result" in replies[2]


def test_mcp_stdio_streams_are_utf8_even_when_the_pipe_is_cp1252():
    import io

    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252")
    mcp._utf8_stream(stream, newline="\n").write('{"feature":"café → 🚀"}\n')
    stream.flush()
    assert raw.getvalue().decode("utf-8") == '{"feature":"café → 🚀"}\n'


def test_mcp_rejections_keep_their_markers_and_paths_stay_in_the_workspace(tmp_path):
    def call(name, arguments):
        return dispatch(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            tmp_path,
        )

    junie = call(
        "factory.junie_review",
        {"source": "jetbrains_active_changelist", "changed_paths": ["x"]},
    )
    assert junie["error"]["code"] == -32602
    assert junie["error"]["data"]["marker"].startswith("JUNIE_")
    outside = tmp_path.parent / "outside-manifest.json"
    outside.write_text("{}", encoding="utf-8")
    for value in (str(outside), "../outside-manifest.json", ["x"]):
        response = call("factory.update_status", {"manifest_path": value})
        assert response["error"]["code"] == -32602
        assert response["error"]["data"]["marker"] == "MCP_INVALID_PARAMS_REJECTED"
    for name, arguments in (
        ("factory.graph_ops", {"format": []}),
        ("factory.search_audit_rules", {"query": "sql", "lane": ["x"]}),
    ):
        assert call(name, arguments)["error"]["code"] == -32602
    cards = tmp_path / ".factory" / "task-cards"
    cards.mkdir(parents=True)
    (cards / "bad.json").write_bytes(b"\xff\xfe{")
    assert call("factory.task_board_status", {})["error"]["code"] == -32602
