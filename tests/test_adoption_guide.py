"""Regression coverage for adoption guide, agent ops reference, adoption assets, ai client docs, ide playbook."""

from __future__ import annotations

import hashlib
import json
import re
import runpy
from pathlib import Path

from factoryline.cli import main
from factoryline.ide_playbook import AdoptionGuideError, adoption_guide, ide_playbook


def test_default_guide_has_exactly_three_journeys_and_one_primary_action():
    result = adoption_guide()

    assert result["schema"] == "factory.adoption-guide.v1"
    assert result["marker"] == "ADOPTION_GUIDE_RENDERED"
    assert [item["id"] for item in result["journeys"]] == ["solo", "team", "enterprise"]
    assert [
        item["first_command"] for item in result["journeys"] if item["primary"]
    ] == ["factory first-proof --root . --mine"]
    assert result["recommended"] == "solo"
    assert result["actions_executed"] is False
    assert result["action_count"] == 0
    assert result["triggered_capabilities"][0]["id"] == "mobile_delivery"
    assert [item["maturity"] for item in result["journeys"]] == [
        "locally_verified_core",
        "controlled_pilot",
        "reference_pilot",
    ]
    assert (
        result["triggered_capabilities"][0]["maturity"] == "candidate_bound_preflight"
    )
    for item in result["journeys"]:
        assert item["verification"]
        assert all(path.startswith("tests/") for path in item["verification"])
        assert all(
            (Path(__file__).parents[1] / path).is_file()
            for path in item["verification"]
        )
    assert "No independent production-scale" in result["battle_testing"]
    assert all(value is False for value in result["authority"].values())
    solo = result["journeys"][0]
    assert "authorized configured workers" in solo["authority_boundary"]
    assert "--static-only" in solo["authority_boundary"]
    assert "neither mode grants release approval" in solo["authority_boundary"]
    assert "project tests" in solo["next_safe_action"]


def test_team_guide_explains_intent_delta_independent_proof_and_human_control():
    result = adoption_guide("team")

    assert result["marker"] == "TEAM_GUIDE_RENDERED"
    assert [item["id"] for item in result["journeys"]] == ["team"]
    text = " ".join(str(value) for value in result["journeys"][0].values()).lower()
    for phrase in (
        "original intent",
        "file delta",
        "independent validation",
        "agents cannot approve",
    ):
        assert phrase in text


def test_invalid_journey_refuses_without_action():
    try:
        adoption_guide("mobile")
    except AdoptionGuideError as exc:
        assert exc.code == "E_GUIDE_JOURNEY"
        assert "solo, team, enterprise" in str(exc)
    else:
        raise AssertionError("unsupported journey was accepted")


def test_cli_guide_json_and_stable_invalid_error(capsys):
    assert main(["guide", "--journey", "team", "--json"]) == 0
    success = json.loads(capsys.readouterr().out)
    assert success["marker"] == "TEAM_GUIDE_RENDERED"
    assert success["actions_executed"] is False

    assert main(["guide", "--journey", "unknown", "--json"]) == 2
    failure = json.loads(capsys.readouterr().err)
    assert failure == {
        "actions_executed": False,
        "code": "E_GUIDE_JOURNEY",
        "message": "unsupported journey 'unknown'; choose one of: solo, team, enterprise",
        "schema": "factory.adoption-guide.error.v1",
        "supported": ["solo", "team", "enterprise"],
    }


def test_public_evidence_map_withholds_unproven_maturity_claims():
    text = (Path(__file__).parents[1] / "docs" / "CAPABILITY_EVIDENCE.md").read_text(
        encoding="utf-8"
    )

    for maturity in (
        "Locally verified core",
        "Controlled pilot",
        "Reference pilot",
        "Candidate-bound preflight",
    ):
        assert maturity in text
    for withheld in (
        "No hosted multi-tenant service",
        "No universal sandbox",
        "no upload",
        "or approval guarantee",
    ):
        assert withheld.lower() in text.lower()


def test_intent_envelope_is_bound_to_the_approved_spec_and_has_an_obligation():
    root = Path(__file__).parents[1]
    spec = root / "specs" / "adoption-simplification.md"
    envelope = json.loads(
        (root / "envelopes" / "adoption-simplification.json").read_text(
            encoding="utf-8"
        )
    )

    assert envelope["source"] == "specs/adoption-simplification.md"
    canonical_spec = (
        spec.read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8")
    )
    assert envelope["sealed_hash"] == hashlib.sha256(canonical_spec).hexdigest()
    assert envelope["coherence_score"] == 100
    assert envelope["assumptions"]


def test_operations_reference_reaches_shared_taxonomy_and_generated_junie(tmp_path):
    overlay = Path(__file__).parents[1]
    from factoryline import audit_taxonomy as audit
    from factoryline import junie_taxonomy as junie

    contract = audit.audit_taxonomy()["agent_usage_contract"]
    reference = contract["operations_reference"]
    assert reference["path"] == ("docs/AGENT_CONTRACTS.md#current-audit-operations")
    operations = (overlay / "docs" / "AGENT_CONTRACTS.md").read_text(encoding="utf-8")
    assert "publication hold" in operations
    assert "core module caps in `architecture-policy.json`" in operations
    assert (
        "Unsupported" in operations
        and "parser, source, and analysis errors" in operations
    )
    assert "Preserve original diagnostics and severity" in operations
    manifest = junie.junie_manifest(tmp_path)
    assert manifest["agent_usage_contract"] == contract
    for generated in (junie._guidance(), junie._junie_proof_agent_bytes()):
        assert reference["path"].encode() in generated
    assert audit.__file__.startswith(str(overlay))
    assert junie.__file__.startswith(str(overlay))


ROOT = Path(__file__).resolve().parents[1]


def test_policy_examples_follow_the_default_cli_contract():
    for language in ("python", "typescript"):
        example = ROOT / "examples" / "verify-policy" / language
        policy = json.loads(
            (example / "factory.policy.json").read_text(encoding="utf-8")
        )
        challenge = json.loads(
            (example / "policy.challenge.json").read_text(encoding="utf-8")
        )
        assert policy["release"]["require_ci"] is True
        assert policy["quality"]["require_hollow_tests"] is True
        assert isinstance(challenge["command"], list)
        assert "{policy}" in challenge["command"]


def test_adoption_assets_are_present_and_measurement_is_raw_source_only():
    gif = ROOT / "docs" / "assets" / "verify-policy.gif"
    assert gif.read_bytes().startswith(b"GIF")
    launch = (ROOT / "scripts" / "capture_launch_metrics.ps1").read_text(
        encoding="utf-8"
    )
    assert "pypistats.org/api/packages" in launch
    assert "traffic/views" in launch and "traffic/clones" in launch
    assert "not unique users or attributed conversions" in launch


def test_policy_gif_renderer_font_fallback_and_frame_layout(monkeypatch):
    module = runpy.run_path(str(ROOT / "scripts" / "render_verify_policy_gif.py"))

    monkeypatch.setattr(module["Path"], "exists", lambda _self: False)
    fallback = module["font"](18)
    assert fallback is not None
    frame = module["frame"]([("verified", "contract accepted")])
    assert frame.size == (module["WIDTH"], module["HEIGHT"])
    assert frame.mode == "RGB"
    assert frame.getpixel((0, 0)) == (32, 34, 45)
    assert frame.getpixel((50, 50)) == (52, 55, 70)


DOC = ROOT / "docs" / "AI_CLIENTS.md"


def _fenced_json_blocks(text: str) -> list[dict[str, object]]:
    blocks = re.findall(r"```json\n(.*?)\n```", text, flags=re.DOTALL)
    return [json.loads(block) for block in blocks]


def test_cursor_and_opencode_examples_are_valid_and_use_local_mcp() -> None:
    text = DOC.read_text(encoding="utf-8")
    blocks = _fenced_json_blocks(text)

    cursor = next(block for block in blocks if "mcpServers" in block)
    cursor_server = cursor["mcpServers"]["code-factory"]
    assert cursor_server == {
        "command": "factory",
        "args": ["mcp", "serve", "--root", r"C:\work\my-mvp"],
    }

    opencode = next(block for block in blocks if "mcp" in block)
    opencode_server = opencode["mcp"]["code-factory"]
    assert opencode["$schema"] == "https://opencode.ai/config.json"
    assert opencode_server["type"] == "local"
    assert opencode_server["command"] == [
        "factory",
        "mcp",
        "serve",
        "--root",
        r"C:\work\my-mvp",
    ]
    assert opencode_server["enabled"] is True
    assert opencode_server["timeout"] == 5000


def test_ai_client_doc_keeps_connection_boundary_explicit() -> None:
    text = DOC.read_text(encoding="utf-8")
    for required in (
        "stdio-only",
        "read-only",
        "do not start",
        "provider keys",
        "hosted, OAuth-protected MCP",
        "does not run the local audit tools",
        "Cursor-specific extension smoke test",
    ):
        assert required in text


def test_playbook_keeps_appforge_optional_and_external_agents_supervised():
    playbook = ide_playbook()
    assert playbook["default_path"] == [
        "start",
        "prove",
        "challenge",
        "runtime_assurance",
        "trace",
        "handoff",
    ]
    assert playbook["external_agent_ingress"]["protocols"] == ["A2A", "MCP"]
    assert playbook["external_agent_ingress"]["default_mode"] == "supervised"
    assert (
        "Mission: current intent, scope, owner, and autonomy mode"
        in playbook["ui_contract"]["panels"]
    )
    assert "risk_or_unknown" in playbook["ui_contract"]["action_card_required"]
    assert (
        "Never ask for a rating or positive review."
        in playbook["proof_moment"]["limits"]
    )
    assert (
        "AppForge activates only for explicit mobile delivery scope."
        in playbook["rules"]
    )
    assert any(
        item["id"] == "runtime_assurance" for item in playbook["capability_packs"]
    )
    quality = next(
        item for item in playbook["capability_packs"] if item["id"] == "quality_harness"
    )
    assert "full-stack" in quality["when"]
    assert "not certification" in quality["outcome"]
    assert "quality-harness template" in quality["next"]
    assert any(
        "six human judgments" in item
        for item in playbook["external_agent_ingress"]["admission_rules"]
    )
    decision = next(
        item
        for item in playbook["capability_packs"]
        if item["id"] == "release_decision"
    )
    assert decision["next"] == "factory.release_decision"
    assert "provider state stays explicitly unobserved" in decision["outcome"]
    assert (
        "A local release stop never proves provider rejection; inspect factory.release_decision before treating external state as known."
        in playbook["rules"]
    )
    assert all(value is False for value in playbook["authority"].values())
