"""Regression coverage for adoption guide, agent ops reference, adoption assets, ai client docs, ide playbook."""

from __future__ import annotations

import hashlib
import json
import re
import runpy
from pathlib import Path
from factoryline.cli import main
from factoryline.ide_playbook import AdoptionGuideError, adoption_guide, ide_playbook
from datetime import datetime, timedelta, timezone
import os
import pytest
from factoryline.intake_grill import confirm_intake, grill_intake
from factoryline.intake_parameters import (
    REQUIRED_AUDIT_LANES,
    IntakeParametersError,
    intake_parameters_status,
    seal_intake_parameters,
    verify_intake_parameters,
)
from factoryline.intake_parameters import (
    verify_intake_binding,
)
from factoryline.intake_grill import (
    intake_status,
    verify_intake_confirmation,
    verify_intake_grill,
)
from factoryline.graph_ops import graph_ops_snapshot
from factoryline.product_missions import (
    ProductMissionError,
    compile_product_prd,
    create_mission,
    plan_value_slices,
    verify_mission,
)
import importlib.util
from factoryline.first_lap import (
    FirstLapError,
    classify_failure,
    initialize_first_lap,
    promote_incident,
    record_incident,
    verify_activation,
    verify_holdout_boundary,
    verify_observed_first_lap,
    verify_verifier_calibration,
)
from factoryline.cli_governance import (
    answer_question,
    confirm_grill,
    next_question,
    start_grill,
)
from datetime import date
from factoryline.judgment import (
    CAPSULE_SCHEMA,
    CAPSULE_V2_SCHEMA,
    CHANGE_PROFILE_SCHEMA,
    PROOF_RECEIPT_SCHEMA,
    JudgmentError,
    judgment_status,
    promote_capsule,
    propose_capsule,
    reconsider_capsule,
    safety_case,
)
from factoryline.policy_compiler import (
    PolicyCompileError,
    compile_policy,
    write_compiled_policy,
)
from factoryline.product_missions import (
    analyze_product_text,
    compile_product_text,
)
from factoryline.prd_grill import grill_prd, verify_prd_grill
import subprocess
import sys
from factoryline.reality_check import (
    RealityCheckError,
    inspect_reality_intent,
    run_reality_check,
    validate_reality_check_manifest,
    validate_reality_check_receipt,
    write_reality_check_artifacts,
)
from factoryline.app_review_gate import (
    RULES,
    app_review_gate_projection,
    verify_app_review_readiness,
)
from factoryline.revenueforge import RevenueForgeError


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


# Consolidated tests from tests/test_adoption_guide.py


def _confirmation(root: Path) -> Path:
    prd = root / "mission.md"
    prd.write_text(
        "# Mission\nBuild a Python CLI that reports a verified result for a developer.\n",
        encoding="utf-8",
    )
    grill = grill_intake(prd, root, project="intake-demo")
    framework = next(
        item["id"]
        for item in grill["framework_shortlist"]
        if item["id"] == "python-service"
    )
    confirmation = confirm_intake(
        root,
        Path(grill["path"]),
        framework,
        "The developer receives a deterministic verification result for the submitted local change.",
        "The CLI shows the result status and writes a receipt with the candidate hash for every required audit lane.",
        "local_only",
        "Rick Katz",
        "The local intake is bounded before any worker receives it.",
    )
    return Path(confirmation["path"])


def _request(
    root: Path, confirmation: Path, *, provenance: dict | None = None, **overrides
) -> Path:
    request = {
        "schema": "factory.intake-parameters-request.v1",
        "intake_confirmation": confirmation.relative_to(root).as_posix(),
        "parameters": {
            "mode": "supervised",
            "risk": "medium",
            "budgets": {
                "max_iterations": 3,
                "max_wall_seconds": 300,
                "max_tokens": 12000,
                "max_cost_usd": 5.0,
            },
            "scope_paths": ["factoryline", "tests"],
            "required_lanes": list(REQUIRED_AUDIT_LANES),
            "external_effects": "local_only",
        },
        "provenance": provenance
        or {
            key: {"origin": "human_confirmed", "source": "named human intake decision"}
            for key in (
                "mode",
                "risk",
                "budgets",
                "scope_paths",
                "required_lanes",
                "external_effects",
            )
        },
        "approved_by": "Rick Katz",
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=4))
        .isoformat()
        .replace("+00:00", "Z"),
        "rationale": "Keep the worker bounded to the confirmed local intent and complete audit set.",
    }
    for key, value in overrides.items():
        request["parameters"][key] = value
    path = root / "intake-request.json"
    path.write_text(json.dumps(request, indent=2) + "\n", encoding="utf-8")
    return path


def test_seal_and_verify_authoritative_envelope(tmp_path: Path):
    confirmation = _confirmation(tmp_path)
    request = _request(tmp_path, confirmation)
    receipt = seal_intake_parameters(tmp_path, request)
    assert receipt["status"] == "READY"
    assert sorted(receipt["authoritative_parameters"]) == [
        "budgets",
        "external_effects",
        "mode",
        "required_lanes",
        "risk",
        "scope_paths",
    ]
    check = verify_intake_parameters(tmp_path, Path(receipt["path"]))
    assert check["valid"] is True
    assert check["authoritative"] is True
    assert check["marker"] == "INTAKE_PARAMETERS_VERIFIED"


def test_agent_proposals_are_advisory_and_never_authoritative(tmp_path: Path):
    confirmation = _confirmation(tmp_path)
    provenance = {
        key: {"origin": "human_confirmed", "source": "named human intake decision"}
        for key in (
            "mode",
            "risk",
            "budgets",
            "scope_paths",
            "required_lanes",
            "external_effects",
        )
    }
    provenance["budgets"] = {
        "origin": "agent_proposed",
        "source": "worker recommendation for review",
    }
    request = _request(tmp_path, confirmation, provenance=provenance)
    receipt = seal_intake_parameters(tmp_path, request)
    assert receipt["status"] == "REVIEW_REQUIRED"
    assert receipt["advisory_parameters"] == ["budgets"]
    assert (
        verify_intake_parameters(tmp_path, Path(receipt["path"]))["authoritative"]
        is False
    )


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        (
            "required_lanes",
            list(REQUIRED_AUDIT_LANES[:-1]),
            "INTAKE_PARAMETERS_LANES_INVALID",
        ),
        ("scope_paths", ["../outside"], "INTAKE_PARAMETERS_PATH_BOUNDARY"),
        (
            "budgets",
            {
                "max_iterations": 99,
                "max_wall_seconds": 300,
                "max_tokens": 12000,
                "max_cost_usd": 5.0,
            },
            "INTAKE_PARAMETERS_BUDGET_INVALID",
        ),
        ("mode", "autonomous", "INTAKE_PARAMETERS_AUTONOMY_REJECTED"),
    ],
)
def test_invalid_or_unsafe_parameters_fail_closed(
    tmp_path: Path, field: str, value, code: str
):
    confirmation = _confirmation(tmp_path)
    if field == "mode":
        provenance = {
            key: {"origin": "human_confirmed", "source": "named human intake decision"}
            for key in (
                "mode",
                "risk",
                "budgets",
                "scope_paths",
                "required_lanes",
                "external_effects",
            )
        }
        provenance["mode"] = {
            "origin": "agent_proposed",
            "source": "worker recommendation for review",
        }
        request = _request(
            tmp_path, confirmation, provenance=provenance, **{field: value}
        )
    else:
        request = _request(tmp_path, confirmation, **{field: value})
    with pytest.raises(IntakeParametersError) as exc:
        seal_intake_parameters(tmp_path, request)
    assert exc.value.code == code


def test_external_effects_must_match_confirmation(tmp_path: Path):
    confirmation = _confirmation(tmp_path)
    request = _request(tmp_path, confirmation, external_effects="human_controlled")
    with pytest.raises(IntakeParametersError) as exc:
        seal_intake_parameters(tmp_path, request)
    assert exc.value.code == "INTAKE_PARAMETERS_EXTERNAL_EFFECTS_MISMATCH"


def test_tamper_and_status_are_visible_without_execution(tmp_path: Path):
    confirmation = _confirmation(tmp_path)
    request = _request(tmp_path, confirmation)
    receipt = seal_intake_parameters(tmp_path, request)
    path = Path(receipt["path"])
    value = json.loads(path.read_text(encoding="utf-8"))
    value["parameters"]["risk"] = "low"
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")
    check = verify_intake_parameters(tmp_path, path)
    assert check["valid"] is False
    assert check["state"] == "BLOCKED"
    status = intake_parameters_status(tmp_path)
    assert status["state"] == "BLOCKED"
    assert status["invalid_count"] == 1


def test_truncated_status_blocks_even_when_invalid_receipt_is_outside_scan(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setattr("factoryline.intake_parameters.MAX_SCAN_RECEIPTS", 1)
    confirmation = _confirmation(tmp_path)
    receipt = seal_intake_parameters(tmp_path, _request(tmp_path, confirmation))
    valid_path = Path(receipt["path"])
    invalid_path = valid_path.with_name("old-invalid.json")
    invalid_path.write_text("{}", encoding="utf-8")
    os.utime(invalid_path, (1, 1))
    status = intake_parameters_status(tmp_path)
    assert status["receipt_count"] == 1
    assert status["invalid_count"] == 0
    assert status["truncated"] is True
    assert status["state"] == "BLOCKED"
    assert status["latest"] is None


def test_status_latest_is_newest_sealed_timestamp_not_hash_order(tmp_path: Path):
    confirmation = _confirmation(tmp_path)
    first_request = _request(tmp_path, confirmation)
    first_request_path = tmp_path / "intake-request-first.json"
    first_request.rename(first_request_path)
    first = seal_intake_parameters(tmp_path, first_request_path)
    second_request = _request(tmp_path, confirmation)
    second_request_value = json.loads(second_request.read_text(encoding="utf-8"))
    second_request_value["parameters"]["risk"] = "high"
    second_request.write_text(
        json.dumps(second_request_value, indent=2) + "\n", encoding="utf-8"
    )
    second = seal_intake_parameters(tmp_path, second_request)

    first_path = Path(first["path"])
    second_path = Path(second["path"])
    first_value = json.loads(first_path.read_text(encoding="utf-8"))
    second_value = json.loads(second_path.read_text(encoding="utf-8"))
    first_value["sealed_at"] = "2026-09-14T00:00:00Z"
    second_value["sealed_at"] = "2026-09-14T01:00:00Z"
    for value in (first_value, second_value):
        value["receipt_integrity_sha256"] = hashlib.sha256(
            json.dumps(
                {
                    "parameter_sha256": value["parameter_sha256"],
                    "sealed_at": value["sealed_at"],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
    first_path.write_text(json.dumps(first_value, indent=2) + "\n", encoding="utf-8")
    second_path.write_text(json.dumps(second_value, indent=2) + "\n", encoding="utf-8")

    status = intake_parameters_status(tmp_path)
    assert status["invalid_count"] == 0
    assert status["latest"]["sealed_at"] == "2026-09-14T01:00:00Z"


# Consolidated tests from tests/test_adoption_guide.py


def _intake(
    root: Path,
    *,
    scope: list[str] | None = None,
    advisory: bool = False,
    mode: str = "supervised",
) -> tuple[Path, dict]:
    mission = root / "mission.md"
    mission.write_text(
        "# Mission\nBuild a bounded local audit receipt.\n", encoding="utf-8"
    )
    grilled = grill_intake(mission, root, project="admission-demo")
    confirmation = confirm_intake(
        root,
        Path(grilled["path"]),
        next(item["id"] for item in grilled["framework_shortlist"]),
        "The submitted change produces a deterministic audit receipt.",
        "The receipt cannot claim external execution or publication.",
        "local_only",
        "Rick Katz",
        "Admission is bounded before any worker receives it.",
    )
    request = {
        "schema": "factory.intake-parameters-request.v1",
        "intake_confirmation": Path(confirmation["path"]).relative_to(root).as_posix(),
        "parameters": {
            "mode": mode,
            "risk": "medium",
            "budgets": {
                "max_iterations": 3,
                "max_wall_seconds": 300,
                "max_tokens": 12000,
                "max_cost_usd": 5.0,
            },
            "scope_paths": scope or ["factoryline", "tests"],
            "required_lanes": list(REQUIRED_AUDIT_LANES),
            "external_effects": "local_only",
        },
        "provenance": {
            key: {"origin": "human_confirmed", "source": "named human intake decision"}
            for key in (
                "mode",
                "risk",
                "budgets",
                "scope_paths",
                "required_lanes",
                "external_effects",
            )
        },
        "approved_by": "Rick Katz",
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=4))
        .isoformat()
        .replace("+00:00", "Z"),
        "rationale": "Keep the worker inside the confirmed local intent and audit set.",
    }
    if advisory:
        request["provenance"]["budgets"] = {
            "origin": "agent_proposed",
            "source": "worker recommendation for review",
        }
    request_path = root / "intake-request.json"
    request_path.write_text(json.dumps(request, indent=2) + "\n", encoding="utf-8")
    receipt = seal_intake_parameters(root, request_path)
    return Path(receipt["path"]), request


def test_matching_binding_requires_authoritative_receipt(tmp_path: Path):
    receipt_path, request = _intake(tmp_path)
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    result = verify_intake_binding(
        tmp_path,
        receipt_path,
        scope_paths=request["parameters"]["scope_paths"],
        required_lanes=list(REQUIRED_AUDIT_LANES),
        budgets=request["parameters"]["budgets"],
        mode="supervised",
        external_effects="local_only",
        expires_at=request["expires_at"],
        binding_sha256=receipt["parameter_sha256"],
    )
    assert result["ok"] is True
    assert result["marker"] == "INTAKE_BINDING_VERIFIED"


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"scope_paths": ["factoryline", "outside"]}, "E_INTAKE_BINDING_SCOPE_ESCAPE"),
        ({"budgets": {"max_wall_seconds": 301}}, "E_INTAKE_BINDING_BUDGET_INVALID"),
        ({"mode": "autonomous"}, "E_INTAKE_BINDING_MODE_MISMATCH"),
        (
            {"external_effects": "human_controlled"},
            "E_INTAKE_BINDING_EXTERNAL_EFFECTS_MISMATCH",
        ),
        ({"binding_sha256": "0" * 64}, "E_INTAKE_PARAMETER_DRIFT"),
    ],
)
def test_binding_rejects_drift(tmp_path: Path, kwargs: dict, code: str):
    receipt_path, request = _intake(tmp_path)
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    defaults = {
        "scope_paths": request["parameters"]["scope_paths"],
        "required_lanes": list(REQUIRED_AUDIT_LANES),
        "budgets": request["parameters"]["budgets"],
        "mode": "supervised",
        "external_effects": "local_only",
        "expires_at": request["expires_at"],
        "binding_sha256": receipt["parameter_sha256"],
    }
    defaults.update(kwargs)
    result = verify_intake_binding(tmp_path, receipt_path, **defaults)
    assert result["ok"] is False
    assert any(item["code"] == code for item in result["errors"])


def test_advisory_envelope_cannot_admit_work(tmp_path: Path):
    receipt_path, request = _intake(tmp_path, advisory=True)
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    result = verify_intake_binding(
        tmp_path,
        receipt_path,
        scope_paths=request["parameters"]["scope_paths"],
        binding_sha256=receipt["parameter_sha256"],
    )
    assert result["ok"] is False
    assert any(item["code"] == "E_INTAKE_BINDING_ADVISORY" for item in result["errors"])


PRD = """# Intake proof

## Actors
- Reviewer

## Requirements
- REQ-1: When a reviewer submits a local Python CLI request, the system shall record a visible receipt.

## Acceptance
Scenario: record receipt
  Given a reviewer has a valid request
  When the reviewer runs the CLI
  Then a receipt is visible in the workspace
"""


def _prd(tmp_path: Path) -> Path:
    path = tmp_path / "PRD.md"
    path.write_text(PRD, encoding="utf-8")
    return path


def _confirmation_intake_admission(tmp_path: Path) -> dict:
    grilled = grill_intake(_prd(tmp_path), tmp_path)
    assert grilled["status"] == "needs_confirmation"
    assert grilled["framework_shortlist"][0]["id"] == "python-service"
    assert verify_intake_grill(tmp_path, Path(grilled["path"]))["valid"] is True
    return confirm_intake(
        tmp_path,
        Path(grilled["path"]),
        "python-service",
        "A reviewer can create a local receipt from one valid request.",
        "A Given/When/Then CLI scenario produces a hash-bound receipt under .factory.",
        "local_only",
        "release-owner",
        "Python CLI is the declared first delivery surface.",
        "The delivery surface changes or the acceptance scenario changes.",
    )


def _codex_packet(tmp_path):
    source = _prd(tmp_path)
    return {
        "schema": "factory.codex_intake.v1",
        "source": {"path": source.name, "sha256": _sha(source)},
        "plan_id": "receipt",
        "items": [
            {
                "id": "submit",
                "paths": ["submit.py"],
                "test_paths": ["tests/test_submit.py"],
                "review_tier": "standard",
            }
        ],
        "answers": {
            "framework": "python-service",
            "intent": "A reviewer can create a local receipt from a valid request.",
            "acceptance": "The CLI writes a visible receipt under .factory for a valid request.",
            "external_effects": "local_only",
            "forbidden": "Do not replace an existing receipt.",
            "negative_case": "Submitting a duplicate ID must return an error.",
            "pr_review": "An independent reviewer checks the duplicate receipt test.",
            "rationale": "The existing surface is the local Python CLI.",
        },
    }


def _plan_cli(root, capsys, *args, error=False):
    status = main(["intake", "plan", "PRD.md", "--root", str(root), "--json", *args])
    captured = capsys.readouterr()
    assert status == (1 if error else 0), captured
    return json.loads(captured.err if error else captured.out)


def test_codex_intake_preview_is_scoped_read_only_and_matches_mcp(tmp_path, capsys):
    from factoryline.mcp import _intake_status

    packet = _codex_packet(tmp_path)
    preview = _plan_cli(tmp_path, capsys)
    assert (
        preview
        == _intake_status(tmp_path, {"prd_path": "PRD.md"})["status"]["plan_mode"]
    )
    assert preview["source"] == packet["source"]
    assert preview["questions"][0]["choices"] == ["python-service"]
    assert preview["status"] == "needs_decisions"
    assert not (tmp_path / ".factory").exists()
    assert "REQ-1" not in json.dumps(preview)
    assert "plan_mode" not in intake_status(tmp_path)


def test_codex_intake_hands_one_plan_to_product_and_proof(tmp_path, capsys):
    from factoryline.plan_proof_review import (
        PlanProofReviewError,
        review_plan_proof,
        validate_agent_plan,
    )

    packet = _codex_packet(tmp_path)
    path = tmp_path / "answers.json"
    path.write_text(json.dumps(packet), encoding="utf-8")
    args = ["--packet", path.name]
    preview = _plan_cli(tmp_path, capsys, *args)
    assert preview["status"] == "needs_approval" and preview["packet_sha256"] == _sha(
        path
    )
    assert not (tmp_path / ".factory").exists()
    args += ["--approved-by", "release-owner", "--approve-sha256", _sha(path)]
    result = _plan_cli(tmp_path, capsys, *args)
    assert result["status"] == "recorded" and not any(result["authority"].values())
    assert _plan_cli(tmp_path, capsys, *args) == result
    plan = validate_agent_plan(tmp_path / result["plan"])
    assert (
        plan["provider"] == "codex"
        and plan["approval"]["approved_by"] == "release-owner"
    )
    assert plan["items"][0]["test_paths"] == ["tests/test_submit.py"]
    assert _sha(tmp_path / result["plan"]) == result["plan_sha256"]
    confirmation = tmp_path / result["confirmation"]
    assert verify_intake_confirmation(tmp_path, confirmation)["valid"]
    graph = compile_product_prd(tmp_path / "PRD.md", tmp_path, intake_path=confirmation)
    assert graph["intake"]["framework"] == "python-service"
    assert "PRODUCT_INTAKE_CONFIRMATION_BOUND" in graph["markers"]
    plan_path = tmp_path / result["plan"]
    changed = ["submit.py", "tests/test_submit.py"]
    review = review_plan_proof(tmp_path, plan_path, changed=changed)
    assert review["alignment"]["unplanned_changed_paths"] == []
    assert review["plan"]["plan_id"] == packet["plan_id"]
    binding = json.loads((tmp_path / result["handoff"]).read_text(encoding="utf-8"))
    assert binding["packet_sha256"] == _sha(path)
    assert binding["answers"]["forbidden"] == packet["answers"]["forbidden"]
    assert binding["plan_sha256"] == result["plan_sha256"]
    scoped = _plan_cli(tmp_path, capsys)
    assert scoped["status"] == "confirmed" and not scoped["questions"]
    assert packet["answers"]["intent"] not in json.dumps(scoped)
    assert not (tmp_path / ".factory/missions").exists()
    original = plan_path.read_bytes()
    plan_path.write_bytes(original.replace(b'"submit.py"', b'"other.py"'))
    with pytest.raises(PlanProofReviewError, match="handoff"):
        review_plan_proof(tmp_path, plan_path, changed=changed)
    plan_path.write_bytes(original)
    (tmp_path / "PRD.md").write_text(PRD + "\n", encoding="utf-8")
    assert _plan_cli(tmp_path, capsys)["status"] == "needs_decisions"
    with pytest.raises(PlanProofReviewError, match="handoff"):
        review_plan_proof(tmp_path, plan_path, changed=changed)


def test_codex_intake_stdin_rejects_duplicate_keys_and_source_gaps(
    tmp_path, capsys, monkeypatch
):
    import io
    import sys

    packet = _codex_packet(tmp_path)
    raw = json.dumps(packet).encode()

    def preview(data, error=False):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
        return _plan_cli(tmp_path, capsys, "--packet", "-", error=error)

    assert preview(raw)["status"] == "needs_approval"
    preview(b'{"answers":{},' + raw[1:], error=True)
    preview(b" " * 65537, error=True)
    prd = tmp_path / "PRD.md"
    prd.write_text(PRD.split("## Acceptance")[0], encoding="utf-8")
    packet["source"]["sha256"] = _sha(prd)
    assert _plan_cli(tmp_path, capsys)["status"] == "needs_input"
    preview(json.dumps(packet).encode(), error=True)
    assert not (tmp_path / ".factory").exists()


@pytest.mark.parametrize(
    "fault",
    [
        "approval",
        "drift",
        "source",
        "items",
        "effects",
        "nested",
        "outside",
        "reserved",
        "tier",
        "tests",
    ],
)
def test_codex_intake_rejects_stale_or_unsafe_handoffs_before_writes(
    tmp_path, capsys, fault
):
    packet = _codex_packet(tmp_path)
    path = tmp_path / "packet.json"
    if fault == "items":
        packet["items"][0]["paths"] = ["../outside.py"]
    if fault == "reserved":
        packet["items"][0]["paths"] = [".Factory/ops.json"]
    if fault == "tier":
        packet["items"][0]["review_tier"] = []
    if fault == "tests":
        packet["items"][0]["test_paths"] = []
    if fault == "effects":
        packet["answers"]["external_effects"] = "deploy"
    if fault == "nested":
        packet["answers"]["approved_by"] = "self"
    path.write_text(json.dumps(packet), encoding="utf-8")
    digest = _sha(path)
    if fault == "drift":
        path.write_bytes(path.read_bytes() + b" ")
    if fault == "source":
        (tmp_path / "PRD.md").write_text(PRD + "\n", encoding="utf-8")
    args = [
        "--packet",
        "../packet.json" if fault == "outside" else path.name,
        "--approved-by",
        "owner",
    ]
    if fault != "approval":
        args.extend(["--approve-sha256", digest])
    _plan_cli(tmp_path, capsys, *args, error=True)
    # An attempted approval can leave operational telemetry, never plan evidence.
    assert {p.name for p in (tmp_path / ".factory").glob("*")} <= {"ops"}


def test_intake_is_source_bound_idempotent_and_has_no_execution_authority(
    tmp_path: Path,
):
    first = grill_intake(_prd(tmp_path), tmp_path)
    second = grill_intake(_prd(tmp_path), tmp_path)

    assert second["idempotent"] is True
    assert first["intake_sha256"] == second["intake_sha256"]
    assert first["authority"]["implementation"] == "not_authorized"
    assert "INTAKE_DECISION_TREE" in first["markers"]
    assert not (tmp_path / ".factory" / "missions").exists()


def test_intake_explicitly_grills_forbidden_outcomes_negative_cases_and_pr_proof(
    tmp_path: Path,
):
    grilled = grill_intake(_prd(tmp_path), tmp_path)
    question_ids = {question["id"] for question in grilled["questions"]}

    assert {"Q-FORBIDDEN", "Q-NEGATIVE-CASE", "Q-PR-REVIEW"} <= question_ids
    assert "Before code, seal the intent as an Oracle Contract" in Path(
        grilled["markdown"]
    ).read_text(encoding="utf-8")


def test_confirmed_intake_binds_product_graph_and_required_mission(tmp_path: Path):
    confirmation = _confirmation_intake_admission(tmp_path)
    verified = verify_intake_confirmation(tmp_path, Path(confirmation["path"]))
    assert verified["valid"] is True
    assert verified["confirmation"]["decision"]["framework"] == "python-service"

    graph = compile_product_prd(
        _prd(tmp_path), tmp_path, intake_path=Path(confirmation["path"])
    )
    assert graph["intake"]["framework"] == "python-service"
    assert "PRODUCT_INTAKE_CONFIRMATION_BOUND" in graph["markers"]
    slices = plan_value_slices(Path(graph["path"]), tmp_path)
    mission = create_mission(
        Path(slices["path"]),
        slices["slices"][0]["id"],
        tmp_path,
        "release-owner",
        require_intake=True,
    )

    assert "INTAKE_CONFIRMATION_BOUND" in mission["markers"]
    assert verify_mission(Path(mission["path"]))["valid"] is True
    snapshot = graph_ops_snapshot(tmp_path)
    intake_nodes = [node for node in snapshot["nodes"] if node["kind"] == "intake"]
    assert len(intake_nodes) == 1
    assert intake_nodes[0]["status"] == "confirmed"
    assert "GRAPH_OPS_INTAKE_DECISIONS_READ_ONLY" in snapshot["markers"]
    status = intake_status(tmp_path, _prd(tmp_path))
    assert status["found"] is True
    assert status["latest"]["framework"] == "python-service"


def test_required_intake_fails_closed_and_mismatched_prd_cannot_bind(tmp_path: Path):
    graph = compile_product_prd(_prd(tmp_path), tmp_path)
    slices = plan_value_slices(Path(graph["path"]), tmp_path)
    with pytest.raises(ProductMissionError, match="INTAKE_CONFIRMATION_REQUIRED"):
        create_mission(
            Path(slices["path"]),
            slices["slices"][0]["id"],
            tmp_path,
            "release-owner",
            require_intake=True,
        )

    confirmation = _confirmation_intake_admission(tmp_path)
    changed = tmp_path / "PRD.md"
    changed.write_text(PRD + "\n- Updated after confirmation\n", encoding="utf-8")
    with pytest.raises(ProductMissionError, match="INTAKE_SOURCE_MISMATCH"):
        compile_product_prd(
            changed, tmp_path, force=True, intake_path=Path(confirmation["path"])
        )


def test_intake_rejects_unshortlisted_framework_and_secret_like_decisions(
    tmp_path: Path,
):
    grilled = grill_intake(_prd(tmp_path), tmp_path)
    with pytest.raises(ProductMissionError, match="INTAKE_FRAMEWORK_NOT_SHORTLISTED"):
        confirm_intake(
            tmp_path,
            Path(grilled["path"]),
            "jetbrains-plugin",
            "A reviewer has a receipt outcome.",
            "A receipt is visible from the CLI.",
            "local_only",
            "owner",
            "A bounded reason.",
        )
    with pytest.raises(ProductMissionError, match="INTAKE_DECISION_INVALID"):
        confirm_intake(
            tmp_path,
            Path(grilled["path"]),
            "python-service",
            "sk-abcdefghijklmnop",
            "A receipt is visible from the CLI.",
            "local_only",
            "owner",
            "A bounded reason.",
        )


def test_intake_rejects_vague_intent_and_non_observable_acceptance_before_writing(
    tmp_path: Path,
):
    grilled = grill_intake(_prd(tmp_path), tmp_path)
    with pytest.raises(ProductMissionError, match="INTAKE_INTENT_UNCLEAR"):
        confirm_intake(
            tmp_path,
            Path(grilled["path"]),
            "python-service",
            "Make it better for users.",
            "The task works.",
            "local_only",
            "owner",
            "A bounded reason.",
        )
    assert not (tmp_path / ".factory" / "intake-confirmations").exists()


def test_intake_returns_specline_link_gaps_before_human_confirmation(tmp_path):
    source = _prd(tmp_path)
    body = PRD.replace(
        "## Acceptance",
        "- REQ-2: The system shall display a receipt summary.\n\n## Acceptance",
    )
    source.write_text(body, encoding="utf8")
    receipt = grill_intake(source, tmp_path)
    assert receipt["status"] == "needs_input"
    assert receipt["questions"][0]["gap_code"] == "SPEC_LINK"
    assert "Which requirements does AC-001 verify?" in Path(
        receipt["markdown"]
    ).read_text(encoding="utf8")

    def signoff(review):
        return confirm_intake(
            tmp_path,
            Path(review["path"]),
            "python-service",
            "A reviewer can create a local receipt from a request.",
            "A Given/When/Then CLI scenario produces a hash-bound receipt under .factory.",
            "local_only",
            "reviewer",
            "This applies to local delivery only.",
        )

    with pytest.raises(ProductMissionError, match="INTAKE_GRILL_REQUIRED"):
        signoff(receipt)
    source.write_text(
        body.replace("Scenario: record", "Scenario: [REQ-1, REQ-2] record"),
        encoding="utf8",
    )
    with pytest.raises(ProductMissionError, match="INTAKE_SOURCE_DRIFT"):
        signoff(receipt)
    resolved = grill_intake(source, tmp_path)
    assert resolved["status"] == "needs_confirmation"
    assert signoff(resolved)["status"] == "confirmed"


# Consolidated tests from tests/test_adoption_guide.py


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _events():
    return [
        {"phase": phase, "evidence_sha256": "a" * 64}
        for phase in (
            "intake",
            "candidate_binding",
            "validation",
            "failure_handling",
            "cleanup",
            "handoff",
        )
    ]


def test_first_lap_init_writes_plain_language_files_and_receipt(tmp_path: Path):
    result = initialize_first_lap(
        tmp_path,
        mission="Ship a safe change",
        journeys=["Create an account", "Recover a failed request"],
        holdouts=["A revoked session is rejected"],
    )
    assert (tmp_path / "MISSION.md").is_file()
    assert (tmp_path / "END-TO-END.md").is_file()
    assert (tmp_path / ".factory" / "holdouts" / "HOLDOUT.md").is_file()
    assert result["marker"] == "FIRST_LAP_FILES_READY"
    assert result["artifacts"][0]["sha256"] == _sha(tmp_path / "MISSION.md")


def test_first_lap_does_not_overwrite_existing_files(tmp_path: Path):
    (tmp_path / "MISSION.md").write_text("owner content\n", encoding="utf-8")
    initialize_first_lap(tmp_path)
    assert (tmp_path / "MISSION.md").read_text(encoding="utf-8") == "owner content\n"
    with pytest.raises(FirstLapError, match="receipt already exists"):
        initialize_first_lap(tmp_path)


def test_calibration_requires_three_point_oracle():
    result = verify_verifier_calibration(
        tmp_path := Path("."),
        {
            "approved_candidate": "pass",
            "defective_candidate": "fail",
            "wrong_candidate": "inconclusive",
        },
    )
    assert result["state"] == "CALIBRATED"
    blocked = verify_verifier_calibration(
        tmp_path,
        {
            "approved_candidate": "pass",
            "defective_candidate": "pass",
            "wrong_candidate": "inconclusive",
        },
    )
    assert blocked["code"] == "E_CALIBRATION_FAILED"


def test_incident_promotion_chain_is_complete(tmp_path: Path):
    incident = {
        "incident_id": "publish-timeout",
        "failure_code": "E_PROVIDER_TIMEOUT",
        "invariant": "a timeout is never reported as published",
        "reproducer": "run upload with a dropped connection",
        "mutation": "replace timeout classification with success",
        "owner": "release-team",
    }
    recorded = record_incident(tmp_path, incident)
    assert recorded["status"] == "PROMOTION_READY"
    promoted = promote_incident(tmp_path, incident)
    assert promoted["marker"] == "INCIDENT_PROMOTED_TO_GATE"
    assert (
        json.loads((tmp_path / promoted["path"]).read_text(encoding="utf-8"))["gate"][
            "required"
        ]
        is True
    )


def test_incident_duplicate_and_missing_fields_fail_closed(tmp_path: Path):
    incident = {
        "incident_id": "x",
        "failure_code": "E_X",
        "invariant": "never lie",
        "reproducer": "steps",
        "mutation": "mutant",
        "owner": "owner",
    }
    record_incident(tmp_path, incident)
    with pytest.raises(FirstLapError, match="already recorded"):
        record_incident(tmp_path, incident)
    with pytest.raises(FirstLapError, match="full chain"):
        promote_incident(tmp_path, {"incident_id": "bad"})


def test_holdout_boundary_accepts_verifier_only_file_and_rejects_access(tmp_path: Path):
    holdout = tmp_path / ".factory" / "holdouts" / "HOLDOUT.md"
    holdout.parent.mkdir(parents=True)
    holdout.write_text("secret scenario\n", encoding="utf-8")
    verified = verify_holdout_boundary(
        tmp_path,
        {
            "path": ".factory/holdouts/HOLDOUT.md",
            "sha256": _sha(holdout),
            "builder_accessed_paths": [],
        },
    )
    assert verified["state"] == "VERIFIED"
    blocked = verify_holdout_boundary(
        tmp_path,
        {
            "path": str(holdout),
            "sha256": _sha(holdout),
            "builder_accessed_paths": [".factory/holdouts/HOLDOUT.md"],
        },
    )
    assert blocked["code"] == "E_HOLDOUT_BUILDER_ACCESS"


def test_observed_first_lap_requires_exact_order_and_evidence():
    assert verify_observed_first_lap(_events())["state"] == "OBSERVED"
    assert (
        verify_observed_first_lap(list(reversed(_events())))["code"]
        == "E_FIRST_LAP_SEQUENCE"
    )
    missing = _events()
    missing[2]["evidence_sha256"] = "bad"
    assert verify_observed_first_lap(missing)["code"] == "E_FIRST_LAP_EVIDENCE"


def test_only_transient_provider_failure_is_retryable():
    assert (
        classify_failure(
            "transient_provider_failure", provider="openvsx", retry_after_seconds=10
        )["retry_allowed"]
        is True
    )
    for kind in (
        "definitive_product_failure",
        "unverifiable_candidate_identity",
        "stale_evidence",
        "environment_setup_failure",
    ):
        assert classify_failure(kind)["retry_allowed"] is False
        assert (
            classify_failure(kind, retry_after_seconds=10)["retry_after_seconds"]
            is None
        )


def test_activation_requires_all_three_controls():
    calibration = verify_verifier_calibration(
        Path("."),
        {
            "approved_candidate": "pass",
            "defective_candidate": "fail",
            "wrong_candidate": "blocked",
        },
    )
    observed = verify_observed_first_lap(_events())
    blocked = verify_activation(
        Path("."),
        calibration=calibration,
        holdout={"state": "BLOCKED"},
        observed=observed,
    )
    assert blocked["state"] == "BLOCKED"
    holdout = {"state": "VERIFIED", "boundary_sha256": "b" * 64}
    ready = verify_activation(
        Path("."), calibration=calibration, holdout=holdout, observed=observed
    )
    assert ready["state"] == "READY"


def test_grill_is_one_question_at_a_time_and_requires_confirmation(
    tmp_path: Path,
) -> None:
    source = tmp_path / "PRD.md"
    source.write_text("A bounded audit workflow for a developer.", encoding="utf-8")
    started = start_grill(tmp_path, "audit-slice", source)
    raw = source.read_bytes()
    assert started["source"] == {
        "path": "PRD.md",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }
    assert start_grill(tmp_path, "no-source")["source"] is None
    assert started["next"]["id"] == "intent"
    assert next_question(tmp_path, "audit-slice")["status"] == "QUESTION_REQUIRED"
    for question in started["questions"]:
        if question["required"]:
            answer_question(
                tmp_path,
                "audit-slice",
                question["id"],
                f"Human answer for {question['id']}",
                answered_by="owner",
            )
    assert next_question(tmp_path, "audit-slice")["status"] == "CONFIRMATION_REQUIRED"
    confirmed = confirm_grill(tmp_path, "audit-slice", approved_by="owner")
    assert confirmed["status"] == "confirmed"
    assert confirmed["confirmation_sha256"]
    assert next_question(tmp_path, "audit-slice")["status"] == "COMPLETE"


def _candidate(
    capsule_id: str = "billing-negative-proof", supersedes: str | None = None
) -> dict:
    return {
        "schema": CAPSULE_SCHEMA,
        "id": capsule_id,
        "title": "Cancelled accounts never receive a new invoice",
        "summary": "The cancellation path preserves the no-new-invoice invariant.",
        "scope_paths": ["app/billing.py"],
        "rationale_refs": ["adr/0001-failure-aware-assembly.md"],
        "evidence_refs": ["tests/test_billing.py"],
        "proof_obligations": [
            {
                "id": "cancelled-invoice-negative",
                "description": "A cancelled account invoice attempt must fail.",
            }
        ],
        "owner": "Lin",
        "review_by": "2027-01-01",
        "supersedes": supersedes,
    }


def _v2_candidate(
    capsule_id: str = "billing-concurrency-contract", *, review_by: str = "2027-01-01"
) -> dict:
    return {
        **_candidate(capsule_id),
        "schema": CAPSULE_V2_SCHEMA,
        "category": "architecture",
        "change_kinds": ["concurrency"],
        "attention_floor": "domain",
        "enforcement_level": "proof",
        "incident_refs": ["incidents/billing-race.md"],
        "review_by": review_by,
    }


def _files(root: Path) -> dict[str, bytes]:
    return {
        item.relative_to(root).as_posix(): item.read_bytes()
        for item in root.rglob("*")
        if item.is_file()
    }


def _active(root: Path, capsule_id: str = "billing-negative-proof") -> dict:
    propose_capsule(
        root, _candidate(capsule_id), proposed_by="Ada", at="2026-08-21T12:00:00Z"
    )
    return promote_capsule(
        root,
        capsule_id,
        promoted_by="Lin",
        reason="Independent review accepted the explicit invariant.",
        at="2026-08-21T12:01:00Z",
    )


def _receipt(
    root: Path,
    *,
    capsule_id: str = "billing-negative-proof",
    obligation_id: str = "cancelled-invoice-negative",
) -> Path:
    evidence = root / "tests" / "billing-result.txt"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text("negative test passed\n", encoding="utf-8")
    core = {
        "schema": PROOF_RECEIPT_SCHEMA,
        "capsule_id": capsule_id,
        "obligation_id": obligation_id,
        "verdict": "verified",
        "evidence": [
            {
                "path": "tests/billing-result.txt",
                "sha256": hashlib.sha256(evidence.read_bytes()).hexdigest(),
            }
        ],
    }
    payload = {
        **core,
        "receipt_sha256": hashlib.sha256(
            json.dumps(
                core, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("utf-8")
        ).hexdigest(),
    }
    result = root / "proofs" / "billing.receipt.json"
    result.parent.mkdir(parents=True, exist_ok=True)
    result.write_text(json.dumps(payload), encoding="utf-8")
    return result


def _change_profile(
    root: Path, changed: list[dict[str, object]], name: str = "change-profile.json"
) -> Path:
    normalized = sorted(
        [
            {
                "path": str(item["path"]),
                "change_kinds": sorted(str(kind) for kind in item["change_kinds"]),
            }
            for item in changed
        ],
        key=lambda item: item["path"],
    )
    core = {"schema": CHANGE_PROFILE_SCHEMA, "changed": normalized}
    payload = {
        **core,
        "profile_sha256": hashlib.sha256(
            json.dumps(
                core, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("utf-8")
        ).hexdigest(),
    }
    path = root / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_proposal_requires_independent_promotion_and_is_tracked(tmp_path: Path) -> None:
    proposal = propose_capsule(
        tmp_path, _candidate(), proposed_by="Ada", at="2026-08-21T12:00:00Z"
    )
    before = _files(tmp_path)
    with pytest.raises(JudgmentError) as exc:
        promote_capsule(
            tmp_path,
            "billing-negative-proof",
            promoted_by="Ada",
            reason="self",
            at="2026-08-21T12:01:00Z",
        )
    assert exc.value.code == "JUDGMENT_PROMOTION_INDEPENDENCE_REQUIRED"
    assert _files(tmp_path) == before
    promoted = promote_capsule(
        tmp_path,
        "billing-negative-proof",
        promoted_by="Lin",
        reason="Independent review.",
        at="2026-08-21T12:02:00Z",
    )
    assert proposal["capsule"]["lifecycle"]["state"] == "proposed"
    assert promoted["capsule"]["lifecycle"]["state"] == "active"
    assert promoted["capsule"]["lifecycle"]["promoted_by"] == "Lin"
    assert judgment_status(tmp_path, today=date(2026, 8, 21))["counts"] == {
        "total": 1,
        "active": 1,
        "proposed": 0,
        "review_due": 0,
    }


def test_reconsideration_keeps_active_capsule_until_successor_is_independently_promoted(
    tmp_path: Path,
) -> None:
    _active(tmp_path)
    successor = _candidate("billing-replacement", supersedes="billing-negative-proof")
    propose_capsule(tmp_path, successor, proposed_by="Mira", at="2026-08-21T12:10:00Z")
    reconsidered = reconsider_capsule(
        tmp_path,
        "billing-negative-proof",
        "billing-replacement",
        requested_by="Lin",
        reason="The boundary changed.",
        at="2026-08-21T12:11:00Z",
    )
    assert reconsidered["capsule"]["lifecycle"]["state"] == "active"
    promoted = promote_capsule(
        tmp_path,
        "billing-replacement",
        promoted_by="Ravi",
        reason="Independent successor approval.",
        at="2026-08-21T12:12:00Z",
    )
    state = {row["id"]: row["state"] for row in judgment_status(tmp_path)["capsules"]}
    assert promoted["capsule"]["lifecycle"]["state"] == "active"
    assert state == {
        "billing-negative-proof": "superseded",
        "billing-replacement": "active",
    }


def test_safety_case_is_read_only_red_for_missing_obligation_and_green_is_explicitly_unclassified(
    tmp_path: Path,
) -> None:
    _active(tmp_path)
    before = _files(tmp_path)
    blocked = safety_case(tmp_path, changed=["app/billing.py"], as_of=date(2026, 8, 21))
    unclassified = safety_case(
        tmp_path, changed=["docs/notes.md"], as_of=date(2026, 8, 21)
    )
    assert blocked["route"] == "RED"
    assert blocked["missing_obligations"] == [
        {
            "capsule_id": "billing-negative-proof",
            "obligation_id": "cancelled-invoice-negative",
            "owner": "Lin",
        }
    ]
    assert unclassified["route"] == "GREEN"
    assert "routine_unclassified" in unclassified["review_reasons"]
    assert unclassified["unclassified_changed_paths"] == ["docs/notes.md"]
    assert all(value is False for value in blocked["authority"].values())
    assert _files(tmp_path) == before


def test_safety_case_validates_exact_hash_bound_receipt_and_marks_owner_review(
    tmp_path: Path,
) -> None:
    _active(tmp_path)
    receipt = _receipt(tmp_path)
    result = safety_case(
        tmp_path,
        changed=["app/billing.py"],
        proof_receipts=[receipt],
        as_of=date(2026, 8, 21),
    )
    assert result["route"] == "AMBER"
    assert result["required_reviewers"] == ["Lin"]
    assert result["matching_capsules"][0]["obligations"][0]["state"] == "bound"
    evidence = tmp_path / "tests" / "billing-result.txt"
    evidence.write_text("tampered\n", encoding="utf-8")
    invalid = safety_case(
        tmp_path,
        changed=["app/billing.py"],
        proof_receipts=[receipt],
        as_of=date(2026, 8, 21),
    )
    assert invalid["route"] == "RED"
    assert invalid["receipt_errors"][0]["code"] == "JUDGMENT_PROOF_RECEIPT_INVALID"


def test_tampered_store_fails_closed_without_fallback(tmp_path: Path) -> None:
    _active(tmp_path)
    store = tmp_path / "judgment" / "capsules.json"
    store.write_text("{}", encoding="utf-8")
    result = safety_case(tmp_path, changed=["app/billing.py"], as_of=date(2026, 8, 21))
    assert result["route"] == "BLACK"
    assert result["markers"] == [
        "JUDGMENT_CAPSULE_INVALID",
        "JUDGMENT_SAFETY_CASE_READ_ONLY",
    ]


def test_cli_emits_machine_readable_proposal_promotion_and_no_execution_safety_case(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(_candidate()), encoding="utf-8")
    assert (
        main(
            [
                "judgment",
                "propose",
                str(candidate),
                "--root",
                str(tmp_path),
                "--proposed-by",
                "Ada",
                "--json",
            ]
        )
        == 0
    )
    proposed = json.loads(capsys.readouterr().out)
    assert proposed["marker"] == "JUDGMENT_CAPSULE_PROPOSED"
    assert (
        main(
            [
                "judgment",
                "promote",
                "billing-negative-proof",
                "--root",
                str(tmp_path),
                "--promoted-by",
                "Lin",
                "--reason",
                "Independent review.",
                "--json",
            ]
        )
        == 0
    )
    active = json.loads(capsys.readouterr().out)
    assert active["marker"] == "JUDGMENT_CAPSULE_ACTIVE"
    before = _files(tmp_path)
    assert (
        main(
            [
                "judgment",
                "safety-case",
                "--root",
                str(tmp_path),
                "--changed",
                "app/billing.py",
                "--json",
            ]
        )
        == 1
    )
    safety = json.loads(capsys.readouterr().out)
    assert safety["route"] == "RED"
    assert all(value is False for value in safety["authority"].values())
    assert _files(tmp_path) == before


def test_graph_ops_projects_human_tracked_judgment_without_granting_execution(
    tmp_path: Path,
) -> None:
    _active(tmp_path)
    before = _files(tmp_path)
    graph = graph_ops_snapshot(tmp_path)
    after = _files(tmp_path)
    assert graph["judgment"]["active_count"] == 1
    assert graph["facts"]["judgment_active_count"] == 1
    assert "GRAPH_OPS_JUDGMENT_CAPSULES_READ_ONLY" in graph["markers"]
    capsule = next(
        node for node in graph["nodes"] if node["kind"] == "judgment_capsule"
    )
    assert capsule["facts"]["owner"] == "Lin"
    assert capsule["facts"]["proof_obligation_count"] == 1
    assert capsule["facts"]["execution"] is False
    assert all(value is False for value in capsule["facts"]["authority"].values())
    assert before == after


def test_declared_change_profile_routes_attention_and_novelty_without_source_inference(
    tmp_path: Path,
) -> None:
    candidate = _v2_candidate()
    propose_capsule(tmp_path, candidate, proposed_by="Ada", at="2026-08-21T12:00:00Z")
    promote_capsule(
        tmp_path,
        candidate["id"],
        promoted_by="Lin",
        reason="Independent review.",
        at="2026-08-21T12:01:00Z",
    )
    receipt = _receipt(tmp_path, capsule_id=candidate["id"])
    profile = _change_profile(
        tmp_path,
        [
            {
                "path": "app/billing.py",
                "change_kinds": ["concurrency", "architecture-boundary"],
            }
        ],
    )

    result = safety_case(
        tmp_path,
        changed=["app/billing.py"],
        proof_receipts=[receipt],
        change_profile=profile,
        as_of=date(2026, 8, 21),
    )

    assert result["route"] == "AMBER"
    assert result["attention"] == "architecture"
    assert result["profile"]["state"] == "valid"
    assert result["novelty"] == {
        "known_change_kinds": [
            {
                "path": "app/billing.py",
                "kind": "concurrency",
                "capsule_ids": [candidate["id"]],
            }
        ],
        "novel_change_kinds": [
            {
                "path": "app/billing.py",
                "kind": "architecture-boundary",
                "reason": "no_matching_active_capsule_declares_kind",
            }
        ],
        "unclassified_changed_paths": [],
    }
    assert result["drift"] == [
        {"capsule_id": candidate["id"], "state": "declared_proof_bound"}
    ]
    assert result["facts"]["source_semantics_inferred"] is False
    assert any(
        question["id"] == "decision-app-billing.py-architecture-boundary"
        for question in result["human_questions"]
    )


def test_invalid_change_profile_is_explicit_and_never_replaced_by_inference(
    tmp_path: Path,
) -> None:
    candidate = _v2_candidate()
    propose_capsule(tmp_path, candidate, proposed_by="Ada", at="2026-08-21T12:00:00Z")
    promote_capsule(
        tmp_path,
        candidate["id"],
        promoted_by="Lin",
        reason="Independent review.",
        at="2026-08-21T12:01:00Z",
    )
    receipt = _receipt(tmp_path, capsule_id=candidate["id"])
    profile = _change_profile(
        tmp_path, [{"path": "app/billing.py", "change_kinds": ["concurrency"]}]
    )
    payload = json.loads(profile.read_text(encoding="utf-8"))
    payload["profile_sha256"] = "0" * 64
    profile.write_text(json.dumps(payload), encoding="utf-8")

    result = safety_case(
        tmp_path,
        changed=["app/billing.py"],
        proof_receipts=[receipt],
        change_profile=profile,
        as_of=date(2026, 8, 21),
    )

    assert result["route"] == "AMBER"
    assert result["profile"]["state"] == "invalid"
    assert result["profile"]["error"]["code"] == "JUDGMENT_CHANGE_PROFILE_INVALID"
    assert result["facts"]["source_semantics_inferred"] is False


def test_review_due_v2_capsule_exposes_drift_and_named_human_question(
    tmp_path: Path,
) -> None:
    candidate = _v2_candidate(review_by="2026-08-01")
    propose_capsule(tmp_path, candidate, proposed_by="Ada", at="2026-08-21T12:00:00Z")
    promote_capsule(
        tmp_path,
        candidate["id"],
        promoted_by="Lin",
        reason="Independent review.",
        at="2026-08-21T12:01:00Z",
    )
    receipt = _receipt(tmp_path, capsule_id=candidate["id"])

    result = safety_case(
        tmp_path,
        changed=["app/billing.py"],
        proof_receipts=[receipt],
        as_of=date(2026, 8, 21),
    )

    assert result["attention"] == "specialist"
    assert result["drift"] == [{"capsule_id": candidate["id"], "state": "review_due"}]
    assert any(
        question["id"] == f"review-{candidate['id']}"
        for question in result["human_questions"]
    )


def _policy() -> dict:
    return {
        "schema": "factory.policy.v1",
        "risk": {
            "default": "supervised",
            "require_human_approval_for": ["production-deploy", "security"],
        },
        "quality": {
            "require_hollow_tests": True,
            "require_hollow_validators": True,
            "min_goldens": 1,
            "max_complexity_delta": 10,
        },
        "tokens": {"require_meter": True, "max_estimated_cost_usd": 5.0},
        "design": {"purpose_profile": "developer", "require_prestige_audit": True},
        "release": {
            "require_clean_install": True,
            "require_license": True,
            "require_ci": True,
        },
    }


def test_compiler_is_key_order_invariant_and_hash_bound(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first.write_text(json.dumps(_policy(), indent=2), encoding="utf-8")
    reordered = {
        "release": _policy()["release"],
        "design": _policy()["design"],
        "schema": "factory.policy.v1",
        "tokens": _policy()["tokens"],
        "quality": _policy()["quality"],
        "risk": _policy()["risk"],
    }
    second.write_text(json.dumps(reordered, indent=2), encoding="utf-8")

    left = compile_policy(tmp_path, first)
    right = compile_policy(tmp_path, second)

    assert left["status"] == "COMPILED"
    assert left["policy_sha256"] == right["policy_sha256"]
    assert left["manifest_sha256"] == right["manifest_sha256"]
    assert [item["id"] for item in left["checks"]] == sorted(
        item["id"] for item in left["checks"]
    )
    assert {
        item["action_class"] for item in left["human_gates"] if "action_class" in item
    } == {"production-deploy", "security"}
    assert left["authority"] == {
        "execute": False,
        "merge": False,
        "deploy": False,
        "release": False,
        "billing": False,
    }


def test_unknown_rules_are_visible_and_fail_closed(tmp_path: Path):
    path = tmp_path / "policy.json"
    payload = _policy()
    payload["quality"]["require_magic"] = True
    path.write_text(json.dumps(payload), encoding="utf-8")

    result = compile_policy(tmp_path, path)

    assert result["status"] == "REVIEW_REQUIRED"
    assert {item["path"] for item in result["review_required"]} == {
        "quality.require_magic"
    }


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("quality", {"require_hollow_tests": "yes"}),
        ("risk", {"default": "magic"}),
        ("tokens", {"max_estimated_cost_usd": -1}),
    ],
)
def test_malformed_rules_are_visible(tmp_path: Path, path: str, value: dict):
    policy = {"schema": "factory.policy.v1", path: value}
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(policy), encoding="utf-8")

    result = compile_policy(tmp_path, policy_path)

    assert result["status"] == "REVIEW_REQUIRED"
    assert result["review_required"]


def test_wrong_schema_and_workspace_escape_are_rejected(tmp_path: Path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "factory.policy.v0"}), encoding="utf-8")
    with pytest.raises(PolicyCompileError, match="schema"):
        compile_policy(tmp_path, bad)
    with pytest.raises(PolicyCompileError, match="inside the workspace"):
        compile_policy(tmp_path, Path("..") / "outside.json")


def test_write_and_cli_emit_the_same_manifest(tmp_path: Path, capsys):
    policy_path = tmp_path / "factory.policy.json"
    out = tmp_path / ".factory" / "ops" / "policy-checks.json"
    policy_path.write_text(json.dumps(_policy()), encoding="utf-8")

    expected = write_compiled_policy(tmp_path, policy_path, out)
    assert out.exists()
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["manifest_sha256"] == expected["manifest_sha256"]
    assert written["marker"] == "POLICY_CLI_WRITTEN"

    assert (
        main(
            ["ops", "policy", "factory.policy.json", "--root", str(tmp_path), "--json"]
        )
        == 0
    )
    emitted = json.loads(capsys.readouterr().out)
    assert emitted["status"] == "COMPILED"
    assert emitted["policy_sha256"] == expected["policy_sha256"]


def test_policy_output_preserves_input_aliases_and_unrelated_temp(
    tmp_path: Path, monkeypatch
):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(_policy()), encoding="utf-8")
    original = policy.read_bytes()
    with pytest.raises(PolicyCompileError, match="distinct"):
        write_compiled_policy(tmp_path, policy, Path("nested/../policy.json"))

    alias = tmp_path / "alias.json"
    alias.write_bytes(original)
    with monkeypatch.context() as patch:
        patch.setattr(
            Path, "samefile", lambda path, other: path == alias and other == policy
        )
        with pytest.raises(PolicyCompileError, match="distinct"):
            write_compiled_policy(tmp_path, policy, alias)
    assert alias.read_bytes() == original

    output = tmp_path / "manifest.json"
    unrelated = tmp_path / "manifest.json.tmp"
    unrelated.write_bytes(b"keep")
    write_compiled_policy(tmp_path, policy, output)
    assert unrelated.read_bytes() == b"keep"
    assert policy.read_bytes() == original


def test_policy_output_failure_preserves_previous_manifest(tmp_path: Path, monkeypatch):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(_policy()), encoding="utf-8")
    output = tmp_path / "manifest.json"
    output.write_bytes(b"previous")

    def fail_replace(*args):
        raise OSError("failed publication")

    monkeypatch.setattr("factoryline.contract._replace_with_retry", fail_replace)
    with pytest.raises(PolicyCompileError, match="failed publication"):
        write_compiled_policy(tmp_path, policy, output)
    assert output.read_bytes() == b"previous"
    assert set(tmp_path.iterdir()) == {policy, output}


def test_policy_cli_review_and_output_containment(tmp_path: Path, capsys):
    policy = tmp_path / "policy.json"
    payload = _policy()
    payload["quality"]["require_magic"] = True
    policy.write_text(json.dumps(payload), encoding="utf-8")
    args = ["ops", "policy", policy.name, "--root", str(tmp_path), "--out"]
    assert main([*args, "manifest.json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "REVIEW_REQUIRED"
    assert result["review_required"][0]["path"] == "quality.require_magic"
    assert (
        json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8")) == result
    )
    assert main([*args, "../outside.json"]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "E_POLICY_PATH_ESCAPE"


THIN_PRD = "# Draft\n\nA useful idea without a product contract.\n"

COMPLETE_PRD = """# Signal Desk

## Actors
- Operator: reviews customer signals.

## Outcomes
- Reduce signal triage time below five minutes.

## Journeys and business rules
- Journey: an operator captures a signal, reviews its priority reason, then exports an audit report.
- Business rule: private signals require an authenticated operator.

## Data ownership and trust boundaries
- Data ownership: the workspace owner controls retention, export, and deletion.
- Trust boundary: signal content stays inside the selected workspace.

## External effects and approvals
- External effect: exporting a report writes a user-selected local file.
- Approval: publishing, deployment, credentials, and external messages require a human owner.

## Success events
- signal_review_completed within five minutes.

## Requirements
- REQ-DASH: The operator must see prioritized signals and their reasons.

## Experience states
- Loading: show progress without moving the dashboard layout.
- Empty: explain how to connect the first signal source.
- Error: preserve the last safe view and offer retry.
- Success: confirm the completed action.
- Permission: explain which role is required.
- Offline: preserve read-only cached signals.
- Recovery: resume the interrupted action without duplication.
- Accessibility: expose names, roles, focus order, and keyboard operation.

## Acceptance
Scenario: Review the most important signal
  Given an authenticated operator with prioritized signals
  When the operator opens the dashboard
  Then the highest-priority signal is visible with its reason
"""


def test_prd_grill_writes_a_bounded_frontier_without_mutating_source(
    tmp_path: Path,
) -> None:
    prd = tmp_path / "PRD.md"
    prd.write_text(THIN_PRD, encoding="utf-8")

    result = grill_prd(prd, tmp_path, mode="quick")

    assert prd.read_text(encoding="utf-8") == THIN_PRD
    assert result["status"] == "needs_input"
    assert len(result["questions"]) == 3
    assert [question["id"] for question in result["questions"]] == [
        "Q-REQUIREMENTS",
        "Q-ACTORS",
        "Q-OUTCOMES",
    ]
    deferred = {question["id"]: question for question in result["deferred_questions"]}
    assert deferred["Q-ACCEPTANCE"]["deferred_by"] == ["Q-REQUIREMENTS"]
    assert deferred["Q-JOURNEY"]["deferred_by"] == ["Q-ACTORS"]
    assert deferred["Q-SUCCESS-EVENT"]["deferred_by"] == ["Q-OUTCOMES"]
    assert result["authority"] == {
        "implementation": "not_authorized",
        "external_effects": "not_authorized",
    }
    assert (
        Path(result["markdown"]).read_text(encoding="utf-8").count("**Answer:**") == 3
    )
    assert verify_prd_grill(Path(result["path"]))["valid"] is True

    replay = grill_prd(prd, tmp_path, mode="quick")
    assert replay["idempotent"] is True
    assert replay["generated_at"] == result["generated_at"]


def test_prd_grill_confirms_only_a_complete_reviewed_contract(tmp_path: Path) -> None:
    prd = tmp_path / "PRD.md"
    prd.write_text(COMPLETE_PRD, encoding="utf-8")

    analysis = analyze_product_text(COMPLETE_PRD, source_name="PRD.md")
    assert analysis["gaps"] == []
    assert not (tmp_path / ".factory" / "products").exists()

    result = grill_prd(prd, tmp_path, mode="deep", confirm=True)

    assert result["status"] == "confirmed"
    assert result["questions"] == []
    assert "PRD_GRILL_SHARED_UNDERSTANDING_CONFIRMED" in result["markers"]


def test_compile_product_text_still_writes_the_reviewable_product_graph(
    tmp_path: Path,
) -> None:
    graph = compile_product_text(COMPLETE_PRD, root=tmp_path, source_name="PRD.md")

    assert graph["schema"] == "factory.product_graph.v1"
    assert Path(graph["path"]).is_file()


def test_prd_grill_refuses_confirmation_while_decisions_remain(tmp_path: Path) -> None:
    prd = tmp_path / "PRD.md"
    prd.write_text(THIN_PRD, encoding="utf-8")

    with pytest.raises(ProductMissionError, match="PRD_GRILL_UNRESOLVED"):
        grill_prd(prd, tmp_path, confirm=True)
    assert not (tmp_path / ".factory" / "prd-grills").exists()


def test_prd_grill_cli_is_machine_readable_and_verifiable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    prd = tmp_path / "PRD.md"
    prd.write_text(THIN_PRD, encoding="utf-8")

    assert main(["prd", "grill", str(prd), "--root", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert main(["prd", "verify", result["path"], "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["marker"] == "PRD_GRILL_VERIFIED"


def test_prd_grill_rejects_invalid_source_without_artifacts(tmp_path: Path) -> None:
    broken = tmp_path / "broken.md"
    broken.write_bytes(b"\xff")

    with pytest.raises(ProductMissionError, match="PRD_ENCODING_INVALID"):
        grill_prd(broken, tmp_path)
    assert not (tmp_path / ".factory" / "prd-grills").exists()


def test_beginner_interview_has_one_next_decision_and_no_implicit_approval(tmp_path):
    prd = tmp_path / "PRD.md"
    prd.write_text(THIN_PRD, encoding="utf-8")
    result = grill_prd(prd, tmp_path, mode="deep")
    interview = result["interview"]
    assert interview["next_question_id"] == result["questions"][0]["id"]
    assert interview["decision_owner"] == "user"
    assert "Never treat silence as acceptance" in interview["answer_handling"]
    assert interview["unresolved_gap_codes"] == [
        gap["code"] for gap in result["observed_gaps"]
    ]
    assert "Q-JOURNEY" not in [q["id"] for q in result["questions"]]
    assert "EARS" not in result["questions"][0]["recommendation"]
    assert verify_prd_grill(Path(result["path"]))["valid"]


def test_confirmed_interview_does_not_claim_development_evidence(tmp_path):
    prd = tmp_path / "PRD.md"
    prd.write_text(COMPLETE_PRD, encoding="utf-8")
    result = grill_prd(prd, tmp_path, mode="deep", confirm=True)
    assert result["interview"]["next_question_id"] is None
    assert result["interview"]["unresolved_gap_codes"] == []
    assert "not proof" in result["interview"]["readiness"]
    assert result["authority"]["implementation"] == "not_authorized"


def test_answered_prd_recomputes_next_question_and_preserves_prior_source(tmp_path):
    prd = tmp_path / "PRD.md"
    prd.write_text(THIN_PRD, encoding="utf-8")
    before = grill_prd(prd, tmp_path, mode="deep")
    prd.write_text(COMPLETE_PRD, encoding="utf-8")
    after = grill_prd(prd, tmp_path, mode="deep")
    assert after["source"]["sha256"] != before["source"]["sha256"]
    assert after["status"] == "ready_for_confirmation"
    assert after["interview"]["next_question_id"] is None
    assert Path(before["source_copy"]).read_text(encoding="utf-8") == THIN_PRD
    assert verify_prd_grill(Path(before["path"]))["valid"]


def test_generated_junie_guidance_contains_beginner_native_prd_route():
    from factoryline.junie_taxonomy import _guidance, _junie_proof_agent_bytes

    guidance = _guidance().decode("utf-8")
    assert "factory prd grill PRD.md" in guidance
    assert "one ready question at a time" in guidance
    assert "never accept silence as approval" in guidance
    assert "## Beginner app-building" not in _junie_proof_agent_bytes().decode()


def _e2e() -> dict[str, object]:
    return {
        "schema": "factory.e2e_proof_manifest.v1",
        "id": "approval-flow-e2e",
        "approval": {"state": "approved", "approved_by": "reviewer"},
        "working_directory": ".",
        "timeout_seconds": 10,
        "network_egress": "not_granted",
        "positive": {
            "argv": [
                sys.executable,
                "-c",
                "from pathlib import Path; Path('proof.txt').write_text('approved')",
            ]
        },
        "negative": {"argv": [sys.executable, "-c", "import sys; sys.exit(1)"]},
        "artifact_paths": ["proof.txt"],
    }


def _reality() -> dict[str, object]:
    return {
        "schema": "factory.reality-check-manifest.v1",
        "id": "approval-flow",
        "approval": {"state": "approved", "approved_by": "reviewer"},
        "behavior": {
            "promise": "A manager can approve a request.",
            "happy_path": "Approved request is recorded.",
            "failure_case": "A non-manager cannot approve.",
        },
        "intent_assertions": [
            {
                "id": "manager-can-approve",
                "statement": "Manager approval is recorded.",
                "evidence": "positive",
            },
            {
                "id": "non-manager-blocked",
                "statement": "Non-manager approval is rejected.",
                "evidence": "negative",
            },
        ],
        "e2e_manifest": "approval.e2e.json",
    }


def _write(root: Path, *, negative: list[str] | None = None) -> Path:
    e2e = _e2e()
    if negative is not None:
        e2e["negative"] = {"argv": negative}
    (root / "approval.e2e.json").write_text(json.dumps(e2e), encoding="utf-8")
    manifest = root / "approval.reality.json"
    manifest.write_text(json.dumps(_reality()), encoding="utf-8")
    return manifest


def test_validate_reality_check_manifest_requires_approved_behavior_contract(
    tmp_path: Path,
) -> None:
    manifest = _write(tmp_path)
    validated = validate_reality_check_manifest(tmp_path, manifest)
    assert validated["id"] == "approval-flow"
    assert validated["e2e_manifest"]["path"] == "approval.e2e.json"


def test_reality_check_rejects_unresolved_behavior_intent(tmp_path: Path) -> None:
    manifest = _write(tmp_path)
    value = json.loads(manifest.read_text(encoding="utf-8"))
    value["behavior"]["promise"] = "Make it better."
    manifest.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(RealityCheckError) as exc:
        validate_reality_check_manifest(tmp_path, manifest)
    assert exc.value.code == "REALITY_CHECK_INTENT_UNCLEAR"


def test_inspect_reality_intent_reports_deep_positive_and_negative_coverage_without_execution(
    tmp_path: Path,
) -> None:
    inspection = inspect_reality_intent(tmp_path, _write(tmp_path))
    assert inspection["marker"] == "REALITY_INTENT_CONTRACT_READY"
    assert inspection["execution"] is False
    assert inspection["positive_assertion_ids"] == ["manager-can-approve"]
    assert inspection["negative_assertion_ids"] == ["non-manager-blocked"]


def test_reality_check_binds_a_behavior_to_proof_by_sabotage_and_writes_public_artifacts(
    tmp_path: Path,
) -> None:
    receipt = run_reality_check(tmp_path, _write(tmp_path))
    assert receipt["marker"] == "REALITY_CHECK_VERIFIED"
    assert receipt["ok"] is True
    assert (
        receipt["manifest"]["behavior"]["failure_case"]
        == "A non-manager cannot approve."
    )
    assert receipt["e2e_receipt"]["marker"] == "E2E_PROOF_PASS"
    assert all(item["verified"] for item in receipt["intent_verification"])
    assert all(
        value is False
        for key, value in receipt["authority"].items()
        if key not in {"execution", "test_execution"}
    )
    assert validate_reality_check_receipt(receipt) is receipt
    paths = write_reality_check_artifacts(receipt, tmp_path / "packet")
    assert all(Path(path).is_file() for path in paths.values())


def test_reality_check_reports_hollow_negative_and_tamper_fails_closed(
    tmp_path: Path,
) -> None:
    receipt = run_reality_check(
        tmp_path, _write(tmp_path, negative=[sys.executable, "-c", "pass"])
    )
    assert (receipt["marker"], receipt["ok"]) == ("REALITY_CHECK_HOLLOW", False)
    receipt["manifest"]["behavior"]["promise"] = "tampered"
    with pytest.raises(RealityCheckError, match="SHA-256"):
        validate_reality_check_receipt(receipt)


def test_reality_check_cli_returns_zero_only_for_verified_behavior(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = _write(tmp_path)
    assert (
        main(
            [
                "reality",
                "inspect",
                "--root",
                str(tmp_path),
                "--manifest",
                manifest.name,
                "--json",
            ]
        )
        == 0
    )
    assert (
        json.loads(capsys.readouterr().out)["marker"] == "REALITY_INTENT_CONTRACT_READY"
    )
    assert (
        main(
            [
                "reality",
                "verify",
                "--root",
                str(tmp_path),
                "--manifest",
                manifest.name,
                "--json",
            ]
        )
        == 0
    )
    assert (
        json.loads(capsys.readouterr().out)["receipt"]["marker"]
        == "REALITY_CHECK_VERIFIED"
    )
    _write(tmp_path, negative=[sys.executable, "-c", "pass"])
    assert (
        main(
            [
                "reality",
                "verify",
                "--root",
                str(tmp_path),
                "--manifest",
                manifest.name,
                "--json",
            ]
        )
        == 1
    )
    assert (
        json.loads(capsys.readouterr().out)["receipt"]["marker"]
        == "REALITY_CHECK_HOLLOW"
    )


def test_reality_check_rejects_unapproved_contract_without_executing(
    tmp_path: Path,
) -> None:
    manifest = _write(tmp_path)
    value = _reality()
    value["approval"] = {"state": "pending", "approved_by": "reviewer"}
    manifest.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(RealityCheckError, match="approved"):
        run_reality_check(tmp_path, manifest)


def _prd_intent_fixture(tmp_path):
    prd = tmp_path / "PRD.md"
    prd.write_text(
        "# Shipping\n\n## Requirements\n- REQ-SHIPPING: The system shall emit shipping_cents as an integer in the checkout response.\n",
        encoding="utf-8",
    )
    row = {
        "id": "shipping-tier",
        "requirement_id": "REQ-SHIPPING",
        "given": "the cart contains qualifying items",
        "when": "checkout totals the cart",
        "metric": "shipping_cents",
        "expected": 0,
        "counterexample": 500,
        "counterexample_reason": "The order qualifies, but the customer pays shipping.",
        "test": "tests/test_checkout.py::test_shipping_tier",
    }
    manifest = tmp_path / "assertions.json"

    def write(*rows, **metadata):
        manifest.write_text(
            json.dumps(
                {"schema": "factory.prd-assertions.v1", "assertions": rows, **metadata}
            ),
            encoding="utf-8",
        )

    write(row)
    return prd, manifest, row, write


def test_prd_intent_compiles_named_test_and_negative_case(tmp_path, capsys):
    if importlib.util.find_spec("specline") is None:
        pytest.skip("SpecLine companion is not installed")
    from argparse import ArgumentParser
    from factoryline.cli_domain import add_prd_intent_parsers
    from factoryline.prd_grill import prd_oracle_rules

    parser = ArgumentParser()
    add_prd_intent_parsers(parser.add_subparsers(dest="prd_cmd", required=True))
    args = parser.parse_args(["intent", "PRD.md", "--assertions", "assertions.json"])
    assert (args.prd_cmd, args.assertions, args.previous) == (
        "intent",
        "assertions.json",
        None,
    )
    prd, manifest, row, write = _prd_intent_fixture(tmp_path)
    write(
        row,
        model_leads=[
            {
                "model": "fixture-reviewer",
                "dimension": "edge-case",
                "reason": "Review rounding.",
            }
        ],
    )
    assert (
        main(
            [
                "prd",
                "intent",
                str(prd),
                "--assertions",
                str(manifest),
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "AWAITING_HUMAN_APPROVAL", result["findings"]
    assert result["traceability"]["by_requirement"] == {
        "REQ-SHIPPING": ["shipping-tier"]
    }
    assert result["traceability"]["by_assertion"]["shipping-tier"] == {
        "requirement_id": "REQ-SHIPPING",
        "assertion_sha256": result["assertions"][0]["sha256"],
        "test": row["test"],
        "forge_evidence": None,
        "first_proof_evidence": None,
    }
    assert result["model_leads"][0]["status"] == "lead"
    rules = prd_oracle_rules(result)
    assert rules["requirements"][0]["id"] == row["requirement_id"]
    assert rules["gates"][0]["value"] == "0"
    assert rules["negative_cases"][0]["statement"] == "shipping_cents = 500"
    assert rules["tests"][0]["path"] == "tests/test_checkout.py"
    assert rules["exceptions"][0]["effect"] == "advisory"
    assert result["assertions"][0]["counterexample"] != row["expected"]
    assert (tmp_path / result["spec_path"]).is_file()


@pytest.mark.parametrize(
    ("changed", "code"),
    [
        ({"requirement_id": "REQ-MISSING"}, "ORPHAN_ASSERTION"),
        ({"counterexample": 0}, "UNTESTABLE"),
        ({"counterexample": False}, "UNTESTABLE"),
        ({"test": "../outside.py::test_wrong"}, "UNTESTABLE"),
    ],
)
def test_prd_intent_blocks_unbound_or_hollow_assertions(tmp_path, changed, code):
    from factoryline.prd_grill import compile_prd_intent

    prd, manifest, row, write = _prd_intent_fixture(tmp_path)
    write({**row, **changed})
    draft = compile_prd_intent(tmp_path, prd, manifest)
    assert not draft["valid"]
    assert {item["code"] for item in draft["findings"]} >= {
        code,
        "REQUIREMENT_WITHOUT_ASSERTION",
    }


def test_prd_intent_detects_conflicting_values_and_missing_domain_evidence(tmp_path):
    from factoryline.prd_grill import compile_prd_intent

    prd, manifest, row, write = _prd_intent_fixture(tmp_path)
    write(row, {**row, "id": "conflicting-value", "expected": 200}, domain="mobile")
    result = compile_prd_intent(tmp_path, prd, manifest)
    assert {item["code"] for item in result["findings"]} >= {
        "CONTRADICTORY_EXPECTATIONS",
        "DOMAIN_EVIDENCE_MISSING",
    }


def test_prd_intent_continuity_and_approval_drift(tmp_path):
    if importlib.util.find_spec("specline") is None:
        pytest.skip("SpecLine companion is not installed")
    from factoryline.prd_grill import verified_prd_intent, write_prd_intent
    from factoryline.product_missions import ProductMissionError

    prd, manifest, row, write = _prd_intent_fixture(tmp_path)
    first = write_prd_intent(tmp_path, prd, manifest, None)
    write({**row, "expected": 200})
    second = write_prd_intent(tmp_path, prd, manifest, Path(first["path"]))
    assert second["draft_sha256"] != first["draft_sha256"]
    assert second["revision"]["changed"] == ["REQ-SHIPPING"]
    with pytest.raises(ProductMissionError, match="recompile and reapprove"):
        verified_prd_intent(tmp_path, Path(first["path"]))


def _approved_prd_fixture(tmp_path):
    from factoryline.prd_grill import write_prd_intent
    from factoryline.signed_receipts import bundle_path_for

    prd, manifest, _, _ = _prd_intent_fixture(tmp_path)
    draft = write_prd_intent(tmp_path, prd, manifest, None)
    signer, issuer = "owner@example.invalid", "https://issuer.example.invalid"
    approval = tmp_path / "approval.json"
    approval.write_text(
        json.dumps(
            {
                "schema": "factory.receipt.prd-intent-approval.v1",
                "id": "shipping-intent",
                "version": 1,
                "approved_by": signer,
                "draft_sha256": draft["draft_sha256"],
                "approval_rationale": "I reviewed the qualifying checkout assumption and negative case.",
                "scope_paths": ["src/checkout.py"],
                "waivers": [
                    {
                        "finding_id": item["id"],
                        "rationale": "Fixture scope is limited to the qualifying shipping assertion.",
                    }
                    for item in draft["findings"]
                ],
            }
        ),
        encoding="utf-8",
    )
    bundle_path_for(approval).write_text("fixture bundle", encoding="utf-8")
    return prd, Path(draft["path"]), approval, signer, issuer


def test_prd_intent_seals_verified_approval_and_invalidates_live_source(
    tmp_path, monkeypatch
):
    pytest.importorskip("specline")
    from factoryline import signed_receipts
    from factoryline.oracle_firewall import seal_prd_intent, verify_oracle_contract

    prd, draft, approval, signer, issuer = _approved_prd_fixture(tmp_path)

    def verify(snapshot, *, cert_identity, cert_oidc_issuer):
        assert snapshot.read_bytes() == approval.read_bytes()
        assert signed_receipts.bundle_path_for(snapshot).is_file()
        assert (cert_identity, cert_oidc_issuer) == (signer, issuer)
        return signed_receipts.SigstoreResult("", "", "SIGSTORE_IDENTITY_VERIFIED")

    monkeypatch.setattr(signed_receipts, "verify_receipt", verify)
    out = Path(".factory/shipping-oracle.json")
    sealed = seal_prd_intent(
        tmp_path, draft, approval, out, signer=signer, issuer=issuer
    )
    assert sealed["approved_by"] == signer
    assert {source["id"] for source in sealed["sources"]} >= {
        "live-prd",
        "human-intent-approval",
        "human-approval-bundle",
    }
    assert verify_oracle_contract(tmp_path, out)["ok"]
    from factoryline import canonical_sha
    from factoryline.release_contract import CORE_STAGE_IDS, verify_release_contract

    stages = {min(CORE_STAGE_IDS)}
    policy = {
        "schema": "factory.release-contract.v1",
        "feature": "shipping",
        "oracle_contract": out.as_posix(),
        "oracle_contract_sha256": sealed["contract_sha256"],
        "required_stages": sorted(stages),
        "approved_by": signer,
    }
    policy["policy_digest"] = canonical_sha(policy)
    policy_path = tmp_path / "release-policy.json"
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    assert verify_release_contract(tmp_path, "shipping", policy_path, stages)["ok"]
    prd.write_text(
        prd.read_text(encoding="utf-8") + "\nShipping rules changed.\n",
        encoding="utf-8",
    )
    stale = verify_oracle_contract(tmp_path, out)
    assert stale["marker"] == "ORACLE_CONTRACT_SOURCE_STALE"
    assert {source["id"] for source in stale["stale_sources"]} == {"live-prd"}
    assert (
        verify_release_contract(tmp_path, "shipping", policy_path, stages)["marker"]
        == "RELEASE_CONTRACT_ORACLE_BLOCKED"
    )
    from factoryline.prd_grill import compile_prd_intent
    from factoryline.product_missions import ProductMissionError

    with pytest.raises(ProductMissionError, match="INTENT_SOURCE_STALE"):
        seal_prd_intent(tmp_path, draft, approval, out, signer=signer, issuer=issuer)

    second = compile_prd_intent(tmp_path, prd, Path("assertions.json"), previous=out)
    assert second["revision"]["previous_contract_sha256"] == sealed["contract_sha256"]
    assert second["revision"]["evidence_requires_reverification"]


def test_prd_intent_refuses_unsigned_or_wrong_human(tmp_path, monkeypatch):
    pytest.importorskip("specline")
    from factoryline import signed_receipts
    from factoryline.oracle_firewall import OracleFirewallError, seal_prd_intent

    _, draft, approval, signer, issuer = _approved_prd_fixture(tmp_path)
    out = Path(".factory/shipping-oracle.json")
    with pytest.raises(OracleFirewallError, match="expected human signer"):
        seal_prd_intent(
            tmp_path,
            draft,
            approval,
            out,
            signer="wrong@example.invalid",
            issuer=issuer,
        )
    monkeypatch.setattr(
        signed_receipts,
        "verify_receipt",
        lambda *_, **__: signed_receipts.SigstoreResult("", "", "UNSIGNED"),
    )
    with pytest.raises(OracleFirewallError, match="verified signature"):
        seal_prd_intent(tmp_path, draft, approval, out, signer=signer, issuer=issuer)
    assert not (tmp_path / out).exists()


def test_pytest_sessionfinish_only_runs_proof_for_an_opted_in_session(
    tmp_path, monkeypatch, capsys
):
    from types import SimpleNamespace

    from factoryline import adoption, cli_first_lap

    calls = []

    def run_proof(root, *, since):
        calls.append((root, since))
        return {"status": "CAUGHT"}

    monkeypatch.setattr(adoption, "run_first_proof_on_repo", run_proof)
    monkeypatch.setattr(
        cli_first_lap, "_print_repo_result", lambda result: print(result["status"])
    )
    option = SimpleNamespace(first_proof_changed=False)
    session = SimpleNamespace(config=SimpleNamespace(option=option, rootpath=tmp_path))
    cli_first_lap.pytest_sessionfinish(session, 0)
    assert not calls
    option.first_proof_changed = True
    cli_first_lap.pytest_sessionfinish(session, 0)
    assert calls == [(tmp_path.resolve(), "HEAD")]
    assert capsys.readouterr().out.strip() == "CAUGHT"


_WAIVER_POLICY = (
    'schema = "factory.policy.v1"\n'
    "[waivers]\nmax_days = 30\nrequire_ticket = true\nrequire_approver = true\n"
)


@pytest.mark.parametrize(
    ("body", "match"),
    (
        ('schema = "factory.policy.v2"\n[waivers]\nmax_days = 30\n', "schema"),
        ('schema = "factory.policy.v1"\n', "waivers"),
        ('schema = "factory.policy.v1"\n[waivers]\nmax_days = 120\n', "max_days"),
        ('schema = "factory.policy.v1"\n[waivers]\nmax_days = "30"\n', "max_days"),
        ('schema = "factory.policy.v1"\n[waivers]\nmax_days = true\n', "max_days"),
        ('schema = "factory.policy.v1"\n[waivers]\nentries = [1]\n', "entries"),
        ('schema = "factory.policy.v1"\nwaivers = [1]\n', "waivers"),
        ('schema = "factory.policy.v1"\nextra = 1\n[waivers]\n', "extra"),
        ('schema = "factory.policy.v1"\n[risk]\ndefault = 3\n[waivers]\n', "risk"),
        ('schema = "factory.policy.v1"\n[waivers]\nrequire_ticket = "y"\n', "ticket"),
        ("schema = [unterminated", "malformed"),
    ),
)
def test_waiver_policy_rejects_unknown_keys_and_wrong_types(tmp_path, body, match):
    from factoryline.policy_compiler import PolicyCompileError, load_waiver_policy

    (tmp_path / "factory.policy.toml").write_text(body, encoding="utf-8")
    with pytest.raises(PolicyCompileError, match=match):
        load_waiver_policy(tmp_path, "factory.policy.toml")


def test_waiver_policy_loads_only_from_inside_the_workspace(tmp_path):
    from factoryline import policy_compiler
    from factoryline.policy_compiler import PolicyCompileError, load_waiver_policy

    assert not hasattr(policy_compiler, "_fallback_parse_toml")
    assert not hasattr(policy_compiler, "security_scan_to_sarif")
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "factory.policy.toml").write_text(
        _WAIVER_POLICY, encoding="utf-8"
    )
    policy = load_waiver_policy(tmp_path, ".github/factory.policy.toml")
    assert policy["path"] == ".github/factory.policy.toml"
    assert (policy["max_days"], policy["require_ticket"]) == (30, True)
    assert len(policy["sha256"]) == 64
    (tmp_path.parent / "outside.toml").write_text(_WAIVER_POLICY, encoding="utf-8")
    for bad in (
        "../outside.toml",
        str(tmp_path.parent / "outside.toml"),
        "/etc/passwd",
    ):
        with pytest.raises(PolicyCompileError, match="inside the workspace"):
            load_waiver_policy(tmp_path, bad)


def test_scan_sarif_out_reuses_the_scan_sarif_writer_atomically(tmp_path, capsys):
    from factoryline import cli_first_lap

    (tmp_path / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    argv = ["scan", str(tmp_path), "--static-only", "--json", "--no-fast-checks"]
    code = main([*argv, "--sarif-out", ".factory/scan.sarif"])
    result = json.loads(capsys.readouterr().out)
    document = json.loads((tmp_path / ".factory" / "scan.sarif").read_text("utf-8"))
    assert document == cli_first_lap._scan_sarif(result, code)
    assert not [p for p in (tmp_path / ".factory").iterdir() if p.suffix == ".tmp"]
    for bad in ("../escape.sarif", str(tmp_path / "abs.sarif")):
        assert main([*argv, "--sarif-out", bad]) == 2
        assert "inside the workspace" in capsys.readouterr().err
    assert not (tmp_path.parent / "escape.sarif").exists()


def test_doctor_fix_dry_run_and_apply_scaffold_starter_policy(tmp_path, capsys):
    from factoryline.policy_compiler import load_waiver_policy, run_doctor_fix_cli

    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\n', encoding="utf-8"
    )
    assert main(["doctor", "--fix", "--json", "--root", str(tmp_path)]) == 0
    dry = json.loads(capsys.readouterr().out)
    assert dry["dry_run"] is True and "python" in dry["detected_stacks"]
    assert not (tmp_path / "factory.policy.toml").exists()
    assert main(["doctor", "--apply", "--json", "--root", str(tmp_path)]) == 2
    assert "--apply needs --fix" in capsys.readouterr().err
    assert not (tmp_path / "factory.policy.toml").exists()
    argv = ["doctor", "--fix", "--apply", "--json", "--root", str(tmp_path)]
    assert main(argv) == 0
    applied = json.loads(capsys.readouterr().out)
    assert applied["applied_files"] == ["factory.policy.toml"]
    if os.name == "posix":
        assert (tmp_path / "factory.policy.toml").stat().st_mode & 0o077 == 0
    assert load_waiver_policy(tmp_path, "factory.policy.toml")["max_days"] == 90
    custom = '# custom\nschema = "factory.policy.v1"\n'
    (tmp_path / "factory.policy.toml").write_text(custom, encoding="utf-8")
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["applied_files"] == []
    assert (tmp_path / "factory.policy.toml").read_text(encoding="utf-8") == custom
    assert run_doctor_fix_cli(tmp_path, fix=True, apply=False, as_json=False) == 0
    assert "DRY-RUN" in capsys.readouterr().out


def test_doctor_fix_apply_never_follows_a_dangling_policy_link(tmp_path, capsys):
    outside = tmp_path / "outside.toml"
    workspace = tmp_path / "repo"
    workspace.mkdir()
    try:
        (workspace / "factory.policy.toml").symlink_to(outside)
    except OSError:
        pytest.skip("symbolic links are unavailable")
    argv = ["doctor", "--fix", "--apply", "--json", "--root", str(workspace)]
    assert main(argv) == 2
    assert "link" in capsys.readouterr().err
    assert not outside.exists()


def test_onboard_and_sarif_keep_existing_workspace_files_on_rejection(tmp_path):
    from factoryline.first_lap import write_scan_sarif
    from factoryline.policy_compiler import build_onboard_plan

    assert build_onboard_plan(tmp_path)["applied_files"] == []
    assert not (tmp_path / "factory.policy.toml").exists()
    target = write_scan_sarif(tmp_path, "report.sarif", {"runs": []})
    assert target == tmp_path / "report.sarif"
    with pytest.raises(ValueError, match="inside the workspace"):
        write_scan_sarif(tmp_path, "../report.sarif", {})
    with pytest.raises(TypeError):
        write_scan_sarif(tmp_path, "report.sarif", {"runs": object()})
    assert json.loads(target.read_text(encoding="utf-8")) == {"runs": []}


# Consolidated tests from tests/test_adoption_guide.py

CANDIDATE = {
    "bundle_identifier": "com.example.app",
    "version": "1.2.0",
    "build_number": "42",
    "source_commit": "a" * 40,
}
CONDITIONAL = [key for key, _, mode, _, _ in RULES if mode == "conditional"]
ALWAYS = [key for key, _, mode, _, _ in RULES if mode == "always"]
APPLICABILITY = {
    key: {
        "status": "required",
        "reviewed_by": "Release Owner",
        "rationale": "This capability is present in the reviewed candidate.",
    }
    for key in CONDITIONAL
}


def _write_app_review_gate(path: Path, value: object) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _run(
    tmp_path: Path, checks: dict[str, object], *, observed: dict[str, str] | None = None
):
    contract = _write_app_review_gate(
        tmp_path / "contract.json",
        {"candidate": CANDIDATE, "applicability": APPLICABILITY},
    )
    evidence = _write_app_review_gate(
        tmp_path / "evidence.json",
        {"candidate": observed or CANDIDATE, "checks": checks},
    )
    return verify_app_review_readiness(
        tmp_path, contract, evidence, Path(".factory/appforge/app-review.json")
    )


def test_exact_build_with_every_observation_is_ready(tmp_path: Path) -> None:
    receipt = _run(tmp_path, {key: True for key, _, _, _, _ in RULES})
    assert receipt["marker"] == "APP_REVIEW_READY"
    assert receipt["ok"] is True
    assert receipt["findings"] == []
    assert receipt["release_authority"]["app_review_submit"] is False
    assert all(value is False for value in receipt["authority"].values())
    assert len(receipt["receipt_sha256"]) == 64
    projection = app_review_gate_projection(tmp_path)
    assert projection["current_count"] == 1
    assert projection["latest"]["marker"] == "APP_REVIEW_READY"


@pytest.mark.parametrize("missing", [key for key, _, _, _, _ in RULES])
def test_every_rejection_derived_rule_fails_closed(
    tmp_path: Path, missing: str
) -> None:
    checks = {key: True for key, _, _, _, _ in RULES}
    checks.pop(missing)
    receipt = _run(tmp_path, checks)
    assert receipt["marker"] == "APP_REVIEW_BLOCKED"
    assert receipt["ok"] is False
    assert [item["code"] for item in receipt["findings"]] == [
        f"APP_REVIEW_{missing.upper()}_UNPROVEN"
    ]


@pytest.mark.parametrize("not_true", [False, None, 1, "true", [], {}])
def test_non_boolean_truth_cannot_bypass_purchase_gate(
    tmp_path: Path, not_true: object
) -> None:
    checks: dict[str, object] = {key: True for key, _, _, _, _ in RULES}
    checks["physical_iphone_purchase"] = not_true
    receipt = _run(tmp_path, checks)
    assert any(
        item["code"] == "APP_REVIEW_PHYSICAL_IPHONE_PURCHASE_UNPROVEN"
        for item in receipt["findings"]
    )


def test_evidence_from_another_build_is_rejected(tmp_path: Path) -> None:
    receipt = _run(
        tmp_path,
        {key: True for key, _, _, _, _ in RULES},
        observed={**CANDIDATE, "build_number": "41"},
    )
    assert receipt["marker"] == "APP_REVIEW_BLOCKED"
    assert receipt["findings"][0]["code"] == "APP_REVIEW_BUILD_BINDING_MISMATCH"


def test_malformed_candidate_is_refused(tmp_path: Path) -> None:
    contract = _write_app_review_gate(
        tmp_path / "contract.json",
        {
            "candidate": {"bundle_identifier": "com.example.app"},
            "applicability": APPLICABILITY,
        },
    )
    evidence = _write_app_review_gate(
        tmp_path / "evidence.json", {"candidate": CANDIDATE, "checks": {}}
    )
    with pytest.raises(RevenueForgeError) as error:
        verify_app_review_readiness(tmp_path, contract, evidence, Path("out.json"))
    assert error.value.code == "APP_REVIEW_CANDIDATE_INVALID"


def test_conditional_rule_cannot_disappear_by_omission(tmp_path: Path) -> None:
    contract = _write_app_review_gate(
        tmp_path / "contract.json", {"candidate": CANDIDATE, "applicability": {}}
    )
    evidence = _write_app_review_gate(
        tmp_path / "evidence.json",
        {"candidate": CANDIDATE, "checks": {key: True for key in ALWAYS}},
    )
    receipt = verify_app_review_readiness(
        tmp_path, contract, evidence, Path("gate.json")
    )
    assert receipt["marker"] == "APP_REVIEW_BLOCKED"
    assert sum(
        item["code"].endswith("_APPLICABILITY_UNREVIEWED")
        for item in receipt["findings"]
    ) == len(CONDITIONAL)


def test_named_non_applicable_rule_is_preserved_in_receipt(tmp_path: Path) -> None:
    applicability = {
        **APPLICABILITY,
        CONDITIONAL[0]: {
            "status": "not_applicable",
            "reviewed_by": "Release Owner",
            "rationale": "The candidate has no account or authentication capability.",
        },
    }
    contract = _write_app_review_gate(
        tmp_path / "contract.json",
        {"candidate": CANDIDATE, "applicability": applicability},
    )
    checks = {key: True for key, _, _, _, _ in RULES if key != CONDITIONAL[0]}
    evidence = _write_app_review_gate(
        tmp_path / "evidence.json", {"candidate": CANDIDATE, "checks": checks}
    )
    receipt = verify_app_review_readiness(
        tmp_path, contract, evidence, Path("gate.json")
    )
    assert receipt["marker"] == "APP_REVIEW_READY"
    assert receipt["not_applicable_rules"][0]["rule"] == CONDITIONAL[0]


def test_doctor_optimize_cpu_windows_dry_run_apply_and_revert(tmp_path: Path) -> None:
    from factoryline.policy_compiler import (
        build_cpu_optimization_plan,
        cpu_power_advisory,
        revert_cpu_optimization,
    )

    balanced = "381b4222-f694-41f0-9685-ff5bb260df2e"
    ultimate = "f7dd0412-b48a-44a0-be33-e6efb4ad1f40"
    calls: list[list[str]] = []
    priorities: dict[int, int] = {4101: 0x20, 4102: 0x20, 4103: 0x20}
    terminated: list[int] = []

    def fake_runner(cmd: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
        calls.append(cmd)
        if cmd[:2] == ["powercfg", "/getactivescheme"]:
            return 0, f"Power Scheme GUID: {balanced}  (Balanced)\n", ""
        if cmd[:2] == ["powercfg", "/list"]:
            return (
                0,
                f"Power Scheme GUID: {balanced}  (Balanced) *\n"
                f"Power Scheme GUID: {ultimate}  (Ultimate Performance)\n",
                "",
            )
        if cmd[:2] == ["powercfg", "/setactive"]:
            return 0, "", ""
        if cmd[0] == "powershell":
            procs = [
                {
                    "ProcessId": 100,
                    "ParentProcessId": 1,
                    "Name": "cmd.exe",
                    "CommandLine": "cmd",
                },
                {
                    "ProcessId": 4101,
                    "ParentProcessId": 100,
                    "Name": "python.exe",
                    "CommandLine": "python -m factoryline.cli_bootstrap scan",
                },
                {
                    "ProcessId": 4102,
                    "ParentProcessId": 100,
                    "Name": "python.exe",
                    "CommandLine": 'python -u -c "import sys;exec(eval(sys.stdin.readline()))"',
                },
                {
                    "ProcessId": 4103,
                    "ParentProcessId": 100,
                    "Name": "python.exe",
                    "CommandLine": "python -m pytest -n auto",
                },
                {
                    "ProcessId": 9901,
                    "ParentProcessId": 999999,
                    "Name": "chrome-headless-shell.exe",
                    "CommandLine": "chrome-headless-shell",
                },
            ]
            return 0, json.dumps(procs), ""
        raise AssertionError(f"Unexpected command: {cmd}")

    def fake_set(pid: int) -> bool:
        priorities[pid] = 0x4000
        return True

    def fake_term(pid: int) -> bool:
        terminated.append(pid)
        return True

    adv = cpu_power_advisory(platform="win32", runner=fake_runner)
    assert adv is not None and adv["available_power_plan"] == "Ultimate Performance"

    dry = build_cpu_optimization_plan(
        apply=False,
        platform="win32",
        runner=fake_runner,
        root=tmp_path,
        get_priority=lambda pid: priorities.get(pid),
        set_below_normal=fake_set,
        terminate_pid=fake_term,
    )
    assert dry["schema"] == "factory.doctor-cpu.v1"
    assert dry["mode"] == "dry_run"
    assert dry["workers"]["deprioritize_candidates"] == [4101, 4102, 4103]
    assert dry["workers"]["orphan_candidates"] == [9901]
    assert all(a["status"] == "planned" for a in dry["actions"])
    assert not any(c[:2] == ["powercfg", "/setactive"] for c in calls)

    calls.clear()
    applied = build_cpu_optimization_plan(
        apply=True,
        platform="win32",
        runner=fake_runner,
        root=tmp_path,
        get_priority=lambda pid: priorities.get(pid),
        set_below_normal=fake_set,
        terminate_pid=fake_term,
    )
    assert applied["mode"] == "applied"
    assert applied["power_plan_after_guid"] == ultimate
    assert applied["revert_command"] == f"powercfg /setactive {balanced}"
    assert applied["workers"]["deprioritized_pids"] == [4101, 4102, 4103]
    assert terminated == [9901]
    assert (tmp_path / ".factory" / "cpu-opt-state.json").is_file()
    assert ["powercfg", "/setactive", ultimate] in calls

    reverted = revert_cpu_optimization(tmp_path, platform="win32", runner=fake_runner)
    assert reverted["ok"] is True
    assert reverted["restored_guid"] == balanced
    assert not (tmp_path / ".factory" / "cpu-opt-state.json").exists()


def test_doctor_optimize_cpu_non_windows_fallback() -> None:
    from factoryline.policy_compiler import build_cpu_optimization_plan

    plan = build_cpu_optimization_plan(apply=True, platform="linux")
    assert plan["schema"] == "factory.doctor-cpu.v1"
    assert plan["platform_remediation_supported"] is False
    assert plan["recommended_max_workers"] >= 2
    assert plan["actions"] == []
    assert plan["ok"] is True


def test_doctor_optimize_cpu_cli_dispatch_and_apply_guard(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from factoryline import cli

    fake_plan = {
        "schema": "factory.doctor-cpu.v1",
        "mode": "dry_run",
        "authority": "local_user_opt_in",
        "platform": "win32",
        "cpu_logical_count": 16,
        "recommended_max_workers": 5,
        "platform_remediation_supported": True,
        "actions": [],
        "warnings": [],
        "ok": True,
    }
    monkeypatch.setattr(
        "factoryline.policy_compiler.build_cpu_optimization_plan",
        lambda *, apply=False, root=None: {
            **fake_plan,
            "mode": "applied" if apply else "dry_run",
        },
    )
    assert (
        cli.main(["doctor", "--optimize-cpu", "--json", "--root", str(tmp_path)]) == 0
    )
    out = json.loads(capsys.readouterr().out)
    assert out["schema"] == "factory.doctor-cpu.v1"
    assert out["mode"] == "dry_run"

    assert cli.main(["doctor", "--apply", "--root", str(tmp_path)]) == 2
    assert "--apply needs --fix or --optimize-cpu" in capsys.readouterr().err


def test_run_local_command_reports_exit_code_output_and_missing_program() -> None:
    from factoryline.meter import run_local_command

    script = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"
    code, out, err = run_local_command([sys.executable, "-c", script])
    assert (code, out.strip(), err.strip()) == (3, "out", "err")
    code, out, err = run_local_command(["factory-no-such-program"])
    assert (code, out) == (1, "") and err


def test_win32_process_helpers_change_only_the_given_process() -> None:
    from factoryline import meter

    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
    )
    try:
        if sys.platform != "win32":
            assert meter.win32_priority_class(child.pid) is None
            assert meter.win32_set_below_normal(child.pid) is False
            assert meter.win32_terminate_pid(child.pid) is False
            return
        assert meter.win32_set_below_normal(child.pid) is True
        assert meter.win32_priority_class(child.pid) == meter.WIN_BELOW_NORMAL
        assert meter.win32_terminate_pid(child.pid) is True
        assert child.wait(timeout=10) == 1
    finally:
        child.kill()
        child.wait(timeout=10)


def test_parse_power_schemes_and_faster_power_scheme_pick_the_best_plan() -> None:
    from factoryline.meter import faster_power_scheme, parse_power_schemes

    balanced, high, ultimate = (f"{n * 8}-0000-0000-0000-{n * 12}" for n in "abc")
    listing = "".join(
        f"Power Scheme GUID: {guid.upper()}  ({name})\n"
        for guid, name in (
            (balanced, "Balanced"),
            (high, "High performance"),
            (ultimate, "Ultimate Performance"),
        )
    )
    schemes = parse_power_schemes(listing)
    assert [guid for guid, _name in schemes] == [balanced, high, ultimate]
    assert faster_power_scheme(schemes, balanced) == (ultimate, "Ultimate Performance")
    assert faster_power_scheme(schemes, ultimate) is None
    assert faster_power_scheme(schemes[:2], None) == (high, "High performance")
    assert faster_power_scheme(schemes[:1], None) is None


def test_run_powercfg_and_windows_processes_warn_instead_of_raising() -> None:
    from factoryline.meter import run_powercfg, windows_processes

    warnings: list[str] = []
    assert run_powercfg(lambda *_: (0, "ok", ""), warnings, "/list") == "ok"
    assert warnings == []
    assert run_powercfg(lambda *_: (1, "", " denied "), warnings, "/list") is None
    assert warnings.pop() == "powercfg /list failed: denied"

    row = '{"ProcessId": 7, "ParentProcessId": null, "Name": "Python.EXE"}'
    assert windows_processes(lambda *_: (0, row, ""), warnings) == [
        {"pid": 7, "parent": 0, "name": "python.exe", "command": ""}
    ]
    assert windows_processes(lambda *_: (0, "", ""), warnings) == []
    assert warnings == []
    assert windows_processes(lambda *_: (1, "", "denied"), warnings) == []
    assert windows_processes(lambda *_: (0, "{broken", ""), warnings) == []
    assert "inspection failed: denied" in warnings[0]
    assert "parse error" in warnings[1]


def test_run_doctor_fix_args_passes_every_option_through(monkeypatch) -> None:
    from argparse import Namespace

    from factoryline import policy_compiler

    seen = {}

    def fake_cli(root, **options):
        seen.update(options, root=root)
        return 7

    monkeypatch.setattr(policy_compiler, "run_doctor_fix_cli", fake_cli)
    args = Namespace(
        root="w", fix=False, apply=True, json=True, optimize_cpu=True, revert=False
    )
    assert policy_compiler.run_doctor_fix_args(args) == 7
    assert seen == {
        "root": Path("w"),
        "fix": False,
        "apply": True,
        "as_json": True,
        "optimize_cpu": True,
        "revert": False,
    }


def test_live_cpu_optimize_response_refuses_untrusted_requests(monkeypatch) -> None:
    from factoryline import policy_compiler

    def unexpected(*_args, **_kwargs):
        raise AssertionError("an untrusted request must not reach the CPU plan")

    monkeypatch.setattr(policy_compiler, "_trusted_cpu_post", lambda _handler: False)
    monkeypatch.setattr(policy_compiler, "_apply_cpu_plan", unexpected)
    monkeypatch.setattr(policy_compiler, "build_cpu_optimization_plan", unexpected)

    class Handler:
        assistant = object()
        headers = {"Sec-Fetch-Site": "cross-site"}

        def __init__(self):
            self.refused = []

        def _has_local_host(self):
            return True

        _has_valid_token = _has_local_host

        def _reject_post(self, status, code, _message):
            self.refused.append((status, code))

        _error = _reject_post

    handler = Handler()
    policy_compiler.live_cpu_optimize_response(handler, apply=True)
    policy_compiler.live_cpu_optimize_response(handler, apply=False)
    assert handler.refused == [(403, "REFUSED"), (403, "TOKEN_REQUIRED")]
