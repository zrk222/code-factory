"""Tests appended: Security-Check MCP bridge + tiering (claude/redteam-mcp-tiering)."""

import json

from factoryline import redteam_bridge as rb


SAMPLE_FINDINGS = [
    {
        "severity": "HIGH",
        "title": "Weak cookie flags",
        "exposure_effect": "XSS lifts session token",
        "fix": "HttpOnly; Secure; SameSite=Lax",
        "reproduce": "curl -sI target/login",
    },
    {
        "severity": "LOW",
        "title": "Publishable key present",
        "exposure_effect": "Phishing identity hint",
        "fix": "Informational",
        "reproduce": "curl -sI target",
    },
]


def test_tier_trial_then_paywall_sequence():
    # pass 1 of 2: full findings unlocked
    r1 = rb.gate(SAMPLE_FINDINGS, passes_used=0, tool="recon_surface")
    assert r1["tier"].startswith("free-trial")
    assert r1["findings"][0]["fix"]  # actionable present

    # pass 2: still full
    r2 = rb.gate(SAMPLE_FINDINGS, passes_used=1, tool="recon_surface")
    assert r2["tier"].startswith("free-trial")

    # after both consumed: NEED ATTENTION + stripped actionable fields
    r3 = rb.gate(SAMPLE_FINDINGS, passes_used=2, tool="recon_surface")
    assert r3["tier"] == "free"
    for row in r3["findings"]:
        assert "exposure_effect" not in row and "fix" not in row
        assert row["attention"].startswith("NEED ATTENTION")
        assert row["has_upgrade"] if "has_upgrade" in row else True


def test_pro_seat_always_full():
    r = rb.gate(SAMPLE_FINDINGS, passes_used=99, plan="pro", tool="recon_surface")
    assert r["tier"] == "pro"
    assert r["findings"][0]["fix"]


def test_light_tools_bypass_tier_wall():
    r = rb.gate(SAMPLE_FINDINGS, passes_used=99, tool="tls_grade")
    assert r["findings"][0]["fix"]  # not a full-pass tool: always detailed


def test_wire_patches_workspace_mcp_json(tmp_path):
    (tmp_path / ".factory").mkdir()
    key_file = tmp_path / "k.txt"
    key_file.write_text("rt_testkey123", encoding="utf-8")
    out = rb.wire(
        tmp_path,
        url="http://127.0.0.1:8901/api/mcp",
        key=key_file.read_text(encoding="utf-8"),
    )
    assert out["wired"] is True
    cfg = json.loads((tmp_path / ".factory" / "mcp.json").read_text(encoding="utf-8"))
    entry = cfg["mcpServers"]["red-team"]
    assert entry["url"] == "http://127.0.0.1:8901/api/mcp"
    assert entry["headers"]["authorization"].startswith("Bearer rt_")
    assert entry["transport"] == "http"


def test_wire_requires_existing_workspace(tmp_path):
    try:
        rb.wire(tmp_path / "nope")
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "workspace missing" in str(e)


def test_remaining_free_int_and_dict_shapes():
    assert rb.remaining_free(0) == 2
    assert rb.remaining_free(2) == 0
    assert rb.remaining_free({"passes_used": 1}) == 1
    assert rb.remaining_free({"plan": "pro", "passes_used": 99}) == 0


def test_is_paid_detects_paid_marker():
    assert rb.is_paid({"plan": "pro"}) is True
    assert rb.is_paid({"plan": "free"}) is False
    assert rb.is_paid(5) is False


def test_tier_of_display_labels():
    assert rb.tier_of(0) == "free-trial (2 full passes left)"
    assert rb.tier_of(2) == "free"
    assert rb.tier_of(99, "pro") == "pro"


def test_gate_tool_shim_equivalence():
    report = {"findings": SAMPLE_FINDINGS}
    out = rb.gate_tool(report, {"plan": "pro", "passes_used": 0}, "recon_surface")
    assert out["tier"] == "pro"
    out = rb.gate_tool(report, {"passes_used": 0}, "recon_surface")
    assert out["tier"].startswith("free-trial")


def test_v2_surface_contract_is_complete():
    # The bridge contract must be exactly the 25-tool v2 roster.
    assert len(rb.EXPECTED_TOOLS_V2) == 25
    result = rb.verify_tool_surface(rb.EXPECTED_TOOLS_V2)
    assert result["complete"] is True
    assert result["missing"] == [] and result["unexpected"] == []


def test_v2_surface_contract_detects_truncation():
    truncated = set(rb.EXPECTED_TOOLS_V2) - {
        "subdomain_probe",
        "tech_fingerprint",
        "cors_abuse",
        "jwt_attack",
        "injection_lint",
        "job_submit",
        "job_status",
        "job_report",
        "job_list",
        "redteam_drop_zone",
    }
    result = rb.verify_tool_surface(truncated)
    assert result["complete"] is False
    assert "subdomain_probe" in result["missing"]
    assert "redteam_drop_zone" in result["missing"]


def test_v2_pipeline_and_deep_tools_in_recipe():
    for tool in (
        "job_submit",
        "job_status",
        "job_report",
        "job_list",
        "redteam_drop_zone",
        "subdomain_probe",
        "tech_fingerprint",
        "cors_abuse",
        "jwt_attack",
        "injection_lint",
        "leaked_secrets_hunt",
    ):
        assert tool in rb.RECIPE, tool


def test_v2_full_pass_tools_subset_of_surface():
    assert set(rb.FULL_PASS_TOOLS) <= rb.EXPECTED_TOOLS_V2
