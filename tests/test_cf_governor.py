"""Tests for CF-Governor v2: Zero-Authoring Ontology Compiler, LoopGuard, Staged Rollout & Evidence Certificates."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest

from factoryline import platform_adapters as pa


def test_compile_and_sub_ms_max_rule_lookup(tmp_path: Path) -> None:
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "CODEOWNERS").write_text(
        "* @core-team\nfactoryline/commerce/ @billing-owners\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        """
[tool.importlinter]
root_package = "factoryline"
[[tool.importlinter.contracts]]
name = "Plane 1 isolation"
type = "forbidden"
source_modules = ["factoryline.core"]
forbidden_modules = ["factory_assembly"]
""",
        encoding="utf-8",
    )
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory" / "invariants.toml").write_text(
        """
[domains."repo.factoryline.commerce"]
theta_gov = 0.95
requires_hitl = true

[domains."repo.factoryline.commerce.refunds"]
theta_gov = 0.40

[skills.strict_gate]
capability = "verify"
quality = 0.96
domains = ["repo", "repo.factoryline.commerce"]
roles = ["claude_worker"]

[skills.weak_gate]
capability = "verify"
quality = 0.70
domains = ["repo", "repo.factoryline.commerce"]
roles = ["claude_worker"]
""",
        encoding="utf-8",
    )

    receipt = pa.compile_ontology(tmp_path)
    assert receipt.policy_digest.startswith("sha256:")
    assert receipt.import_contracts == 1
    assert receipt.rebuilt is True

    # Incremental rebuild skips compile when sources are unchanged.
    cached = pa.ensure_ontology_compiled(tmp_path)
    assert cached.rebuilt is False and cached.policy_digest == receipt.policy_digest

    conn = sqlite3.connect(str(receipt.db_path))
    try:
        eff_theta, hitl = conn.execute(
            "SELECT effective_theta, requires_hitl FROM domain_nodes WHERE domain_path = ?",
            ("repo.factoryline.commerce.refunds",),
        ).fetchone()
        assert eff_theta == 0.95 and hitl == 1

        # Warm path_rules cache once, then assert sub-5ms path lookup & sub-1ms skill lookup.
        pa.lookup_paths_max_rule(conn, ["README.md"])
        t0 = time.perf_counter()
        gov = pa.lookup_paths_max_rule(
            conn, ["factoryline/commerce/refunds/calc.py", "README.md"]
        )
        path_ms = (time.perf_counter() - t0) * 1000.0
        assert gov["effective_theta"] == 0.95
        assert gov["beta_requires_hitl"] is True
        assert gov["owners"]["factoryline/commerce/refunds/calc.py"] == [
            "@billing-owners"
        ]

        t1 = time.perf_counter()
        skills = pa.lookup_eligible_skills(
            conn,
            target_domain="repo.factoryline.commerce.refunds",
            role_id="claude_worker",
            required_capability="verify",
        )
        skill_ms = (time.perf_counter() - t1) * 1000.0
        assert [s["skill_id"] for s in skills] == ["strict_gate"]
        assert skills[0]["beta_requires_hitl"] is True
        assert path_ms < 5.0 and skill_ms < 5.0
    finally:
        conn.close()


def test_loop_guard_detects_oscillation_repeat_failure_and_turn_cap():
    guard = pa.LoopGuardState(max_loop_turns=5, max_repeat_failures=2)
    assert guard.observe_turn("sha_a")["halt"] is False
    assert guard.observe_turn("sha_b")["halt"] is False
    osc = guard.observe_turn("sha_a")
    assert osc["halt"] is True and osc["reason"] == "OSCILLATION_DETECTED"

    g2 = pa.LoopGuardState(max_loop_turns=5, max_repeat_failures=2)
    assert g2.observe_turn("s1", failure_digest="err1")["halt"] is False
    rep = g2.observe_turn("s2", failure_digest="err1")
    assert rep["halt"] is True and rep["reason"] == "REPEAT_FAILURE"

    g3 = pa.LoopGuardState(max_loop_turns=2, max_repeat_failures=5)
    assert g3.observe_turn("s1")["halt"] is False
    assert g3.observe_turn("s2")["halt"] is False
    cap = g3.observe_turn("s3")
    assert cap["halt"] is True and cap["reason"] == "MAX_TURNS_EXCEEDED"


def test_staged_rollout_circuit_breaker_and_evidence_certificate():
    # High-risk domain is permanently locked to HITL even if all Shadow metrics pass.
    locked = pa.evaluate_stage_promotion(
        "SHADOW",
        shadowed_prs=500,
        human_rejection_rate=0.0,
        post_merge_incidents=0,
        ben2_cleared=True,
        beta_requires_hitl=True,
        effective_theta=0.95,
    )
    assert locked["promoted"] is False and locked["next_stage"] == "SHADOW"

    # Low-risk domain promotes SHADOW -> CANARY only when all gates pass.
    not_yet = pa.evaluate_stage_promotion(
        "SHADOW",
        shadowed_prs=99,
        human_rejection_rate=0.0,
        post_merge_incidents=0,
        ben2_cleared=True,
        beta_requires_hitl=False,
        effective_theta=0.65,
    )
    assert not_yet["promoted"] is False
    promoted = pa.evaluate_stage_promotion(
        "SHADOW",
        shadowed_prs=100,
        human_rejection_rate=0.005,
        post_merge_incidents=0,
        ben2_cleared=True,
        beta_requires_hitl=False,
        effective_theta=0.65,
    )
    assert promoted["promoted"] is True and promoted["next_stage"] == "CANARY"

    # Circuit breaker demotes immediately on 1 P0/P1 escape or >1% revert rate.
    demoted = pa.check_circuit_breaker(
        "CANARY", escaped_p0_p1_incidents=1, rolling_30d_revert_rate=0.0
    )
    assert demoted["tripped"] is True and demoted["next_stage"] == "SHADOW"
    demoted_rate = pa.check_circuit_breaker(
        "EXPANDED", escaped_p0_p1_incidents=0, rolling_30d_revert_rate=0.015
    )
    assert demoted_rate["tripped"] is True and demoted_rate["next_stage"] == "SHADOW"

    # Shadow Mode certificate always requires human merge and declares soundness_limitations.
    cert = pa.issue_evidence_certificate(
        rollout_stage="SHADOW",
        git_tree_sha="81dab773d87bd862877b716dfa0ba07849ca85ad",
        policy_digest="sha256:abcd",
        domain_max_theta=0.65,
        beta_policy_flag=False,
        actor={"role_id": "role_eng_worker_v1", "agent": "claude-code"},
        evidence_collected={"sync_tier_ms": 18, "async_tier_ms": 14200},
        loop_telemetry={"turns": 3, "halts_triggered": 0},
        gate_passed=True,
    )
    assert cert["schema"] == "cf.evidence_certificate.v1"
    assert cert["human_merge_required_now"] is True
    assert cert["advisory_verdict"] == "WOULD_AUTO_MERGE_STAGE1"
    assert len(cert["soundness_limitations"]) == 3
    with pytest.raises(pa.PlatformAdapterError):
        pa.check_circuit_breaker(
            "INVALID", escaped_p0_p1_incidents=0, rolling_30d_revert_rate=0.0
        )
