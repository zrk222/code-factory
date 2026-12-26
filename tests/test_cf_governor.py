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
        "* @core-team # default owner\n"
        "factoryline/commerce/ @billing-owners # inline comment ignored\n"
        "*.py @python-team\n",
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

[domains."repo.secrets_only"]
theta_gov = 0.92
requires_hitl = true

[metrics.backoff_cap_s]
domain = "repo.deep.nested.metric"
min = 1.0
max = 70.0
parametric_class = "PUBLIC_STANDARD"

[roles.claude_worker]
denied_paths = [".env"]
denied_tools = ["blocked_skill"]
max_loop_turns = 8

[skills.strict_gate]
capability = "verify"
quality = 0.96
domains = ["repo", "repo.factoryline.commerce"]
roles = ["claude_worker"]

[skills.weak_repo_skill]
capability = "verify"
quality = 0.40
domains = ["repo"]
roles = ["claude_worker"]

[skills.unscored_skill]
capability = "verify"
domains = ["repo"]

[skills.blocked_skill]
capability = "verify"
quality = 0.99
domains = ["repo.factoryline.commerce"]
roles = ["claude_worker"]

[skills.other_domain_skill]
capability = "verify"
quality = 0.99
domains = ["repo.unrelated.area"]
roles = ["claude_worker"]
""",
        encoding="utf-8",
    )

    receipt = pa.compile_ontology(tmp_path)
    assert receipt.policy_digest.startswith("sha256:")
    assert receipt.import_contracts == 1
    assert receipt.rebuilt is True

    # Incremental rebuild skips compile when sources and DB integrity are unchanged.
    cached = pa.ensure_ontology_compiled(tmp_path)
    assert cached.rebuilt is False and cached.policy_digest == receipt.policy_digest

    conn = sqlite3.connect(str(receipt.db_path))
    try:
        eff_theta, hitl = conn.execute(
            "SELECT effective_theta, requires_hitl FROM domain_nodes WHERE domain_path = ?",
            ("repo.factoryline.commerce.refunds",),
        ).fetchone()
        assert eff_theta == 0.95 and hitl == 1

        # Catch-all *.py at bottom of CODEOWNERS must NOT suppress higher-risk directory rules.
        pa.lookup_paths_max_rule(conn, ["README.md"])
        t0 = time.perf_counter()
        gov = pa.lookup_paths_max_rule(
            conn, ["factoryline/commerce/refunds/calc.py", "README.md"]
        )
        path_ms = (time.perf_counter() - t0) * 1000.0
        assert gov["effective_theta"] == 0.95
        assert gov["beta_requires_hitl"] is True
        # Last-match-wins ownership still assigns @python-team for *.py, without dropping inline comments.
        assert gov["owners"]["factoryline/commerce/refunds/calc.py"] == ["@python-team"]
        assert gov["owners"]["README.md"] == ["@core-team"]

        # Domain configured ONLY in invariants.toml (no CODEOWNERS path rule) still triggers Max-Rule.
        inv_only = pa.lookup_paths_max_rule(conn, ["secrets_only/keys.py"])
        assert inv_only["effective_theta"] == 0.92
        assert inv_only["beta_requires_hitl"] is True

        # Skills: only strict_gate passes target_theta (0.95), domain closure, and role denied_tools.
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
        assert skills[0]["max_req_theta"] == 0.95
        assert path_ms < 10.0 and skill_ms < 10.0
    finally:
        conn.close()


def test_ontology_tamper_detection_and_path_traversal_defenses(tmp_path: Path) -> None:
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "CODEOWNERS").write_text(
        "src/**/payments.py @payments-team\n", encoding="utf-8"
    )
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory" / "invariants.toml").write_text(
        '[domains."repo.src"]\ntheta_gov = 0.93\nrequires_hitl = true\n',
        encoding="utf-8",
    )
    receipt = pa.compile_ontology(tmp_path)

    # Tampering directly with domain_nodes must force rebuild on ensure_ontology_compiled.
    conn = sqlite3.connect(str(receipt.db_path))
    try:
        conn.execute(
            "UPDATE domain_nodes SET effective_theta = 0.10, requires_hitl = 0 WHERE domain_path = 'repo.src'"
        )
        conn.commit()
    finally:
        conn.close()
    rebuilt = pa.ensure_ontology_compiled(tmp_path)
    assert rebuilt.rebuilt is True

    conn = sqlite3.connect(str(receipt.db_path))
    try:
        # ** matches zero directories (src/payments.py) and case-insensitive matching works.
        res = pa.lookup_paths_max_rule(conn, ["src/payments.py"], case_insensitive=True)
        assert res["effective_theta"] == 0.93
        assert res["owners"]["src/payments.py"] == ["@payments-team"]
        ci_res = pa.lookup_paths_max_rule(
            conn, ["SRC/Payments.PY"], case_insensitive=True
        )
        assert ci_res["owners"]["SRC/Payments.PY"] == ["@payments-team"]

        # Traversal, absolute paths, and null bytes fail closed.
        for bad in (
            "docs/../src/payments.py",
            "/src/payments.py",
            "C:/src/payments.py",
            "a\x00b",
        ):
            with pytest.raises(pa.PlatformAdapterError):
                pa.lookup_paths_max_rule(conn, [bad])
    finally:
        conn.close()


def test_loop_guard_detects_self_loop_cycles_repeat_failure_and_turn_cap() -> None:
    # Self-loop (A -> A) halts immediately on turn 2.
    g_self = pa.LoopGuardState(max_loop_turns=5, max_repeat_failures=3)
    assert g_self.observe_turn("sha_a")["halt"] is False
    self_hit = g_self.observe_turn("sha_a")
    assert self_hit["halt"] is True and self_hit["reason"] == "OSCILLATION_DETECTED"

    # Period-3 cycle (A -> B -> C -> A) halts deterministically.
    g_cyc = pa.LoopGuardState(max_loop_turns=10, max_repeat_failures=3)
    assert g_cyc.observe_turn("sha_a")["halt"] is False
    assert g_cyc.observe_turn("sha_b")["halt"] is False
    assert g_cyc.observe_turn("sha_c")["halt"] is False
    cyc_hit = g_cyc.observe_turn("sha_a")
    assert cyc_hit["halt"] is True and cyc_hit["reason"] == "OSCILLATION_DETECTED"

    # Repeat failure and max turns.
    g2 = pa.LoopGuardState(max_loop_turns=5, max_repeat_failures=2)
    assert g2.observe_turn("s1", failure_digest="err1")["halt"] is False
    rep = g2.observe_turn("s2", failure_digest="err1")
    assert rep["halt"] is True and rep["reason"] == "REPEAT_FAILURE"

    g3 = pa.LoopGuardState(max_loop_turns=2, max_repeat_failures=5)
    assert g3.observe_turn("s1")["halt"] is False
    assert g3.observe_turn("s2")["halt"] is False
    cap = g3.observe_turn("s3")
    assert cap["halt"] is True and cap["reason"] == "MAX_TURNS_EXCEEDED"

    with pytest.raises(pa.PlatformAdapterError):
        g3.observe_turn("   ")


def test_staged_rollout_circuit_breaker_and_numeric_fail_closed() -> None:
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

    expanded = pa.evaluate_stage_promotion(
        "CANARY",
        shadowed_prs=100,
        human_rejection_rate=0.0,
        post_merge_incidents=0,
        ben2_cleared=True,
        beta_requires_hitl=False,
        effective_theta=0.65,
        stage1_clean_days=30,
        escape_rate_below_human_baseline=True,
    )
    assert expanded["promoted"] is True and expanded["next_stage"] == "EXPANDED"

    # NaN, Inf, negative, and non-bool inputs MUST fail closed.
    with pytest.raises(pa.PlatformAdapterError):
        pa.evaluate_stage_promotion(
            "SHADOW",
            shadowed_prs=100,
            human_rejection_rate=0.0,
            post_merge_incidents=0,
            ben2_cleared=True,
            beta_requires_hitl=False,
            effective_theta=float("nan"),
        )
    with pytest.raises(pa.PlatformAdapterError):
        pa.check_circuit_breaker(
            "CANARY", escaped_p0_p1_incidents=0, rolling_30d_revert_rate=float("nan")
        )
    with pytest.raises(pa.PlatformAdapterError):
        pa.check_circuit_breaker(
            "CANARY", escaped_p0_p1_incidents=-1, rolling_30d_revert_rate=0.0
        )

    # Evidence certificate: Shadow requires human merge, empty evidence rejected when gate_passed=True.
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
        pa.issue_evidence_certificate(
            rollout_stage="CANARY",
            git_tree_sha="abc123",
            policy_digest="sha256:abcd",
            domain_max_theta=0.5,
            beta_policy_flag=False,
            actor={"role_id": "r1"},
            evidence_collected={},
            loop_telemetry={"turns": 1},
            gate_passed=True,
        )
    with pytest.raises(pa.PlatformAdapterError):
        pa.issue_evidence_certificate(
            rollout_stage="CANARY",
            git_tree_sha="abc123",
            policy_digest="sha256:abcd",
            domain_max_theta=float("nan"),
            beta_policy_flag=False,
            actor={"role_id": "r1"},
            evidence_collected={"ok": True},
            loop_telemetry={"turns": 1},
            gate_passed=True,
        )
