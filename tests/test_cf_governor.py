"""Tests for CF-Governor v2: Zero-Authoring Ontology Compiler, LoopGuard, Staged Rollout & Evidence Certificates."""

from __future__ import annotations

from contextlib import closing
import sqlite3
import time
from pathlib import Path

import pytest

from factoryline import platform_adapters as pa


def _read_ontology(path: Path):
    """Give Governor the same read-only connection lifetime as the shadow hook."""
    return closing(pa._governor_db(f"{path.as_uri()}?mode=ro", uri=True))


def test_governor_read_handle_is_closed_and_never_creates_a_store(tmp_path):
    path = tmp_path / "missing.db"
    with pytest.raises(sqlite3.OperationalError):
        with _read_ontology(path):
            pytest.fail("read-only open created a missing store")
    assert not path.exists()
    receipt = pa.compile_ontology(tmp_path)
    with _read_ontology(receipt.db_path) as reader:
        assert isinstance(reader, sqlite3.Connection)
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        reader.commit()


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

    with closing(sqlite3.connect(str(receipt.db_path))) as conn:
        if not {"domain_path", "effective_theta", "requires_hitl"} <= {
            row[1] for row in conn.execute("PRAGMA table_info(domain_nodes)")
        }:
            raise AssertionError("Unexpected domain_nodes schema")
        eff_theta, hitl = conn.execute(
            "SELECT effective_theta, requires_hitl FROM domain_nodes WHERE domain_path = ?",
            ("repo.factoryline.commerce.refunds",),
        ).fetchone()
        assert eff_theta == 0.95 and hitl == 1

    # Measure first-use queries on fresh connections, including statement preparation.
    # Keep every result assertion and include even a single outlier in the mean.
    samples = [_measure_governor_lookups(receipt.db_path) for _ in range(20)]
    for name, timings in zip(("path", "skill"), zip(*samples), strict=True):
        _assert_lookup_budget(name, timings)


def _assert_lookup_budget(name: str, timings: tuple[float, ...]) -> None:
    p95 = sorted(timings)[int(0.95 * len(timings)) - 1]
    mean = sum(timings) / len(timings)
    assert p95 < 10.0 and mean < 10.0, (
        f"{name} lookup exceeded 10 ms budget: p95={p95:.3f}, "
        f"mean={mean:.3f}, max={max(timings):.3f} ms"
    )


def test_governor_lookup_budget_counts_spikes_and_rejects_sustained_delays():
    _assert_lookup_budget("skill", (0.2,) * 19 + (18.1,))
    for samples in ((10.0,) * 2 + (0.2,) * 18, (0.2,) * 19 + (200.0,)):
        with pytest.raises(AssertionError, match="exceeded 10 ms budget"):
            _assert_lookup_budget("skill", samples)


def _measure_governor_lookups(db_path: Path) -> tuple[float, float]:
    with _read_ontology(db_path) as conn:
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
        return path_ms, skill_ms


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
        if not {"domain_path", "effective_theta", "requires_hitl"} <= {
            row[1] for row in conn.execute("PRAGMA table_info(domain_nodes)")
        }:
            raise AssertionError("Unexpected domain_nodes schema")
        conn.execute(
            "UPDATE domain_nodes SET effective_theta = 0.10, requires_hitl = 0 WHERE domain_path = 'repo.src'"
        )
        conn.commit()
    finally:
        conn.close()
    rebuilt = pa.ensure_ontology_compiled(tmp_path)
    assert rebuilt.rebuilt is True

    with _read_ontology(receipt.db_path) as conn:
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


def test_governor_session_blast_radius_ast_contracts_and_unblock_plan(
    tmp_path: Path,
) -> None:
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
[[tool.importlinter.contracts]]
name = "Clean layers"
type = "layers"
layers = ["factoryline.app", "factoryline.domain"]
""",
        encoding="utf-8",
    )
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory" / "invariants.toml").write_text(
        """
[domains."repo.factoryline.commerce"]
theta_gov = 0.95
requires_hitl = true

[metrics.backoff_cap_s]
domain = "repo"
min = 1.0
max = 70.0
parametric_class = "PUBLIC_STANDARD"

[roles.agent_worker]
denied_paths = [".env"]
denied_tools = ["shell_deploy"]
max_loop_turns = 10
""",
        encoding="utf-8",
    )
    receipt = pa.compile_ontology(tmp_path)
    with _read_ontology(receipt.db_path) as conn:
        sess = pa.GovernorSession(conn, "agent_worker")

        # 1. Clean low-risk edit -> ALLOW with empty unblock_plan.
        ok = sess.evaluate_turn(
            state_digest="s1",
            changed_paths=["utils/math.py"],
            changed_sources={"utils/math.py": "BACKOFF_CAP_S = 30\n"},
        )
        assert ok["decision"] == "ALLOW" and ok["unblock_plan"] == []
        assert ok["latency_ms"] < 50.0

        # 2. Transitive blast-radius escalation: utils/math.py -> commerce/refunds/calc.py!
        esc = sess.evaluate_turn(
            state_digest="s2",
            changed_paths=["utils/math.py"],
            reverse_deps={"utils/math.py": ["factoryline/commerce/refunds/calc.py"]},
        )
        assert esc["decision"] == "ESCALATE_HITL"
        assert esc["blast_radius"]["escalated"] is True
        assert esc["blast_radius"]["effective_theta"] == 0.95
        assert esc["unblock_plan"][0]["action"] == "REQUEST_DOMAIN_OWNERS"

        # 3. ODRL + AST import-linter + AST metric_bounds violations -> DENY + surgical unblock_plan.
        denied = sess.evaluate_turn(
            state_digest="s3",
            changed_paths=[
                ".env",
                "factoryline/core/mod.py",
                "factoryline/domain/svc.py",
            ],
            tool_name="shell_deploy",
            changed_sources={
                "factoryline/core/mod.py": "import factory_assembly.secret\nBACKOFF_CAP_S = 120\n",
                "factoryline/domain/svc.py": "from factoryline.app import routes\n",
            },
        )
        assert denied["decision"] == "DENY"
        actions = {step["action"] for step in denied["unblock_plan"]}
        assert actions == {
            "STOP_TOOL",
            "REVERT_DENIED_PATH",
            "REMOVE_FORBIDDEN_IMPORT",
            "CLAMP_METRIC",
        }
        assert len(denied["import_violations"]) == 2
        assert denied["metric_violations"][0]["value"] == 120.0

        # 4. Repeating state_digest triggers HALT with BREAK_LOOP_AND_ESCALATE.
        halted = sess.evaluate_turn(state_digest="s1", changed_paths=["README.md"])
        assert halted["decision"] == "HALT"
        assert halted["unblock_plan"][0]["action"] == "BREAK_LOOP_AND_ESCALATE"

        # 5. 4-line Staff-Engineer Evidence Card reflects transitive escalation.
        cert = pa.issue_evidence_certificate(
            rollout_stage="SHADOW",
            git_tree_sha="deadbeef",
            policy_digest=receipt.policy_digest,
            domain_max_theta=0.95,
            beta_policy_flag=True,
            actor={"role_id": "agent_worker"},
            evidence_collected={"sync_tier_ms": esc["latency_ms"]},
            loop_telemetry={"turns": 2, "halts_triggered": 0},
            gate_passed=True,
        )
        card = pa.render_evidence_card(cert, blast_radius=esc["blast_radius"])
        assert len(card.splitlines()) == 4
        assert "ESCALATED via 1 transitive dependent(s)" in card

        # Direct helper calls for deterministic contract, metric, blast-radius & unblock coverage.
        assert pa.check_import_contracts(
            conn, {"factoryline/core/x.py": "import factory_assembly\n"}
        )
        assert pa.check_metric_bounds(conn, {"utils/m.py": "backoff_cap_s = 999\n"})
        br = pa.compute_blast_radius(
            conn,
            ["utils/math.py"],
            reverse_deps={"utils/math.py": ["factoryline/commerce/a.py"]},
        )
        assert br["escalated"] is True
        assert (
            pa.plan_minimal_unblock(
                decision="ALLOW",
                odrl_violations=(),
                import_violations=(),
                metric_violations=(),
                blast_radius=br,
                loop_state={"halt": False},
            )
            == []
        )


def test_shadow_ledger_hash_chain_and_merge_certificate_verifier(
    tmp_path: Path,
) -> None:
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "CODEOWNERS").write_text("* @core-team\n", encoding="utf-8")
    receipt = pa.compile_ontology(tmp_path)
    ledger = pa.ShadowLedger(tmp_path / ".factory" / "shadow_ledger.sqlite3")

    # Record 100 clean Shadow PRs -> promotes SHADOW -> CANARY empirically.
    last_cert = None
    for idx in range(100):
        cert = pa.issue_evidence_certificate(
            rollout_stage="SHADOW",
            git_tree_sha=f"tree_{idx:03d}",
            policy_digest=receipt.policy_digest,
            domain_max_theta=0.30,
            beta_policy_flag=False,
            actor={"role_id": "worker"},
            evidence_collected={"sync_tier_ms": 4},
            loop_telemetry={"turns": 1},
            gate_passed=True,
        )
        ledger.record_certificate(f"pr-{idx}", "tests/**", cert)
        ledger.record_outcome(f"pr-{idx}", "tests/**", "HUMAN_MERGED")
        last_cert = cert

    rollout = ledger.evaluate_envelope_rollout(
        "tests/**",
        "SHADOW",
        ben2_cleared=True,
        beta_requires_hitl=False,
        effective_theta=0.30,
    )
    assert rollout["shadowed_prs"] == 100
    assert rollout["verified_entries"] == 200
    assert rollout["promotion"]["promoted"] is True
    assert rollout["promotion"]["next_stage"] == "CANARY"

    # Merge-Queue verifier validates fresh CANARY cert, rejects stale policy / tamper / incident.
    with _read_ontology(receipt.db_path) as conn:
        canary_cert = pa.issue_evidence_certificate(
            rollout_stage="CANARY",
            git_tree_sha="tree_canary",
            policy_digest=receipt.policy_digest,
            domain_max_theta=0.30,
            beta_policy_flag=False,
            actor={"role_id": "worker"},
            evidence_collected={"sync_tier_ms": 5},
            loop_telemetry={"turns": 1},
            gate_passed=True,
        )
        v_ok = pa.verify_merge_certificate(
            canary_cert,
            expected_git_tree_sha="tree_canary",
            ontology_conn=conn,
            shadow_ledger=ledger,
            envelope="tests/**",
        )
        assert v_ok["valid"] is True and v_ok["auto_merge_allowed"] is True

        # Tampered verdict fails closed.
        bad_cert = {
            **canary_cert,
            "human_merge_required_now": False,
            "domain_max_theta": 0.10,
        }
        v_tamper = pa.verify_merge_certificate(
            bad_cert, expected_git_tree_sha="tree_canary", ontology_conn=conn
        )
        assert (
            v_tamper["valid"] is False
            and "CERTIFICATE_DIGEST_MISMATCH" in v_tamper["reasons"]
        )

        # P0/P1 incident trips circuit breaker and blocks CANARY auto-merge!
        ledger.record_outcome("pr-0", "tests/**", "P0_P1_INCIDENT")
        v_trip = pa.verify_merge_certificate(
            canary_cert,
            expected_git_tree_sha="tree_canary",
            ontology_conn=conn,
            shadow_ledger=ledger,
            envelope="tests/**",
        )
        assert (
            v_trip["valid"] is False and "CIRCUIT_BREAKER_TRIPPED" in v_trip["reasons"]
        )
        assert v_trip["auto_merge_allowed"] is False

        # Recompiling ontology after CODEOWNERS edit invalidates stale-policy certificates!
        (tmp_path / ".github" / "CODEOWNERS").write_text(
            "* @security-team\n", encoding="utf-8"
        )
        pa.compile_ontology(tmp_path)
        v_stale = pa.verify_merge_certificate(
            last_cert, expected_git_tree_sha="tree_099", ontology_conn=conn
        )
        assert v_stale["valid"] is False and "STALE_POLICY_DIGEST" in v_stale["reasons"]

    # Retroactively deleting an incident row from shadow_ledger breaks the hash chain fail-closed!
    lconn = sqlite3.connect(str(ledger.db_path))
    try:
        if not {"seq"} <= {
            row[1] for row in lconn.execute("PRAGMA table_info(shadow_entries)")
        }:
            raise AssertionError("Unexpected shadow_entries schema")
        lconn.execute("DELETE FROM shadow_entries WHERE seq = 200")
        lconn.commit()
    finally:
        lconn.close()
    with pytest.raises(pa.PlatformAdapterError, match="chain break"):
        ledger.verify_chain()


def test_governor_egm_hardening_import_parity_metrics_blast_radius_and_roles(
    tmp_path: Path,
) -> None:
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "CODEOWNERS").write_text(
        "* @core-team\n"
        "factoryline/payments/ @pay-team\n"
        "factoryline/commerce/ @billing-owners\n",
        encoding="utf-8",
    )
    (tmp_path / ".importlinter").write_text(
        "[importlinter]\n"
        "root_package = factoryline\n\n"
        "[importlinter:contract:forb_single]\n"
        "name = Single-line forbidden\n"
        "type = forbidden\n"
        "source_modules = factoryline.core\n"
        "forbidden_modules = factoryline.secret\n\n"
        "[importlinter:contract:layered]\n"
        "name = Container layers\n"
        "type = layers\n"
        "containers = factoryline\n"
        "layers =\n"
        "    app\n"
        "    domain\n",
        encoding="utf-8",
    )
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory" / "invariants.toml").write_text(
        """
[domains."repo.factoryline.payments"]
theta_gov = 0.80
requires_hitl = false

[domains."repo.factoryline.commerce"]
theta_gov = 0.95
requires_hitl = true

[metrics.backoff_cap_s]
domain = "repo.factoryline.commerce"
min = 1.0
max = 70.0
parametric_class = "PUBLIC_STANDARD"

[roles.worker]
denied_paths = [".env"]
denied_tools = ["deploy"]
max_loop_turns = 8
""",
        encoding="utf-8",
    )
    receipt = pa.compile_ontology(tmp_path)
    with _read_ontology(receipt.db_path) as conn:
        # C3: Real ModuleCacheIndex.reverse_dependents + cyclic safety + theta-only escalation (no beta).
        cache = pa.ModuleCacheIndex(tmp_path / ".factory" / "cache.sqlite3")
        cache.put("utils/math.py", "a" * 64, ["utils/cycle.py"], b"ok")
        cache.put("utils/cycle.py", "b" * 64, ["utils/math.py"], b"ok")
        cache.put("factoryline/payments/calc.py", "c" * 64, ["utils/math.py"], b"ok")
        cache.put("tests/test_math.py", "d" * 64, ["utils/math.py"], b"ok")
        br = pa.compute_blast_radius(conn, ["utils/math.py"], cache_index=cache)
        assert br["escalated"] is True
        assert br["direct_theta"] == 0.30 and br["effective_theta"] == 0.80
        assert br["beta_requires_hitl"] is False
        assert "factoryline/payments/calc.py" in br["transitive_dependents"]
        assert "tests/test_math.py" in br["test_dependents"]

        # Editing a test file alone does NOT escalate even if it imports high-risk modules.
        test_br = pa.compute_blast_radius(
            conn, ["tests/test_math.py"], cache_index=cache
        )
        assert test_br["escalated"] is False and test_br["effective_theta"] == 0.30

        # Dirty-diff import overlay: newly added import in dirty commerce file escalates utils/new_util.py!
        dirty_br = pa.compute_blast_radius(
            conn,
            ["utils/new_util.py"],
            changed_sources={
                "utils/new_util.py": "X = 1\n",
                "factoryline/commerce/hook.py": "import utils.new_util\n",
            },
        )
        assert dirty_br["escalated"] is True and dirty_br["effective_theta"] == 0.95

        # Bare str passed for changed_paths fails closed.
        with pytest.raises(pa.PlatformAdapterError):
            pa.compute_blast_radius(conn, "utils/math.py")  # type: ignore[arg-type]

        # C5: import-linter parity (from pkg import submod, __init__.py relative imports, INI single-line, container:layer).
        v_from = pa.check_import_contracts(
            conn,
            {
                "factoryline/core/__init__.py": "from .. import secret\n",
                "factoryline/domain/__init__.py": "from ..app import routes\n",
            },
        )
        assert len(v_from) == 2
        assert {v["contract"] for v in v_from} == {
            "Single-line forbidden",
            "Container layers",
        }

        # M3 + H5: constant folding (60 * 2), domain scoping, local-var non-false-flag, SyntaxError fail-closed.
        assert (
            pa.check_metric_bounds(
                conn,
                {
                    "factoryline/commerce/cfg.py": "BACKOFF_CAP_S = 60 * 2\n",
                    "factoryline/payments/cfg.py": "BACKOFF_CAP_S = 999\n",  # outside commerce domain
                    "factoryline/commerce/fn.py": "def f():\n    backoff_cap_s = 999\n",  # local var ignored
                },
            )
            == [
                {
                    "metric": "backoff_cap_s",
                    "path": "factoryline/commerce/cfg.py",
                    "line": 1,
                    "value": 120.0,
                    "min": 1.0,
                    "max": 70.0,
                }
            ]
        )
        syn_v = pa.check_metric_bounds(
            conn, {"factoryline/commerce/bad.py": "def (:\n"}
        )
        assert syn_v and syn_v[0]["kind"] == "parse_error"

        # H1: unknown role fails closed; protected .factory/*.sqlite3 denied by default; latched HALT.
        with pytest.raises(pa.PlatformAdapterError):
            pa.GovernorSession(conn, "unregistered_role")
        sess = pa.GovernorSession(conn, "worker")
        ledger_deny = sess.evaluate_turn(
            state_digest="s_ledger",
            changed_paths=[
                ".factory/shadow_ledger.sqlite3",
                "factoryline/commerce/a.py",
            ],
        )
        assert ledger_deny["decision"] == "DENY"
        actions = {s["action"] for s in ledger_deny["unblock_plan"]}
        assert {"REVERT_DENIED_PATH", "REQUEST_DOMAIN_OWNERS"} <= actions

        # M1: LoopGuard HALT stays latched on new state_digest until reset().
        lg = pa.LoopGuardState(max_loop_turns=10, max_repeat_failures=3)
        assert lg.observe_turn("a")["halt"] is False
        assert lg.observe_turn("a")["halt"] is True
        assert lg.observe_turn("brand_new_state")["halt"] is True
        lg.reset()
        assert lg.observe_turn("brand_new_state")["halt"] is False

        # L1: render_evidence_card handles non-numeric domain_max_theta without crashing.
        card = pa.render_evidence_card(
            {"domain_max_theta": None, "rollout_stage": "SHADOW"}
        )
        assert "effective_theta=1.00" in card


def test_shadow_ledger_and_merge_cert_mutation_killers(tmp_path: Path) -> None:
    from datetime import datetime, timedelta, timezone

    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "CODEOWNERS").write_text("* @core-team\n", encoding="utf-8")
    receipt = pa.compile_ontology(tmp_path)
    key = b"merge-queue-hmac-secret-key-32bytes!"
    ledger = pa.ShadowLedger(
        tmp_path / ".factory" / "shadow_ledger.sqlite3", signing_key=key
    )

    # C4: 100 certificates with ZERO outcomes MUST NOT promote (GROUND_TRUTH_INCOMPLETE).
    base_now = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
    old_ts = (base_now - timedelta(days=45)).isoformat()
    recent_ts = (base_now - timedelta(hours=2)).isoformat()
    for i in range(100):
        c = pa.issue_evidence_certificate(
            rollout_stage="SHADOW",
            git_tree_sha=f"old_{i:03d}",
            policy_digest=receipt.policy_digest,
            domain_max_theta=0.30,
            beta_policy_flag=False,
            actor={"role_id": "w"},
            evidence_collected={"sync_ms": 2},
            loop_telemetry={"turns": 1},
            gate_passed=True,
            signing_key=key,
        )
        ledger.record_certificate(f"old-{i}", "docs/**", c, recorded_at=old_ts)
    unres = ledger.evaluate_envelope_rollout(
        "docs/**",
        "SHADOW",
        ben2_cleared=True,
        beta_requires_hitl=False,
        effective_theta=0.30,
        now_dt=base_now,
    )
    assert unres["unresolved_prs"] == 100 and unres["shadowed_prs"] == 0
    assert unres["promotion"]["promoted"] is False
    assert unres["promotion"]["reason"] == "GROUND_TRUTH_INCOMPLETE"
    assert unres["policy"]["stage1_min_shadowed_prs"] == 100

    # Resolve all 100 historical PRs as HUMAN_MERGED + fresh heartbeat -> promotes SHADOW -> CANARY.
    for i in range(100):
        ledger.record_outcome(f"old-{i}", "docs/**", "HUMAN_MERGED", recorded_at=old_ts)
    # Without heartbeat when require_fresh_heartbeat=True -> GROUND_TRUTH_STALE!
    stale_r = ledger.evaluate_envelope_rollout(
        "docs/**",
        "SHADOW",
        ben2_cleared=True,
        beta_requires_hitl=False,
        effective_theta=0.30,
        require_fresh_heartbeat=True,
        now_dt=base_now,
    )
    assert stale_r["promotion"]["reason"] == "GROUND_TRUTH_STALE"

    ledger.record_heartbeat("docs/**", recorded_at=recent_ts)
    ready = ledger.evaluate_envelope_rollout(
        "docs/**",
        "SHADOW",
        ben2_cleared=True,
        beta_requires_hitl=False,
        effective_theta=0.30,
        require_fresh_heartbeat=True,
        now_dt=base_now,
    )
    assert (
        ready["promotion"]["promoted"] is True
        and ready["promotion"]["next_stage"] == "CANARY"
    )

    # C1 + C2 + H4: Merge-Queue verifier kills NaN/"" bypass, SHADOW forged flag, git_tree_sha mismatch,
    # missing shadow_ledger, bad HMAC, and atomic on-disk CODEOWNERS TOCTOU.
    with _read_ontology(receipt.db_path) as conn:
        # C1: NaN + certificate_sha256 == "" MUST fail closed!
        forged_nan = {
            "schema": pa.EVIDENCE_CERTIFICATE_SCHEMA,
            "rollout_stage": "CANARY",
            "advisory_verdict": "AUTO_MERGE_ELIGIBLE",
            "human_merge_required_now": False,
            "beta_policy_flag": False,
            "git_tree_sha": "tree_x",
            "policy_digest": receipt.policy_digest,
            "domain_max_theta": float("nan"),
            "evidence_collected": {"ok": True},
            "certificate_sha256": "",
        }
        v_nan = pa.verify_merge_certificate(
            forged_nan,
            expected_git_tree_sha="tree_x",
            ontology_conn=conn,
            shadow_ledger=ledger,
            envelope="docs/**",
        )
        assert (
            v_nan["valid"] is False
            and "CERTIFICATE_DIGEST_MISMATCH" in v_nan["reasons"]
        )
        assert v_nan["auto_merge_allowed"] is False

        # Valid HMAC-signed CANARY cert with base_commit_sha passes atomic merge-time verify.
        good_canary = pa.issue_evidence_certificate(
            rollout_stage="CANARY",
            git_tree_sha="tree_good",
            base_commit_sha="base_1",
            policy_digest=receipt.policy_digest,
            domain_max_theta=0.30,
            beta_policy_flag=False,
            actor={"role_id": "w"},
            evidence_collected={"sync_ms": 3},
            loop_telemetry={"turns": 1},
            gate_passed=True,
            signing_key=key,
        )
        v_atom = pa.verify_merge_time_atomic(
            good_canary,
            repo_root=tmp_path,
            expected_git_tree_sha="tree_good",
            expected_base_commit_sha="base_1",
            shadow_ledger=ledger,
            envelope="docs/**",
            signing_key=key,
        )
        assert v_atom["valid"] is True and v_atom["auto_merge_allowed"] is True

        # Missing shadow_ledger on CANARY fails closed; wrong git_tree_sha fails closed; wrong HMAC fails closed.
        v_no_led = pa.verify_merge_certificate(
            good_canary, expected_git_tree_sha="tree_good", ontology_conn=conn
        )
        assert "SHADOW_LEDGER_REQUIRED" in v_no_led["reasons"]
        v_bad_tree = pa.verify_merge_certificate(
            good_canary,
            expected_git_tree_sha="different_tree",
            ontology_conn=conn,
            shadow_ledger=ledger,
            envelope="docs/**",
            signing_key=key,
        )
        assert "GIT_TREE_SHA_MISMATCH" in v_bad_tree["reasons"]
        v_bad_key = pa.verify_merge_certificate(
            good_canary,
            expected_git_tree_sha="tree_good",
            ontology_conn=conn,
            shadow_ledger=ledger,
            envelope="docs/**",
            signing_key=b"wrong-key",
        )
        assert "CERTIFICATE_SIGNATURE_INVALID" in v_bad_key["reasons"]

        # SHADOW cert with human_merge_required_now=False or None fails closed.
        sh_body = {
            k: v
            for k, v in good_canary.items()
            if k not in ("certificate_sha256", "certificate_hmac_sha256")
        }
        sh_body["rollout_stage"] = "SHADOW"
        sh_body["human_merge_required_now"] = False
        sh_forged = {**sh_body, "certificate_sha256": pa._sha(sh_body)}
        v_sh = pa.verify_merge_certificate(
            sh_forged, expected_git_tree_sha="tree_good", ontology_conn=conn
        )
        assert v_sh["human_merge_required_now"] is True
        assert "SHADOW_REQUIRES_HUMAN_MERGE" in v_sh["reasons"]

        # C4 rolling 30d window: 1 recent revert out of 2 recent merges = 50% (NOT diluted by 100 old PRs!)
        # -> trips circuit breaker, demotes CANARY -> SHADOW, and blocks verify_merge_certificate!
        ledger.record_outcome(
            "recent-1", "docs/**", "HUMAN_MERGED", recorded_at=recent_ts
        )
        ledger.record_outcome("recent-2", "docs/**", "REVERTED", recorded_at=recent_ts)
        dem = ledger.evaluate_envelope_rollout(
            "docs/**",
            "CANARY",
            ben2_cleared=True,
            beta_requires_hitl=False,
            effective_theta=0.30,
            now_dt=base_now,
        )
        assert dem["circuit_breaker"]["tripped"] is True
        assert dem["promotion"]["next_stage"] == "SHADOW"
        assert dem["promotion"]["reason"] == "CIRCUIT_BREAKER_DEMOTION"
        v_rev = pa.verify_merge_certificate(
            good_canary,
            expected_git_tree_sha="tree_good",
            ontology_conn=conn,
            shadow_ledger=ledger,
            envelope="docs/**",
            signing_key=key,
        )
        assert "CIRCUIT_BREAKER_TRIPPED" in v_rev["reasons"]

        # H4 merge-time atomic re-verify catches on-disk CODEOWNERS edit WITHOUT manual recompile!
        (tmp_path / ".github" / "CODEOWNERS").write_text(
            "* @sec-team\n", encoding="utf-8"
        )
        v_toctou = pa.verify_merge_time_atomic(
            good_canary,
            repo_root=tmp_path,
            expected_git_tree_sha="tree_good",
            shadow_ledger=ledger,
            envelope="docs/**",
            signing_key=key,
        )
        assert "STALE_POLICY_DIGEST" in v_toctou["reasons"]

    # H2 + Mutant [1]: tail deletion caught by checkpoint; in-place payload tamper caught by digest check!
    n_rows, head_sha = ledger.verify_chain()
    lconn = sqlite3.connect(str(ledger.db_path))
    try:
        if not {"seq"} <= {
            row[1] for row in lconn.execute("PRAGMA table_info(shadow_entries)")
        }:
            raise AssertionError("Unexpected shadow_entries schema")
        lconn.execute("DELETE FROM shadow_entries WHERE seq = ?", (n_rows,))
        lconn.commit()
    finally:
        lconn.close()
    with pytest.raises(pa.PlatformAdapterError, match="truncated"):
        ledger.verify_chain(expected_min_seq=n_rows, expected_head_sha256=head_sha)

    # In-place payload tamper on row 1 (seq and prev_sha still contiguous -> ONLY digest check catches it!).
    lconn = sqlite3.connect(str(ledger.db_path))
    try:
        if not {"seq", "payload_json"} <= {
            row[1] for row in lconn.execute("PRAGMA table_info(shadow_entries)")
        }:
            raise AssertionError("Unexpected shadow_entries schema")
        lconn.execute(
            'UPDATE shadow_entries SET payload_json = \'{"outcome":"FORGED"}\' WHERE seq = 1'
        )
        lconn.commit()
    finally:
        lconn.close()
    with pytest.raises(pa.PlatformAdapterError, match="digest mismatch"):
        ledger.verify_chain()

    # Verify HUMAN_REJECTED blocks Stage 1 promotion cleanly.
    led2 = pa.ShadowLedger(tmp_path / ".factory" / "shadow_ledger_rej.sqlite3")
    for i in range(100):
        c = pa.issue_evidence_certificate(
            rollout_stage="SHADOW",
            git_tree_sha=f"t_{i:03d}",
            policy_digest=receipt.policy_digest,
            domain_max_theta=0.30,
            beta_policy_flag=False,
            actor={"role_id": "w"},
            evidence_collected={"ok": True},
            loop_telemetry={"turns": 1},
            gate_passed=True,
        )
        led2.record_certificate(f"p-{i}", "env/**", c)
        led2.record_outcome(
            f"p-{i}", "env/**", "HUMAN_REJECTED" if i == 0 else "HUMAN_MERGED"
        )
    rej_res = led2.evaluate_envelope_rollout(
        "env/**",
        "SHADOW",
        ben2_cleared=True,
        beta_requires_hitl=False,
        effective_theta=0.30,
    )
    assert rej_res["human_rejection_rate"] == 0.01
    assert rej_res["promotion"]["promoted"] is False

    # R1 + R2: CANARY cert on an envelope with >=1% HUMAN_REJECTED fails closed with ENVELOPE_NOT_PROMOTED;
    # deleting meta.content_digest fails closed with ONTOLOGY_DB_TAMPERED.
    rec2 = pa.ensure_ontology_compiled(tmp_path)
    with _read_ontology(rec2.db_path) as conn2:
        c_rej = pa.issue_evidence_certificate(
            rollout_stage="CANARY",
            git_tree_sha="tree_rej",
            policy_digest=rec2.policy_digest,
            domain_max_theta=0.30,
            beta_policy_flag=False,
            actor={"role_id": "w"},
            evidence_collected={"ok": True},
            loop_telemetry={"turns": 1},
            gate_passed=True,
        )
        v_rej = pa.verify_merge_certificate(
            c_rej,
            expected_git_tree_sha="tree_rej",
            ontology_conn=conn2,
            shadow_ledger=led2,
            envelope="env/**",
        )
        assert v_rej["valid"] is False and "ENVELOPE_NOT_PROMOTED" in v_rej["reasons"]
        assert v_rej["auto_merge_allowed"] is False

    with closing(sqlite3.connect(str(rec2.db_path))) as writer:
        if not {"key"} <= {row[1] for row in writer.execute("PRAGMA table_info(meta)")}:
            raise AssertionError("Unexpected meta schema")
        writer.execute("DELETE FROM meta WHERE key = 'content_digest'")
        writer.commit()
    with _read_ontology(rec2.db_path) as conn2:
        v_del = pa.verify_merge_certificate(
            c_rej,
            expected_git_tree_sha="tree_rej",
            ontology_conn=conn2,
            shadow_ledger=led2,
            envelope="env/**",
        )
        assert "ONTOLOGY_DB_TAMPERED" in v_del["reasons"]


def _seed_governor_repo(root: Path) -> Path:
    (root / ".github").mkdir(parents=True, exist_ok=True)
    (root / ".github" / "CODEOWNERS").write_text(
        "* @core-team\nfactoryline/commerce/ @billing-owners\n",
        encoding="utf-8",
    )
    (root / ".factory").mkdir(parents=True, exist_ok=True)
    (root / ".factory" / "invariants.toml").write_text(
        """
[domains."repo.factoryline.commerce"]
theta_gov = 0.95
requires_hitl = true
paths = ["factoryline/commerce/**"]

[metrics.backoff_cap_s]
domain = "repo"
min = 0.0
max = 70.0
parametric_class = "PROPRIETARY"

[roles.agent_worker]
denied_paths = [".factory/*.sqlite3*", "factoryline/commerce/**"]
denied_tools = ["git_push_force"]
max_loop_turns = 8
""",
        encoding="utf-8",
    )
    return pa.compile_ontology(root).db_path


def test_blast_radius_escalates_on_uncommitted_import_and_survives_cycles(
    tmp_path: Path,
) -> None:
    db_path = _seed_governor_repo(tmp_path)
    dirty_sources = {
        "utils/math.py": "import utils.helpers\n",
        "utils/helpers.py": "import utils.math\n",
        "factoryline/commerce/refunds.py": "from utils import math\n",
    }
    with _read_ontology(db_path) as conn:
        blast = pa.compute_blast_radius(
            conn,
            ["utils/math.py"],
            reverse_deps={},
            changed_sources=dirty_sources,
        )
    assert blast["effective_theta"] == pytest.approx(0.95)
    assert blast["beta_requires_hitl"] is True
    assert blast["escalated"] is True
    assert "factoryline/commerce/refunds.py" in blast["transitive_dependents"]
    assert "utils/helpers.py" in blast["transitive_dependents"]


def test_shadow_ledger_concurrent_appends_preserve_hash_chain(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    ledger_path = tmp_path / ".factory" / "shadow_ledger.sqlite3"
    ledger = pa.ShadowLedger(ledger_path)

    def _worker(idx: int) -> str:
        local_ledger = pa.ShadowLedger(ledger_path)
        cert = pa.issue_evidence_certificate(
            rollout_stage="SHADOW",
            git_tree_sha=f"{idx:040x}",
            policy_digest="sha256:test",
            domain_max_theta=0.30,
            beta_policy_flag=False,
            actor={"role_id": "agent_worker"},
            evidence_collected={"sync_ms": 2},
            loop_telemetry={"turns": 1},
            gate_passed=True,
        )
        rec = local_ledger.record_certificate(f"pr-{idx}", "repo.utils", cert)
        return rec["entry_sha256"]

    total = 32
    with ThreadPoolExecutor(max_workers=8) as pool:
        hashes = list(pool.map(_worker, range(total)))

    assert len(hashes) == total and len(set(hashes)) == total
    count, _ = ledger.verify_chain()
    assert count == total

    with sqlite3.connect(str(ledger_path)) as conn:
        if not {"seq", "payload_json"} <= {
            row[1] for row in conn.execute("PRAGMA table_info(shadow_entries)")
        }:
            raise AssertionError("Unexpected shadow_entries schema")
        conn.execute("UPDATE shadow_entries SET payload_json = '{}' WHERE seq = 1")
        conn.commit()
    with pytest.raises(pa.PlatformAdapterError) as exc_info:
        ledger.verify_chain()
    assert exc_info.value.code == "E_LEDGER_TAMPER"


@pytest.mark.parametrize(
    "target_path",
    [
        ".factory/shadow_ledger.sqlite3",
        ".factory/shadow_ledger.sqlite3-wal",
        ".factory/shadow_ledger.sqlite3-shm",
        ".factory/ontology.sqlite3",
        ".factory/continuity.sqlite3",
        r".factory\shadow_ledger.sqlite3",
    ],
)
def test_governor_denies_agent_writes_to_factory_sqlite_files(
    tmp_path: Path, target_path: str
) -> None:
    db_path = _seed_governor_repo(tmp_path)
    with _read_ontology(db_path) as conn:
        session = pa.GovernorSession(conn, role_id="agent_worker")
        result = session.evaluate_turn(
            state_digest="deadbeef",
            changed_paths=[target_path],
            tool_name="edit_file",
        )
    assert result["decision"] == "DENY"
    assert "REVERT_DENIED_PATH" in {d["action"] for d in result["unblock_plan"]}


def test_governor_rejects_traversal_to_factory_sqlite(tmp_path: Path) -> None:
    db_path = _seed_governor_repo(tmp_path)
    with _read_ontology(db_path) as conn:
        session = pa.GovernorSession(conn, role_id="agent_worker")
        with pytest.raises(pa.PlatformAdapterError):
            session.evaluate_turn(
                state_digest="deadbeef",
                changed_paths=["subdir/../.factory/shadow_ledger.sqlite3"],
                tool_name="edit_file",
            )


def test_metric_bounds_catches_negative_unaryop_and_exact_edges(tmp_path: Path) -> None:
    db_path = _seed_governor_repo(tmp_path)
    with _read_ontology(db_path) as conn:
        neg_hits = pa.check_metric_bounds(
            conn,
            {
                "bad_cfg.py": "backoff_cap_s = -5\ndef f():\n    backoff_cap_s = -0.01\n    return backoff_cap_s\n"
            },
        )
        ok_hits = pa.check_metric_bounds(
            conn,
            {"edge_ok.py": "backoff_cap_s = 0.0\nclass C:\n    backoff_cap_s = 70.0\n"},
        )
        over_hits = pa.check_metric_bounds(
            conn, {"over_cfg.py": "backoff_cap_s = 70.01\n"}
        )
    assert len(neg_hits) == 1 and neg_hits[0]["value"] == pytest.approx(-5.0)
    assert ok_hits == []
    assert len(over_hits) == 1 and over_hits[0]["value"] == pytest.approx(70.01)


def test_governor_warm_evaluate_turn_p95_under_50ms_on_500_modules(
    tmp_path: Path,
) -> None:
    db_path = _seed_governor_repo(tmp_path)
    rev_deps: dict[str, list[str]] = {}
    for i in range(1, 500):
        if i % 10 != 0:
            rev_deps.setdefault(f"pkg/mod_{i - 1:03d}.py", []).append(
                f"pkg/mod_{i:03d}.py"
            )
    src = {"pkg/mod_255.py": "import pkg.mod_254\nbackoff_cap_s = 30.0\n"}

    with _read_ontology(db_path) as conn:
        session = pa.GovernorSession(conn, role_id="agent_worker")
        for k in range(3):
            session.loop_guard.reset()
            session.evaluate_turn(
                state_digest=f"warm_{k}",
                changed_paths=["pkg/mod_255.py"],
                changed_sources=src,
                reverse_deps=rev_deps,
            )
        samples_ms: list[float] = []
        for k in range(20):
            session.loop_guard.reset()
            t0 = time.perf_counter()
            verdict = session.evaluate_turn(
                state_digest=f"bench_{k}",
                changed_paths=["pkg/mod_255.py"],
                changed_sources=src,
                reverse_deps=rev_deps,
            )
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
            assert verdict["decision"] == "ALLOW"
    samples_ms.sort()
    p95_ms = samples_ms[int(0.95 * len(samples_ms)) - 1]
    assert p95_ms < 50.0, f"Warm p95 latency {p95_ms:.2f} ms exceeded 50 ms budget"


def test_run_governor_shadow_hook_rejects_corrupt_session_without_erasing_it(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("CF_GOVERNOR_DISABLE", raising=False)
    path = pa._session_state_path(tmp_path, "damaged")
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(pa.PlatformAdapterError) as error:
        pa.run_governor_shadow_hook(
            repo_root=tmp_path,
            phase="stop_gate",
            event={"session_id": "damaged"},
            record_certificate=True,
        )
    assert error.value.code == "E_GOVERNOR_STATE"
    assert path.read_text(encoding="utf-8") == "[]"
    assert not (tmp_path / ".factory" / "shadow_ledger.sqlite3").exists()


def test_governor_ledger_rejects_schema_drift_before_read(tmp_path):
    ledger = pa.ShadowLedger(tmp_path / "audit.sqlite3")
    conn = sqlite3.connect(ledger.db_path)
    try:
        if not {"seq", "payload_json"} <= {
            row[1] for row in conn.execute("PRAGMA table_info(shadow_entries)")
        }:
            raise AssertionError("Unexpected shadow_entries schema")
        conn.execute("ALTER TABLE shadow_entries ADD COLUMN unbound TEXT")
    finally:
        conn.close()
    with pytest.raises(pa.PlatformAdapterError) as error:
        ledger.verify_chain()
    assert error.value.code == "E_LEDGER_SCHEMA"


def test_export_state_restore_state_preserve_halt_and_reject_invalid_counts():
    guard = pa.LoopGuardState(max_loop_turns=5, max_repeat_failures=2)
    guard.observe_turn("one", failure_digest="failure")
    guard.observe_turn("two", failure_digest="failure")
    saved = guard.export_state()
    clone = pa.LoopGuardState(max_loop_turns=5, max_repeat_failures=2)
    clone.restore_state(saved)
    assert clone.export_state() == saved
    assert saved["halted_reason"] == "REPEAT_FAILURE"
    clone.restore_state({**saved, "turns": True, "halts_triggered": -1})
    assert clone.export_state() == saved
