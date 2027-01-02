import ast
import json

import pytest

from factoryline import cli_parser_surfaces as trust
from factoryline import runtime_audit_stateful as audit


def _policy(directory, tier):
    folder = directory / ".factory"
    folder.mkdir(parents=True)
    (folder / "tiers.json").write_text(json.dumps({"tier": tier}), encoding="utf-8")


def test_tier_nearest_and_highest(tmp_path):
    _policy(tmp_path, "lite")
    _policy(tmp_path / "src", "base")
    _policy(tmp_path / "auth", "apex")
    assert trust.resolve_tier(tmp_path, ["README.md"])["tier"] == "lite"
    assert trust.resolve_tier(tmp_path, ["src/app.py"])["tier"] == "base"
    paths = ["auth/login.py", "README.md"]
    for selected in (paths, paths[::-1]):
        assert trust.resolve_tier(tmp_path, selected)["tier"] == "apex"


@pytest.mark.parametrize("strict", [False, True])
def test_tier_monotonic_cli(tmp_path, strict):
    _policy(tmp_path, "apex")
    result = trust.resolve_tier(tmp_path, ["app.py"], requested="lite", strict=strict)
    assert result["tier"] == "apex"
    assert result["blocked"] is strict
    assert result["notice"]
    _policy(tmp_path / "src", "base")
    raised = trust.resolve_tier(tmp_path, ["src/app.py"], requested="apex")
    assert raised["tier"] == "apex"
    assert not raised["blocked"]


@pytest.mark.parametrize(
    "path",
    [
        "auth/login.py",
        "src/crypto/codec.py",
        "billing/plan.py",
        "src/payments/card.py",
        ".github/workflows/test.yml",
        "factoryline/enterprise_receipts.py",
    ],
)
def test_tier_auto_sensitive_paths(tmp_path, path):
    _policy(tmp_path, "auto")
    assert trust.resolve_tier(tmp_path, [path])["tier"] == "apex"


def test_tier_auto_size_and_release(tmp_path):
    paths = [f"src/file_{i}.py" for i in range(31)]
    assert trust.resolve_tier(tmp_path, paths[:30])["tier"] == "base"
    _policy(tmp_path, "auto")
    assert trust.resolve_tier(tmp_path, paths[:30])["tier"] == "base"
    assert trust.resolve_tier(tmp_path, paths)["tier"] == "apex"
    assert trust.resolve_tier(tmp_path, paths[:1], ref="release/1.0")["tier"] == "apex"


def _triage(**changes):
    options = dict(
        language="Python",
        files_audited=3,
        files_total=3,
        lane_statuses={"sql_injection": "complete"},
        blocking_findings=0,
    )
    return audit.summarize_scan_coverage(**(options | changes))


@pytest.mark.parametrize("strict, exit_code", [(False, 4), (True, 2)])
def test_triage_partial_sql_and_database(strict, exit_code):
    for changes in (
        {"lane_statuses": {"sql_injection": "partial static checks"}},
        {"database_context": "INCOMPLETE"},
    ):
        result = _triage(strict=strict, **changes)
        assert result.files_line == "Python files visited: 3/3"
        assert result.semantic_status == "partial"
        assert result.readiness_tier == "PARTIAL_COVERAGE_HUMAN_REVIEW"
        assert result.exit_code == exit_code
    blocked = _triage(blocking_findings=1, database_context="INCOMPLETE")
    assert blocked.readiness_tier == "BLOCKED"
    assert blocked.exit_code == 2


@pytest.mark.parametrize(
    "tier, count, expected",
    [
        ("lite", 0, "VERIFIED_LOW_RISK"),
        ("base", 5, "VERIFIED_LOW_RISK"),
        ("base", 6, "VERIFIED_REVIEW_RECOMMENDED"),
        ("apex", 0, "VERIFIED_REVIEW_RECOMMENDED"),
    ],
)
def test_triage_impact_boundary(tier, count, expected):
    callers = tuple(("api.py", i) for i in range(1, count + 1))
    result = _triage(tier=tier, callers=callers)
    assert result.exit_code == 0
    assert result.readiness_tier == expected
    assert result.caller_impact_count == count
    for _, line in callers[:5]:
        assert f"api.py:{line}" in result.blast_radius
    assert "api.py:6" not in result.blast_radius


def test_triage_direct_callers_only():
    files = {
        "billing.py": "def charge(): pass",
        "api.py": ast.parse("from billing import charge as pay\ndef run(): pay()"),
        "worker.py": "import billing as b\nb.charge()",
        "other.py": "def charge(): pass\ncharge()",
        "outer.py": "from api import run\nrun()",
    }
    expected = (("api.py", 2), ("worker.py", 2))
    assert trust.caller_sites(files, {("billing.py", "charge")}) == expected


def _finding(rule, line=10, severity="ADVISORY"):
    return dict(rule_id=rule, path="app.py", line=line, severity=severity)


def test_ledger_commits_and_branch_isolation(tmp_path):
    rows = [_finding("fixed"), _finding("ignored", 20)]
    rows[0]["end_line"] = 12
    trust.update_ledger(tmp_path, "main", "a" * 40, rows, {})
    trust.update_ledger(tmp_path, "other", "b" * 40, [], {"app.py": [(10, 20)]})
    ranges = {"app.py": [(12, 12)]}
    result = trust.update_ledger(tmp_path, "main", "c" * 40, [], ranges)
    assert result["fixed"] == dict(seen=1, fixed=1, ignored=0, action_rate=1.0)
    assert result["ignored"] == dict(seen=1, fixed=0, ignored=1, action_rate=0.0)
    assert trust.update_ledger(tmp_path, "main", "c" * 40, [], ranges) == result


def test_ledger_incomplete_and_suppression(tmp_path):
    row = _finding("advice")
    trust.update_ledger(tmp_path, "main", "a" * 40, [row], {})
    ranges = {"app.py": [(10, 10)]}
    trust.update_ledger(tmp_path, "main", "b" * 40, [], ranges, complete=False)
    result = trust.update_ledger(
        tmp_path, "main", "c" * 40, [], ranges, suppressed=("advice",)
    )
    assert result["advice"] == dict(seen=1, fixed=0, ignored=1, action_rate=0.0)


def test_ledger_repeated_atomic_updates(tmp_path):
    row = _finding("advice")
    for index in range(1, 21):
        commit = f"{index:040x}"
        result = trust.update_ledger(tmp_path, "main", commit, [row], {})
        assert result["advice"]["seen"] == index
        assert trust.update_ledger(tmp_path, "main", commit, [row], {}) == result


@pytest.mark.parametrize(
    "seen, fixed, hidden", [(9, 0, False), (10, 1, True), (10, 2, False)]
)
def test_ledger_advisory_boundary(seen, fixed, hidden):
    row = _finding("advice")
    counters = dict(
        seen=seen, fixed=fixed, ignored=seen - fixed, action_rate=fixed / seen
    )
    visible, summary = trust.advisory_display([row], {"advice": counters})
    assert visible == ([] if hidden else [row])
    if hidden:
        assert summary == "1 advisory notices suppressed by local ledger"


@pytest.mark.parametrize(
    "rule, severity",
    [
        ("SQLI_DYNAMIC_EXECUTE", "HIGH"),
        ("SECURITY", "MEDIUM"),
        ("CREDENTIAL_LITERAL", "ADVISORY"),
        ("FIRST_PROOF_MUTATION", "ADVISORY"),
        ("RECEIPT_INTEGRITY", "ADVISORY"),
        ("ARCHITECTURE_GUARD", "ADVISORY"),
    ],
)
def test_ledger_locked_rules(rule, severity):
    row = _finding(rule, severity=severity)
    counters = {rule: dict(seen=20, fixed=0, ignored=20, action_rate=0.0)}
    visible, _ = trust.advisory_display([row], counters)
    assert visible == [row]


def test_ledger_precision_report(tmp_path, capsys):
    from factoryline.cli import main

    row = _finding("advice")
    row["snippet"] = "private_source_marker"
    row["message"] = "private_message_marker"
    trust.update_ledger(tmp_path, "main", "a" * 40, [row], {})
    trust.update_ledger(tmp_path, "main", "b" * 40, [], {"app.py": [(10, 10)]})
    assert main(["audit", "precision-report", "--root", str(tmp_path), "--json"]) == 0
    output = capsys.readouterr().out
    assert "private_source_marker" not in output
    assert "private_message_marker" not in output
    assert "app.py" not in output
    report = json.loads(output)
    assert report == trust.precision_report(tmp_path)
    for counts in (report["aggregate"], report["rules"]["advice"]):
        assert counts["seen"] == counts["fixed"] == 1
        assert counts["ignored"] == 0
        assert counts["action_rate"] == 1.0


def test_repeated_line_motion_never_inflates_seen(tmp_path):
    for line in range(1, 12):
        result = trust.update_ledger(
            tmp_path, "main", "a" * 40, [_finding("advice", line)], {}
        )
    assert result["advice"]["seen"] == 1


def test_ledger_unrecognized_protected_lane_remains_visible():
    rows = [_finding("layer-boundary"), dict(_finding("other"), lane="first_proof")]
    counters = {r["rule_id"]: dict(seen=20, fixed=0, ignored=20) for r in rows}
    assert trust.advisory_display(rows, counters) == (rows, "")


def _staged_project(tmp_path):
    import subprocess

    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    module = tmp_path / "logic.py"
    module.write_text("def first(): return 1\ndef second(): return 2\n")
    (tmp_path / "client.py").write_text(
        "from logic import first, second\nfirst(); first()\nsecond()\n"
    )
    git("add", "client.py", "logic.py")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--no-gpg-sign",
        "-qm",
        "base",
    )
    module.write_text("def first(): return 3\ndef second(): return 2\n")
    git("add", "logic.py")


def test_diff_scoped_impact(tmp_path):
    _staged_project(tmp_path)
    sites, limited = trust.staged_impact(trust._git_reader(tmp_path), ["logic.py"])
    assert not limited
    assert sites == (("client.py", 2), ("client.py", 2))


def test_real_cli_tier_and_intact_receipt(tmp_path, capsys):
    from factoryline.cli import main
    from factoryline.repo_coordination import _check_digest

    _staged_project(tmp_path)
    args = [
        "check",
        "--staged",
        "--root",
        str(tmp_path),
        "--tier",
        "lite",
        "--json",
        "--budget",
        "45",
    ]
    code = main(args)
    captured = capsys.readouterr()
    assert code == 0, captured
    packet = json.loads(captured.out)
    assert packet["triage"]["tier"] == "base"
    assert packet["triage"]["caller_impact_count"] == 2
    assert "below required base" in captured.err
    _check_digest(packet["receipt"], "receipt_sha256")
    assert main([*args, "--strict"]) == 2
    assert "below required base" in capsys.readouterr().err


@pytest.mark.parametrize("strict,code", [(True, 2), (False, 4)])
def test_semantic_only_block_in_cli_projection(strict, code):
    scan = dict(
        lane="scan",
        complete=True,
        audited=3,
        static_findings=0,
        state="BLOCK",
        semantic_coverage={"status": "partial", "partial_lanes": ["sql"]},
    )
    report = dict(
        snapshot={"paths": ["a.py", "b.py", "c.py"]}, verdict="BLOCK", lanes=[scan]
    )
    result = trust._assess(report, scan, "base", strict, ((), False))
    assert result.exit_code == code
    assert result.readiness_tier == "PARTIAL_COVERAGE_HUMAN_REVIEW"
    scan["static_findings"] = 1
    assert trust._assess(report, scan, "base", strict, ((), False)).exit_code == 2


def _branch_policy(tmp_path, rule, *, path=".factory/tiers.json"):
    import subprocess

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path).decode().strip()

    git("init", "-qb", "main")
    policy = tmp_path / path
    policy.parent.mkdir(parents=True)
    policy.write_text(json.dumps(rule))
    git("add", "-f", path)
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--no-gpg-sign",
        "-qm",
        "base",
    )
    git("checkout", "-qb", "feature")
    return git, policy


@pytest.mark.parametrize(
    "before,after,reason",
    [
        ({"tier": "apex"}, {"tier": "lite"}, "tier_downgrade"),
        ({"tier": "base"}, None, "policy_deleted"),
        ({"tier": "base"}, {"ignore_paths": ["*.py"]}, "ignore_expanded"),
        ({"required_lanes": ["scan"]}, {"tier": "base"}, "rule_disabled"),
        ({"strict_ai_provenance": True}, {"tier": "base"}, "rule_disabled"),
        (
            {"tier": "base"},
            {"auto_approve": {"enabled": True}},
            "auto_approve_loosened",
        ),
        (
            {"auto_approve": {"max_files": 2}},
            {"auto_approve": {"max_files": 4}},
            "auto_approve_loosened",
        ),
        (
            {"auto_approve": {"exclude_paths": ["auth"]}},
            {"tier": "base"},
            "auto_approve_loosened",
        ),
        ({"tier": "base"}, {"schema_version": "99"}, "POLICY_PARSE_ERROR"),
    ],
)
def test_pin_rejects_weakening(tmp_path, before, after, reason):
    git, policy = _branch_policy(tmp_path, before)
    if after is None:
        policy.unlink()
    else:
        policy.write_text(json.dumps(after))
    git("add", "-A")
    pin = trust.pin_policies(tmp_path, "main", strict=True)
    [finding] = pin["findings"]
    assert finding["weakening_kind"] == reason
    assert finding["severity"] == "HIGH"
    assert pin["merge_base_sha"] == git("rev-parse", "main")
    assert pin["effective"][".factory/tiers.json"]["tier"] == before.get("tier", "base")
    counters = {finding["rule_id"]: dict(seen=20, fixed=0, ignored=20)}
    assert trust.advisory_display([finding], counters) == ([finding], "")


def test_policy_pin_read_from_git_even_on_branch_change(tmp_path, capsys):
    from factoryline.cli import main

    path = "auth/.factory/tiers.json"
    git, policy = _branch_policy(tmp_path, {"tier": "apex"}, path=path)
    policy.write_text('{"tier":"lite"}')
    git("add", "-f", path)
    approval = git("rev-parse", "HEAD")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--no-gpg-sign",
        "-qm",
        "proposed",
    )
    pin = trust.pin_policies(tmp_path, "main", approved_sha=approval)
    assert not pin["approval_current"]
    assert pin["effective"][path]["tier"] == "apex"
    assert pin["findings"][0]["rule_id"] == "POLICY_SELF_WEAKENING"
    assert (
        main(
            [
                "check",
                "--staged",
                "--base-ref",
                "main",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 2
    )
    assert "POLICY_SELF_WEAKENING" in capsys.readouterr().out


def test_policy_tightening_and_orphan(tmp_path):
    git, policy = _branch_policy(tmp_path, {"tier": "base", "ignore_paths": ["docs"]})
    policy.write_text('{"tier":"apex","required_lanes":["scan"]}')
    git("add", "-f", ".factory/tiers.json")
    pin = trust.pin_policies(tmp_path, "main")
    assert not pin["findings"]
    rule = pin["effective"][".factory/tiers.json"]
    assert rule["required_lanes"] == ["scan"]
    assert rule["tier"] == "apex" and not rule["ignore_paths"]
    assert trust.pin_policies(tmp_path, "absent")["policy_pin_status"] == "no_base_ref"
    with pytest.raises(ValueError, match="no_base_ref"):
        trust.pin_policies(tmp_path, "absent", strict=True)


def test_reject_index_symlink_and_corrupt_policy(tmp_path):
    git, policy = _branch_policy(tmp_path, {"tier": "base"})
    policy.write_text("{")
    git("add", "-f", ".factory/tiers.json")
    pin = trust.pin_policies(tmp_path, "main")
    assert pin["findings"][0]["rule_id"] == "POLICY_PARSE_ERROR"
    blob = git("hash-object", "-w", str(policy))
    git("update-index", "--cacheinfo", f"120000,{blob},.factory/tiers.json")
    pin = trust.pin_policies(tmp_path, "main")
    assert pin["findings"][0]["rule_id"] == "POLICY_SYMLINK_REJECTED"


def test_index_change_during_impact_is_partial(tmp_path, monkeypatch):
    _staged_project(tmp_path)
    index = trust._impact_index
    loaded = []

    def changed(git):
        rows = index(git)
        if loaded:
            rows["other.py"] = "0" * 40
        loaded.append(True)
        return rows

    monkeypatch.setattr(trust, "_impact_index", changed)
    assert trust.staged_impact(trust._git_reader(tmp_path, 10), ["logic.py"]) == (
        (),
        True,
    )
    assert len(loaded) == 2


def test_impact_on_committed_change_with_alias(tmp_path):
    import subprocess

    _staged_project(tmp_path)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--no-gpg-sign",
            "-qm",
            "modify",
        ],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    got = trust.staged_impact(trust._git_reader(tmp_path, 10), ["logic.py"], "HEAD~1")
    assert got == ((("client.py", 2), ("client.py", 2)), False)
    assert trust.caller_sites(
        {"client.py": "from pkg import logic as mod\nmod.first()\n"},
        {("pkg/logic.py", "first")},
    ) == (("client.py", 2),)


def test_plain_cli_keeps_receipt_and_explicit_auto_adds_triage(tmp_path, capsys):
    from factoryline.cli import main
    from factoryline.repo_coordination import _check_digest

    _staged_project(tmp_path)
    args = ["check", "--staged", "--root", str(tmp_path), "--json", "--budget", "45"]
    assert main(args) == 0
    plain = json.loads(capsys.readouterr().out)
    assert plain["schema"] == "factory.check.v1"
    _check_digest(plain, "receipt_sha256")
    assert main([*args, "--tier", "auto"]) == 0
    packet = json.loads(capsys.readouterr().out)
    assert packet["triage"]["tier"] == "base"
    _check_digest(packet["receipt"], "receipt_sha256")


def test_plain_cli_does_not_skip_deleted_base_policy(tmp_path, capsys):
    from factoryline.cli import main

    git, policy = _branch_policy(tmp_path, {"tier": "apex"})
    git("rm", "-q", policy.relative_to(tmp_path).as_posix())
    args = ["check", "--root", str(tmp_path), "--staged", "--json"]
    assert main(args) == 2
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["verdict"] == "BLOCK"
    assert any("POLICY_SELF_WEAKENING" in action for action in receipt["actions"])


def test_rule_action_respects_range_and_suppression():
    prior = ("advice", "app.py", 10, 12)
    touched = {"app.py": [(12, 14)]}
    assert audit.rule_action(prior, [], touched, True, set()) == "fixed"
    assert audit.rule_action(prior, [prior], touched, True, set()) is None
    assert audit.rule_action(prior, [], touched, True, {"advice"}) == "ignored"
    assert audit.rule_action(prior, [], {}, False, set()) is None
