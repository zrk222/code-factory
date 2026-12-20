from __future__ import annotations
import json
from pathlib import Path
import subprocess
import pytest
from factoryline.change_review import (
    ChangeReviewError,
    MAX_CHANGED_PATHS,
    RepositoryScopeError,
    _resolve_changed_paths,
    _matches_scope_segment,
    check_repository_scope,
    review_change,
    write_review_artifacts,
)
from factoryline.attribution import requirement_coverage
from factoryline.proof import git_changed_paths
from factoryline.cli import main
from factoryline.proof_reuse import record_proof
import hashlib
import runpy
from factoryline.cdte import SCAN_SCHEMA, load_scans
from factoryline.habituation import load_resamples
from factoryline.cli_foundations import cli_command, emit_version
from factoryline.codex_metadata import write_metadata_audit
from factoryline.combine import combine_projection
from factoryline.control_api import ControlPlaneAPI, create_app
from factoryline.full_stack_ux_harness import (
    FullStackUXHarnessError,
    quality_harness_template,
    write_quality_harness_template,
)
from factoryline.mcp_mrt import evaluate_release_gate
from factoryline.migration import RepositoryHistoryError, git_lines
from factoryline.app_builder import OUTPUT_MAP_MARKER, write_output_map
from factoryline.proof import execute_replay, load_trace
from factoryline.signed_receipts import SignedReceiptError, ci_receipt_main
from factoryline.deep_audit import cancel_deep_run, deep_run_status, scan_deep_audit
from factoryline.runtime_audit_common import RuntimeAuditError
from factoryline.studio import (
    StudioRequestError,
    authorize_graph_ops_from_studio,
    run_graph_ops_reality_check_from_studio,
)


def test_pre_pr_scheduler_declares_each_top_level_function_once():
    import ast
    import factoryline.incremental_scheduler as scheduler

    tree = ast.parse(Path(scheduler.__file__).read_bytes())
    names = [node.name for node in tree.body if isinstance(node, ast.FunctionDef)]
    assert len(names) == len(set(names)), "duplicate scheduler function definitions"


def _pre_pr_fixture(root, monkeypatch):
    import sys
    import factoryline.incremental_scheduler as review
    import factoryline.verification as verification

    _scope_git(root, "init")
    (root / ".gitignore").write_text(".factory/\n")
    (root / "app.py").write_text("VALUE = 1\n")
    (root / "check.py").write_text("from app import VALUE\nassert VALUE == 2\n")
    _scope_commit(root, "base")
    head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True
    ).strip()
    (root / "app.py").write_text("VALUE = 2\n")
    check = {
        "id": "unit",
        "paths": ["app.py", "check.py"],
        "argv": [sys.executable, "-B", "check.py"],
        "expected_exit": 0,
        "timeout_seconds": 10,
        "max_output_bytes": 4096,
    }
    manifest = {
        "schema": "factory.pre-pr.v1",
        "feature": "demo",
        "base": head,
        "head_sha": head,
        "schedule": {
            "schema": "factory.incremental-plan.v1",
            "plan_id": "demo",
            "assurance_level": "supervised_local",
            "changed_paths": ["app.py"],
            "dependency_closure": {"unit": ["app.py", "check.py"]},
            "gates": [
                {"id": "unit", "depends_on": [], "side_effects": False, "proof": None}
            ],
        },
        "live": {
            "schema": "factory.live-feedback.v1",
            "live_id": "demo",
            "contract_sha256": "a" * 64,
            "changed_paths": ["app.py"],
            "checks": [check],
        },
        "oracle": {
            "contract": ".factory/contract.json",
            "challenge": ".factory/challenge.json",
            "result": ".factory/result.json",
        },
    }
    monkeypatch.setattr(review, "_pre_pr_oracle", lambda *args: {"ok": True})

    def verified(root, feature, *, strict_release):
        assert strict_release is True
        return {
            "shippable": True,
            "release_contract": {"oracle_contract_sha256": "a" * 64},
        }

    monkeypatch.setattr(verification, "verify_feature", verified)
    return manifest


@pytest.mark.parametrize("execute,expected", [(False, "BLOCKED"), (True, "PASS")])
def test_pre_pr_runs_real_replay_only_when_requested(
    tmp_path, monkeypatch, execute, expected
):
    from factoryline.incremental_scheduler import run_pre_pr

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    result = run_pre_pr(tmp_path, manifest, execute=execute)
    assert result["state"] == expected
    row = result["checks"][0]
    assert row["state"] == ("PASS" if execute else "READY")
    assert row["live_receipt"]["mode"] == ("execute" if execute else "plan")
    assert result["source_stable"] is True
    assert result["release_approval"] is False
    assert result["authority"] == "none"
    assert (tmp_path / "app.py").read_text() == "VALUE = 2\n"


@pytest.mark.parametrize("mutation", ["scope", "head", "missing", "duplicate"])
def test_pre_pr_rejects_mismatched_contract_before_execution(
    tmp_path, monkeypatch, mutation
):
    from factoryline.incremental_scheduler import run_pre_pr
    import factoryline.live_feedback as live

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    if mutation == "scope":
        manifest["schedule"]["changed_paths"] = ["check.py"]
    elif mutation == "head":
        manifest["head_sha"] = "0" * 40
    elif mutation == "missing":
        manifest["live"]["checks"][0]["id"] = "other"
    else:
        manifest["live"]["checks"].append(dict(manifest["live"]["checks"][0]))
    monkeypatch.setattr(
        live, "run_live_feedback", lambda *a, **k: pytest.fail("unexpected execution")
    )
    with pytest.raises(ValueError):
        run_pre_pr(tmp_path, manifest, execute=True)


def test_pre_pr_failed_dependency_blocks_successor(tmp_path, monkeypatch):
    from factoryline.incremental_scheduler import run_pre_pr

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    manifest["live"]["checks"][0]["expected_exit"] = 1
    second = {**manifest["live"]["checks"][0], "id": "dependent", "expected_exit": 0}
    manifest["live"]["checks"].append(second)
    manifest["schedule"]["gates"].append(
        {
            "id": "dependent",
            "depends_on": ["unit"],
            "side_effects": False,
            "proof": None,
        }
    )
    manifest["schedule"]["dependency_closure"]["dependent"] = ["app.py"]
    result = run_pre_pr(tmp_path, manifest, execute=True)
    assert result["state"] == "BLOCKED"
    assert [row["state"] for row in result["checks"]] == ["FAIL", "BLOCKED"]
    assert result["checks"][1]["reason"] == "DEPENDENCY_FAILED"


def _add_pre_pr_gate(manifest, name, *, dependencies=()):
    second = {**manifest["live"]["checks"][0], "id": name}
    manifest["live"]["checks"].append(second)
    manifest["schedule"]["gates"].append(
        {
            "id": name,
            "depends_on": list(dependencies),
            "side_effects": False,
            "proof": None,
        }
    )
    manifest["schedule"]["dependency_closure"][name] = ["app.py", "check.py"]


def _pre_pr_test_budget(*gate_names, cpu_slots=2, memory_mib=96):
    return {
        "cpu_slots": cpu_slots,
        "memory_mib": memory_mib,
        "gates": {
            name: {"nonmutating": True, "cpu_slots": 1, "memory_mib": 48}
            for name in gate_names
        },
    }


def test_pre_pr_resource_waves_run_independent_replays_before_dependents(
    tmp_path, monkeypatch, record_property
):
    from threading import Barrier, Lock
    import factoryline.live_feedback as live
    from factoryline.incremental_scheduler import run_pre_pr

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    independent = ("unit", "unit-sibling")
    dependent = "unit-successor"
    _add_pre_pr_gate(manifest, independent[1])
    _add_pre_pr_gate(manifest, dependent, dependencies=independent)
    serial = run_pre_pr(tmp_path, manifest, execute=True)
    original = live._run_check
    # This test requires two runnable tasks even on a throttled CI host.
    monkeypatch.setattr("factoryline.worker_budget._pressure", lambda: (8192, 0))
    monkeypatch.setattr(
        "factoryline.worker_budget._effective_cpu_count", lambda: (2, 2, False)
    )
    monkeypatch.setenv("FACTORY_WORKERS", "2")
    barrier = Barrier(2, timeout=10)
    lock = Lock()
    completed = set()
    authorized = set()

    def authorize(gate_id):
        with lock:
            authorized.add(gate_id)
        return True

    def observe(root, check, source_sha256, contract_sha256):
        gate_id = check["id"]
        with lock:
            assert gate_id in authorized
        if gate_id in independent:
            barrier.wait()
        else:
            with lock:
                assert completed == set(independent)
        result = original(root, check, source_sha256, contract_sha256)
        with lock:
            completed.add(gate_id)
        return result

    monkeypatch.setattr(live, "_run_check", observe)
    result = run_pre_pr(
        tmp_path,
        manifest,
        execute=True,
        execution_budget=_pre_pr_test_budget(*independent, dependent),
        before_dispatch=authorize,
    )
    serial_execution = serial["execution"]
    parallel = result["execution"]
    assert serial["state"] == result["state"] == "PASS"
    assert serial_execution["mode"] == "serial"
    assert parallel["mode"] == "resource_admitted"
    assert serial_execution["completed_checks"] == parallel["completed_checks"] == 3
    assert serial_execution["runs_attempted"] == parallel["runs_attempted"] == 3
    assert serial_execution["verified_reuse"] == parallel["verified_reuse"] == 0
    assert serial_execution["wall_ns"] > 0 and parallel["wall_ns"] > 0
    record_property("serial_gate_wall_ns", serial_execution["wall_ns"])
    record_property("parallel_gate_wall_ns", parallel["wall_ns"])
    assert [wave["admitted_gates"] for wave in parallel["waves"]] == [
        list(independent),
        [dependent],
    ]
    assert parallel["peak_reserved_cpu_slots"] == 2
    assert parallel["peak_reserved_memory_mib"] == 96
    assert all(
        row["live_receipt"]["checks"][0]["receipt_sha256"] for row in result["checks"]
    )


@pytest.mark.parametrize("constraint", ["cpu", "memory", "undeclared", "mutating"])
def test_pre_pr_resource_limits_and_serial_barriers(tmp_path, monkeypatch, constraint):
    from factoryline.incremental_scheduler import run_pre_pr

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    siblings = ("unit", "unit-sibling", "unit-tail")
    for gate_id in siblings[1:]:
        _add_pre_pr_gate(manifest, gate_id)
    budget = _pre_pr_test_budget(*siblings)
    claims = budget["gates"]
    if constraint == "cpu":
        budget["cpu_slots"] = 1
    elif constraint == "memory":
        budget["memory_mib"] = 70
    elif constraint == "undeclared":
        del claims["unit-sibling"]
    else:
        claims["unit-sibling"]["nonmutating"] = False
    result = run_pre_pr(tmp_path, manifest, execute=True, execution_budget=budget)

    assert result["state"] == "PASS"
    waves = result["execution"]["waves"]
    assert [wave["admitted_gates"] for wave in waves] == [[name] for name in siblings]
    assert [wave["reserved_memory_mib"] for wave in waves] == [
        48,
        0 if constraint == "undeclared" else 48,
        48,
    ]


@pytest.mark.parametrize(
    "unsafe", ["unknown", "slot_limit", "memory", "mutating", "candidate"]
)
def test_pre_pr_resource_plan_rejects_unsafe_claims_before_execution(
    tmp_path, monkeypatch, unsafe
):
    import factoryline.incremental_scheduler as review

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    budget = _pre_pr_test_budget("unit")
    if unsafe == "unknown":
        budget["gates"]["not-in-plan"] = budget["gates"]["unit"]
    elif unsafe == "slot_limit":
        budget["cpu_slots"] = 9
    elif unsafe == "memory":
        budget["gates"]["unit"]["memory_mib"] = budget["memory_mib"] + 1
    elif unsafe == "mutating":
        manifest["schedule"]["gates"][0]["side_effects"] = True
    else:
        manifest["execution_budget"] = budget
    monkeypatch.setattr(
        review, "_pre_pr_gate", lambda *a: pytest.fail("ran unsafe gate")
    )
    with pytest.raises(ValueError, match="E_PRE_PR_BUDGET|execution_budget"):
        review.run_pre_pr(tmp_path, manifest, execute=True, execution_budget=budget)


def test_pre_pr_parallel_failure_blocks_dependent_without_losing_other_check(
    tmp_path, monkeypatch
):
    from factoryline.incremental_scheduler import run_pre_pr

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    _add_pre_pr_gate(manifest, "unit-sibling")
    _add_pre_pr_gate(manifest, "unit-successor", dependencies=("unit",))
    manifest["live"]["checks"][0]["expected_exit"] = 1
    result = run_pre_pr(
        tmp_path,
        manifest,
        execute=True,
        execution_budget=_pre_pr_test_budget("unit", "unit-sibling", "unit-successor"),
    )

    assert result["state"] == "BLOCKED"
    assert [row["state"] for row in result["checks"]] == ["FAIL", "PASS", "BLOCKED"]
    assert result["checks"][2]["reason"] == "DEPENDENCY_FAILED"
    assert result["execution"]["runs_attempted"] == 2


@pytest.mark.parametrize("stale", [False, True])
def test_pre_pr_parallel_dependency_rechecks_current_reused_proof(
    tmp_path, monkeypatch, stale
):
    import factoryline.incremental_scheduler as review
    from factoryline.change_review import _sha

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    _add_pre_pr_gate(manifest, "cached")
    schedule = manifest["schedule"]
    schedule["gates"][0]["depends_on"] = ["cached"]
    schedule["dependency_closure"]["cached"] = ["check.py"]
    check = manifest["live"]["checks"][1]
    check["paths"] = ["check.py"]
    check["argv"] = [check["argv"][0], "-B", "-c", "assert open('check.py').read()"]
    check["env"] = {}
    check["description"] = None
    output = tmp_path / ".factory" / "proof-result.txt"
    output.parent.mkdir()
    output.write_text("verified check result", encoding="utf-8")
    proof = {
        "name": "cached",
        "command": check["argv"],
        "environment": {},
        "inputs": ["check.py"],
        "outputs": [output.relative_to(tmp_path).as_posix()],
        "read_only": True,
        "safe_to_skip": False,
        "toolchain": {
            "pre_pr_check_sha256": _sha(
                {
                    "check": check,
                    "contract_sha256": manifest["live"]["contract_sha256"],
                    "assurance_level": schedule["assurance_level"],
                }
            )
        },
    }
    schedule["gates"][1]["proof"] = proof
    proof["toolchain"]["pre_pr_executable_sha256"] = review._pre_pr_executable_identity(
        check
    )
    saved = record_proof(tmp_path, proof, elapsed_ms=10)
    original = review._pre_pr_gate

    def invalidate_reused_proof(root, item, check, live, execute, source):
        result = original(root, item, check, live, execute, source)
        if stale and result["reason"] == "VERIFIED_REUSE":
            Path(saved["receipt"]).unlink()
        return result

    monkeypatch.setattr(review, "_pre_pr_gate", invalidate_reused_proof)
    result = review.run_pre_pr(
        tmp_path, manifest, execute=True, execution_budget=_pre_pr_test_budget("unit")
    )
    assert result["checks"][0]["reason"] == "VERIFIED_REUSE", result["checks"][0][
        "routing"
    ]
    assert result["state"] == ("BLOCKED" if stale else "PASS")
    assert result["execution"]["verified_reuse"] == (0 if stale else 1)
    if stale:
        assert result["checks"][1]["reason"] == "DEPENDENCY_PROOF_CHANGED"
        assert result["execution"]["runs_attempted"] == 0
    else:
        assert result["execution"]["runs_attempted"] == 1


@pytest.mark.parametrize(
    ("guard_result", "reason"),
    [
        (False, "DISPATCH_REVOKED"),
        (1, "DISPATCH_REVOKED"),
        (None, "DISPATCH_CHECK_FAILED"),
    ],
)
def test_pre_pr_trusted_dispatch_check_can_revoke_next_command(
    tmp_path, monkeypatch, guard_result, reason
):
    import factoryline.live_feedback as live
    from factoryline.incremental_scheduler import run_pre_pr

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    _add_pre_pr_gate(manifest, "unit-successor", dependencies=("unit",))
    original = live._run_check
    calls = []

    def authorize(gate_id):
        calls.append(gate_id)
        if gate_id == "unit":
            return True
        if guard_result is None:
            raise RuntimeError("dispatch dependency unavailable")
        return guard_result

    def run_unit_only(root, check, source_sha256, contract_sha256):
        assert check["id"] == "unit"
        return original(root, check, source_sha256, contract_sha256)

    monkeypatch.setattr(live, "_run_check", run_unit_only)
    result = run_pre_pr(tmp_path, manifest, execute=True, before_dispatch=authorize)
    assert calls == ["unit", "unit-successor"]
    assert [row["state"] for row in result["checks"]] == ["PASS", "BLOCKED"]
    assert result["checks"][1]["reason"] == reason
    assert result["execution"]["runs_attempted"] == 1
    assert result["state"] == "BLOCKED"


def test_pre_pr_parallel_source_drift_stops_successor(tmp_path, monkeypatch):
    from threading import Barrier
    import factoryline.live_feedback as live
    from factoryline.incremental_scheduler import run_pre_pr

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    independent = ("unit", "unit-sibling")
    _add_pre_pr_gate(manifest, independent[1])
    _add_pre_pr_gate(manifest, "unit-successor", dependencies=independent)
    original = live._run_check
    monkeypatch.setattr("factoryline.worker_budget._pressure", lambda: (8192, 0))
    monkeypatch.setattr(
        "factoryline.worker_budget._effective_cpu_count", lambda: (2, 2, False)
    )
    monkeypatch.setenv("FACTORY_WORKERS", "2")
    barrier = Barrier(2, timeout=10)

    def drift_after_wave(root, check, source_sha256, contract_sha256):
        assert check["id"] in independent
        result = original(root, check, source_sha256, contract_sha256)
        if barrier.wait() == 0:
            (tmp_path / "app.py").write_text("VALUE = 3\n")
        return result

    monkeypatch.setattr(live, "_run_check", drift_after_wave)
    result = run_pre_pr(
        tmp_path,
        manifest,
        execute=True,
        execution_budget=_pre_pr_test_budget(*independent, "unit-successor"),
    )

    assert result["state"] == "BLOCKED"
    assert result["source_stable"] is False
    assert result["checks"][2]["reason"] == "SOURCE_CHANGED"
    assert result["execution"]["runs_attempted"] == 2


def test_pre_pr_detects_source_drift_after_live_check(tmp_path, monkeypatch):
    from factoryline.incremental_scheduler import run_pre_pr
    import factoryline.live_feedback as live

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    original = live.run_live_feedback

    def drift(*args, **kwargs):
        receipt = original(*args, **kwargs)
        (tmp_path / "app.py").write_text("VALUE = 3\n")
        return receipt

    monkeypatch.setattr(live, "run_live_feedback", drift)
    result = run_pre_pr(tmp_path, manifest, execute=True)
    assert result["checks"][0]["state"] == "PASS"
    assert result["state"] == "BLOCKED"
    assert result["source_stable"] is False


def test_pre_pr_rejects_unrelated_feature_contract(tmp_path, monkeypatch):
    from factoryline.incremental_scheduler import run_pre_pr
    import factoryline.verification as verification

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(
        verification,
        "verify_feature",
        lambda *a, **k: {
            "shippable": True,
            "release_contract": {"oracle_contract_sha256": "b" * 64},
        },
    )
    assert run_pre_pr(tmp_path, manifest, execute=True)["state"] == "BLOCKED"


def test_pre_pr_cli_missing_oracle_does_not_execute(tmp_path, monkeypatch, capsys):
    import factoryline.incremental_scheduler as review

    verifier = review._pre_pr_oracle
    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(review, "_pre_pr_oracle", verifier)
    directory = tmp_path / ".factory"
    directory.mkdir()
    path = directory / "pre-pr.json"
    path.write_text(json.dumps(manifest))
    code = main(
        ["change", "pre-pr", str(path), "--root", str(tmp_path), "--execute", "--json"]
    )
    result = json.loads(capsys.readouterr().out)
    assert code == 2
    assert result["state"] == "BLOCKED"
    assert result["release_approval"] is False


@pytest.mark.parametrize(
    "path",
    [
        "ConfidentialProductServer.ts",
        "confidentialproductserver.ts",
        "CONFIDENTIALPRODUCTserver.ts",
        "ExternalProductBackend.kt",
        "externalproductbackend.kt",
    ],
)
def test_scope_guard_blocks_compound_product_filenames(path: str) -> None:
    blocked = {
        "confidential-product",
        "confidentialproduct",
        "external-product",
        "externalproduct",
    }

    assert _matches_scope_segment(path, blocked) in blocked


def test_scope_guard_reserves_the_products_root_without_blocking_generic_docs() -> None:
    blocked = {"products", "confidential-product", "confidentialproduct"}

    assert _matches_scope_segment("products/new-product/main.ts", blocked) == "products"
    assert _matches_scope_segment("docs/products.md", blocked) is None


def test_current_scope_policy_keeps_external_product_names_reserved() -> None:
    policy = json.loads(
        (Path(__file__).parents[1] / ".factory/repository-scope.json").read_text(
            encoding="utf-8"
        )
    )
    blocked = set(policy["blocked_path_segments"])
    for path in (
        "products/new-service/main.ts",
        "src/ConfidentialProductServer.ts",
        "examples/external-memory-core/client.py",
        "examples/external-trust-core/client.py",
    ):
        assert _matches_scope_segment(path, blocked) in blocked


def _stale_proof_workspace(root: Path) -> None:
    (root / "input.txt").write_text("before", encoding="utf-8")
    (root / "output.txt").write_text("green", encoding="utf-8")
    record_proof(
        root,
        {
            "name": "unit",
            "command": ["python", "-m", "pytest"],
            "read_only": True,
            "inputs": ["input.txt"],
            "outputs": ["output.txt"],
        },
        elapsed_ms=50,
    )
    (root / "input.txt").write_text("after", encoding="utf-8")


def _files(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }


def test_requirement_coverage_is_not_applicable_to_plain_repositories(
    tmp_path: Path,
) -> None:
    coverage = requirement_coverage(tmp_path)

    assert coverage["ok"] is True
    assert coverage["applicable"] is False
    assert coverage["status"] == "not_applicable"
    assert coverage["uncovered"] == []
    assert coverage["attribution"]["rate"] is None


def test_app_starter_requirement_coverage_still_fails_closed_without_manifest(
    tmp_path: Path,
) -> None:
    (tmp_path / "app_blueprint.json").write_text("{}", encoding="utf-8")

    coverage = requirement_coverage(tmp_path)

    assert coverage["ok"] is False
    assert coverage["applicable"] is True
    assert coverage["status"] == "incomplete"
    assert coverage["uncovered"] == ["coverage:manifest"]


def test_change_review_preserves_exact_facts_without_default_writes(
    tmp_path: Path,
) -> None:
    _stale_proof_workspace(tmp_path)
    before = _files(tmp_path)

    review = review_change(tmp_path, changed=["input.txt"])

    assert review["schema"] == "factory.change_review.v1"
    assert review["input_source"] == "explicit"
    assert review["changed_paths"] == ["input.txt"]
    assert "DIFF_TO_PROOF_REVIEW_V1" in review["markers"]
    assert review["impact"]["rerun_proofs"]
    assert review["findings"][0]["kind"] == "stale_proof"
    assert review["next_action"]["action"] == "rerun_stale_proof"
    assert review["authority"] == {
        "execution": False,
        "approval": False,
        "publication": False,
        "deployment": False,
        "signing": False,
        "messaging": False,
        "credential": False,
        "connector": False,
    }
    assert "No command was executed." in review["review_markdown"]
    assert review["mermaid"].startswith("flowchart LR")
    assert review["repository_scope"]["state"] == "not_configured"
    assert not any("scope policy" in c for c in review["unproven_claims"])
    assert _files(tmp_path) == before
    assert (
        review_change(tmp_path, changed=["input.txt"])["review_sha256"]
        == review["review_sha256"]
    )


def test_change_review_blocks_and_says_so_when_the_scope_policy_is_unreadable(
    tmp_path: Path,
) -> None:
    _stale_proof_workspace(tmp_path)
    (tmp_path / ".factory").mkdir(exist_ok=True)
    (tmp_path / ".factory/repository-scope.json").write_text(
        "{not json", encoding="utf-8"
    )

    review = review_change(tmp_path, changed=["input.txt"])

    assert review["repository_scope"]["state"] == "unavailable"
    assert review["findings"][0]["kind"] == "repository_scope_unavailable"
    assert review["next_action"]["action"] == "repair_repository_scope_policy"
    assert (
        "Repository scope policy is configured but could not be verified."
        in review["unproven_claims"]
    )


def test_change_review_prioritizes_unmatched_paths_before_other_gaps(
    tmp_path: Path,
) -> None:
    review = review_change(tmp_path, changed=["app/service.py"])

    assert review["impact"]["unmatched_changed_paths"] == ["app/service.py"]
    assert review["findings"][0]["kind"] == "unmatched_changed_path"
    assert review["next_action"] == {
        "action": "bind_changed_path_to_proof",
        "reason": "This changed path has no explicit Graph Ops proof-input edge.",
        "path": "app/service.py",
    }
    assert "DIFF_TO_PROOF_UNMATCHED_PRIORITY" in review["markers"]
    assert "Unmatched: app/service.py" in review["mermaid"]


def test_change_review_preserves_hidden_workspace_paths_in_all_evidence(
    tmp_path: Path,
) -> None:
    path = ".github/workflows/proof-review.yml"

    review = review_change(tmp_path, changed=[path])

    assert review["changed_paths"] == [path]
    assert review["impact"]["changed_paths"] == [path]
    assert review["impact"]["unmatched_changed_paths"] == [path]
    assert review["findings"][0]["facts"]["path"] == path
    assert f"`{path}`" in review["unproven_claims"][0]
    assert f"Unmatched: {path}" in review["mermaid"]


def test_change_review_writes_only_explicit_local_artifacts(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    out_dir = tmp_path / "review-artifacts"
    workspace.mkdir()
    _stale_proof_workspace(workspace)
    before = _files(workspace)
    review = review_change(workspace, changed=["input.txt"])

    artifacts = write_review_artifacts(review, out_dir)

    assert artifacts["marker"] == "DIFF_TO_PROOF_ARTIFACTS_WRITTEN"
    assert all(Path(path).is_file() for path in artifacts["paths"].values())
    assert all(len(digest) == 64 for digest in artifacts["sha256"].values())
    assert _files(workspace) == before
    packet = json.loads(Path(artifacts["paths"]["json"]).read_text(encoding="utf-8"))
    assert packet["review_sha256"] == review["review_sha256"]
    assert "review_markdown" not in packet


@pytest.mark.parametrize(
    "changed",
    [
        ["../secret.txt"],
        ["C:/secret.txt"],
        [""],
        [f"path-{index}.py" for index in range(MAX_CHANGED_PATHS + 1)],
    ],
)
def test_change_review_rejects_unsafe_or_oversized_paths(
    tmp_path: Path, changed: list[str]
) -> None:
    with pytest.raises(ChangeReviewError) as exc:
        review_change(tmp_path, changed=changed)
    assert exc.value.code in {"CHANGED_PATH_INVALID", "CHANGED_PATH_LIMIT"}
    assert not list(tmp_path.rglob("change-review-*"))


def test_change_review_accepts_repository_wide_cleanup_path_count(
    tmp_path: Path,
) -> None:
    changed = [f"products/retired-product/path-{index}.txt" for index in range(322)]
    source, paths = _resolve_changed_paths(tmp_path, "base", changed)
    assert source == "explicit"
    assert paths == sorted(changed)


def test_change_review_cli_writes_opt_in_packet_and_keeps_machine_readability(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _stale_proof_workspace(tmp_path)
    out_dir = tmp_path.parent / "packet"

    assert (
        main(
            [
                "change",
                "review",
                "--root",
                str(tmp_path),
                "--changed",
                "input.txt",
                "--out-dir",
                str(out_dir),
                "--json",
            ]
        )
        == 0
    )

    review = json.loads(capsys.readouterr().out)
    assert review["artifacts"]["marker"] == "DIFF_TO_PROOF_ARTIFACTS_WRITTEN"
    assert Path(review["artifacts"]["paths"]["mermaid"]).is_file()


def test_change_review_cli_marks_rejected_paths_machine_readably(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        main(
            [
                "change",
                "review",
                "--root",
                str(tmp_path),
                "--changed",
                "../secret.txt",
                "--json",
            ]
        )
        == 2
    )

    error = json.loads(capsys.readouterr().err)
    assert error == {
        "schema": "factory.change_review.error.v1",
        "marker": "DIFF_TO_PROOF_PATH_REJECTED",
        "code": "CHANGED_PATH_INVALID",
        "message": "changed paths must be non-empty workspace-relative paths without parent traversal",
    }


def test_change_review_uses_git_paths_only_when_no_explicit_paths_are_supplied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "factoryline.change_review.git_changed_paths",
        lambda root, base: ["from-git.py"],
    )

    review = review_change(tmp_path, base="origin/main")

    assert review["input_source"] == "git"
    assert review["base"] == "origin/main"
    assert review["changed_paths"] == ["from-git.py"]


def test_git_changed_paths_includes_branch_index_worktree_and_untracked_paths(
    tmp_path: Path,
) -> None:
    def git(*arguments: str) -> None:
        subprocess.run(
            ["git", *arguments],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            text=True,
        )

    git("init")
    git("config", "user.email", "factoryline@example.test")
    git("config", "user.name", "FactoryLine Test")
    for path in ("tracked-staged.py", "tracked-unstaged.py"):
        (tmp_path / path).write_text("before\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "base")

    (tmp_path / "branch.py").write_text("branch\n", encoding="utf-8")
    git("add", "branch.py")
    git("commit", "-m", "branch")
    (tmp_path / "tracked-staged.py").write_text("after\n", encoding="utf-8")
    git("add", "tracked-staged.py")
    (tmp_path / "tracked-unstaged.py").write_text("after\n", encoding="utf-8")
    (tmp_path / "untracked.py").write_text("new\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("ignored.py\n", encoding="utf-8")
    (tmp_path / "ignored.py").write_text("ignored\n", encoding="utf-8")

    assert git_changed_paths(tmp_path, "HEAD~1") == [
        ".gitignore",
        "branch.py",
        "tracked-staged.py",
        "tracked-unstaged.py",
        "untracked.py",
    ]


def test_change_review_explicit_paths_bypass_git_collection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("explicit paths must not invoke Git collection")

    monkeypatch.setattr("factoryline.change_review.git_changed_paths", fail_if_called)

    review = review_change(tmp_path, changed=["src/only.py"])

    assert review["input_source"] == "explicit"
    assert review["changed_paths"] == ["src/only.py"]


SCOPE_POLICY = {
    "schema": "factory.repository_scope.v1",
    "allowed_top_level_directories": [
        ".factory",
        "adr",
        "docs",
        "evidence",
        "examples",
        "factoryline",
        "src",
    ],
    "blocked_path_segments": [
        "products",
        "external-product",
        "externalproduct",
        "confidential-product",
        "confidentialproduct",
        "external-memory-core",
        "external-trust-core",
        "external-data-core",
        "external-policy-core",
    ],
}


def _scope_git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


def _scope_commit(root: Path, message: str) -> None:
    _scope_git(root, "add", "--all")
    _scope_git(
        root,
        "-c",
        "user.email=factoryline@example.test",
        "-c",
        "user.name=FactoryLine Test",
        "commit",
        "-m",
        message,
    )


def _scope_repository(root: Path) -> None:
    _scope_git(root, "init")
    (root / ".factory").mkdir()
    (root / ".factory/repository-scope.json").write_text(
        json.dumps(SCOPE_POLICY), encoding="utf-8"
    )
    (root / ".factory/repository-scope-decisions.json").write_text(
        json.dumps({"schema": "factory.repository_scope_decision.v1", "decisions": []}),
        encoding="utf-8",
    )
    (root / "confidential-product").mkdir()
    (root / "confidential-product/old.ts").write_text("old product\n", encoding="utf-8")
    (root / "factoryline").mkdir()
    (root / "factoryline/module.py").write_text("before\n", encoding="utf-8")
    _scope_commit(root, "base")


def test_scope_guard_blocks_reserved_names_and_preserves_historical_receipts(
    tmp_path: Path,
) -> None:
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory/repository-scope.json").write_text(
        json.dumps(SCOPE_POLICY), encoding="utf-8"
    )

    review = check_repository_scope(
        tmp_path,
        changed_paths=[
            "src/ExternalProductBackend.kt",
            "src/ConfidentialProductServer.ts",
            "products/private_product/src/server.ts",
            "products/new-saas-app/src/main.ts",
            "examples/external-policy-core-client/index.ts",
            "adr/external-product-budget-enforcement-v1.md",
            "docs/ConfidentialProduct-readiness.md",
            "evidence/self-audit/obsolete-cross-scope-audit.json",
            "factoryline/graph_ops.py",
        ],
    )

    assert review["state"] == "blocked"
    assert review["marker"] == "REPOSITORY_SCOPE_BLOCKED"
    assert review["blocked_paths"] == [
        {
            "path": "adr/external-product-budget-enforcement-v1.md",
            "matched_segment": "external-product",
        },
        {
            "path": "docs/ConfidentialProduct-readiness.md",
            "matched_segment": "confidential-product",
        },
        {
            "path": "examples/external-policy-core-client/index.ts",
            "matched_segment": "external-policy-core",
        },
        {
            "path": "products/new-saas-app/src/main.ts",
            "matched_segment": "products",
        },
        {
            "path": "products/private_product/src/server.ts",
            "matched_segment": "products",
        },
        {
            "path": "src/ConfidentialProductServer.ts",
            "matched_segment": "confidential-product",
        },
        {
            "path": "src/ExternalProductBackend.kt",
            "matched_segment": "external-product",
        },
    ]
    assert review["next_action"]["action"] == "remove_or_rehome_unrelated_product_files"


def test_scope_guard_reads_trusted_base_policy_and_allows_cleanup_deletions(
    tmp_path: Path,
) -> None:
    _scope_repository(tmp_path)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    (tmp_path / "confidential-product/old.ts").unlink()
    (tmp_path / "factoryline/module.py").write_text("after\n", encoding="utf-8")
    (tmp_path / "products/external-product/src").mkdir(parents=True)
    (tmp_path / "products/external-product/src/server.ts").write_text(
        "separate product\n", encoding="utf-8"
    )
    (tmp_path / ".factory/repository-scope.json").write_text(
        json.dumps({**SCOPE_POLICY, "blocked_path_segments": []}), encoding="utf-8"
    )
    _scope_commit(tmp_path, "change scope")

    review = check_repository_scope(tmp_path, base=base, policy_ref=base)

    assert review["state"] == "blocked"
    assert review["policy_ref"] == base
    assert review["changed_paths"] == [
        ".factory/repository-scope.json",
        "factoryline/module.py",
        "products/external-product/src/server.ts",
    ]
    assert any(
        item["path"] == "products/external-product/src/server.ts"
        for item in review["blocked_paths"]
    )


def test_scope_guard_runs_trusted_base_code_against_a_fetched_candidate_ref(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _scope_repository(tmp_path)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    (tmp_path / "products/external-product/src").mkdir(parents=True)
    (tmp_path / "products/external-product/src/server.ts").write_text(
        "unrelated product\n", encoding="utf-8"
    )
    _scope_commit(tmp_path, "candidate adds unrelated product")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    _scope_git(tmp_path, "checkout", "--detach", base)

    result = main(
        [
            "change",
            "scope-check",
            "--root",
            str(tmp_path),
            "--base",
            base,
            "--head",
            head,
            "--policy-ref",
            base,
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)

    assert result == 2
    assert payload["marker"] == "REPOSITORY_SCOPE_BLOCKED"
    assert payload["head"] == head
    assert payload["policy_ref"] == base
    assert payload["blocked_paths"] == [
        {
            "path": "products/external-product/src/server.ts",
            "matched_segment": "products",
        }
    ]


def test_scope_guard_allows_removal_without_hiding_other_changes(
    tmp_path: Path,
) -> None:
    _scope_repository(tmp_path)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    (tmp_path / "confidential-product/old.ts").unlink()
    (tmp_path / "factoryline/module.py").write_text("after\n", encoding="utf-8")
    _scope_commit(tmp_path, "remove unrelated file")

    review = check_repository_scope(tmp_path, base=base, policy_ref=base)

    assert review["state"] == "clear"
    assert review["changed_paths"] == ["factoryline/module.py"]


def test_scope_guard_blocks_renaming_reserved_path_to_neutral_name(
    tmp_path: Path,
) -> None:
    _scope_repository(tmp_path)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    destination = tmp_path / "factoryline/product_data.ts"
    (tmp_path / "confidential-product/old.ts").replace(destination)
    _scope_commit(tmp_path, "rename reserved file to a neutral name")

    review = check_repository_scope(tmp_path, base=base, policy_ref=base)

    assert review["state"] == "blocked"
    assert review["blocked_paths"] == [
        {
            "path": "confidential-product/old.ts",
            "matched_segment": "confidential-product",
        }
    ]


def test_scope_guard_blocks_copying_reserved_path_to_neutral_name(
    tmp_path: Path,
) -> None:
    _scope_repository(tmp_path)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    (tmp_path / "factoryline/copied_product.ts").write_text(
        (tmp_path / "confidential-product/old.ts").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    _scope_commit(tmp_path, "copy reserved product file to a neutral name")

    review = check_repository_scope(tmp_path, base=base, policy_ref=base)

    assert review["state"] == "blocked"
    assert review["changed_paths"] == [
        "confidential-product/old.ts",
        "factoryline/copied_product.ts",
    ]
    assert review["blocked_paths"] == [
        {
            "path": "confidential-product/old.ts",
            "matched_segment": "confidential-product",
        }
    ]


def test_scope_guard_blocks_unexpected_top_level_directory_even_when_name_is_neutral(
    tmp_path: Path,
) -> None:
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory/repository-scope.json").write_text(
        json.dumps(SCOPE_POLICY), encoding="utf-8"
    )
    review = check_repository_scope(
        tmp_path, changed_paths=["fresh-neutral-area/src/module.py"]
    )
    assert review["state"] == "blocked"
    assert review["blocked_paths"] == [
        {
            "path": "fresh-neutral-area/src/module.py",
            "matched_segment": "unapproved-top-level:fresh-neutral-area",
        }
    ]


def test_scope_policy_addition_requires_candidate_evidence_record_and_never_bypasses_base(
    tmp_path: Path,
) -> None:
    _scope_repository(tmp_path)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    candidate_policy = {
        **SCOPE_POLICY,
        "allowed_top_level_directories": [
            *SCOPE_POLICY["allowed_top_level_directories"],
            "new-area",
        ],
    }
    (tmp_path / ".factory/repository-scope.json").write_text(
        json.dumps(candidate_policy), encoding="utf-8"
    )
    (tmp_path / "new-area").mkdir()
    (tmp_path / "new-area/module.py").write_text("new content\n", encoding="utf-8")
    _scope_commit(tmp_path, "add directory policy without decision")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    with pytest.raises(RepositoryScopeError) as exc:
        check_repository_scope(tmp_path, base=base, head=head, policy_ref=base)
    assert exc.value.code == "SCOPE_DECISION_MISSING"

    record = {
        "schema": "factory.repository_scope_decision.v1",
        "decisions": [
            {
                "top_level_directory": "new-area",
                "rationale": "The repository owns this new subsystem.",
                "evidence": ["adr/0001-new-area.md"],
            }
        ],
    }
    (tmp_path / ".factory/repository-scope-decisions.json").write_text(
        json.dumps(record), encoding="utf-8"
    )
    _scope_commit(tmp_path, "record evidence decision")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    review = check_repository_scope(tmp_path, base=base, head=head, policy_ref=base)
    assert review["scope_decisions"] == "evidence_recorded_pending_trusted_merge"
    assert review["state"] == "blocked"
    assert review["blocked_paths"] == [
        {
            "path": "new-area/module.py",
            "matched_segment": "unapproved-top-level:new-area",
        }
    ]


@pytest.mark.parametrize("path", ["../secret.py", "C:/secret.py", "", "/secret.py"])
def test_scope_guard_rejects_unsafe_paths(tmp_path: Path, path: str) -> None:
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory/repository-scope.json").write_text(
        json.dumps(SCOPE_POLICY), encoding="utf-8"
    )

    with pytest.raises(RepositoryScopeError) as exc:
        check_repository_scope(tmp_path, changed_paths=[path])

    assert exc.value.code == "SCOPE_PATH_INVALID"


def test_scope_guard_cli_returns_blocking_machine_readable_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory/repository-scope.json").write_text(
        json.dumps(SCOPE_POLICY), encoding="utf-8"
    )

    result = main(
        [
            "change",
            "scope-check",
            "--root",
            str(tmp_path),
            "--changed",
            "products/external-product/app.ts",
            "--json",
        ]
    )

    output = json.loads(capsys.readouterr().out)
    assert result == 2
    assert output["marker"] == "REPOSITORY_SCOPE_BLOCKED"
    assert output["blocked_paths"][0]["path"] == "products/external-product/app.ts"


def test_standard_change_review_applies_configured_product_boundary(
    tmp_path: Path,
) -> None:
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory/repository-scope.json").write_text(
        json.dumps(SCOPE_POLICY), encoding="utf-8"
    )

    review = review_change(
        tmp_path,
        changed=["factoryline/graph_ops.py", "products/external-product/api.ts"],
    )

    assert review["repository_scope"]["state"] == "blocked"
    assert review["findings"][0]["kind"] == "repository_scope_violation"
    assert review["next_action"] == {
        "action": "remove_or_rehome_unrelated_product_files",
        "reason": "Changed paths cross a reserved repository product boundary.",
        "paths": ["products/external-product/api.ts"],
    }
    assert any(
        "products/external-product/api.ts" in claim
        for claim in review["unproven_claims"]
    )


def test_scope_guard_rejects_an_untrusted_policy_revision(tmp_path: Path) -> None:
    with pytest.raises(RepositoryScopeError) as exc:
        check_repository_scope(tmp_path, changed_paths=[], policy_ref="not-a-ref")

    assert exc.value.code == "SCOPE_POLICY_UNAVAILABLE"


def test_scope_guard_upgrades_only_trusted_legacy_base(tmp_path: Path) -> None:
    (tmp_path / ".factory").mkdir()
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline/main.py").write_text("VALUE = 1\n")
    legacy = {
        "schema": "factory.repository_scope.v1",
        "blocked_path_segments": ["products"],
    }
    (tmp_path / ".factory/repository-scope.json").write_text(json.dumps(legacy))
    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True)
    _scope_commit(tmp_path, "legacy trusted base")
    review = check_repository_scope(
        tmp_path,
        changed_paths=["factoryline/main.py", "new-saas/main.py"],
        policy_ref="HEAD",
    )
    assert review["blocked_paths"] == [
        {"path": "new-saas/main.py", "matched_segment": "unapproved-top-level:new-saas"}
    ]
    with pytest.raises(RepositoryScopeError, match="policy must contain"):
        check_repository_scope(tmp_path, changed_paths=["factoryline/main.py"])


# Consolidated tests from tests/test_attribution_98.py
"""Behavior assertions for previously unattributed local workflow functions."""


def test_load_scans_keeps_only_valid_schema_receipts(tmp_path: Path) -> None:
    directory = tmp_path / ".factory" / "cdte"
    directory.mkdir(parents=True)
    valid = {"schema": SCAN_SCHEMA, "scan_id": "scan-1", "conflicts": []}
    (directory / "00-valid.json").write_text(json.dumps(valid), encoding="utf-8")
    (directory / "01-foreign.json").write_text(
        json.dumps({"schema": "other.v1"}), encoding="utf-8"
    )
    (directory / "02-broken.json").write_text("{", encoding="utf-8")

    assert load_scans(tmp_path) == [valid]


def test_load_resamples_skips_corrupt_and_foreign_records(tmp_path: Path) -> None:
    directory = tmp_path / ".factory" / "habituation"
    directory.mkdir(parents=True)
    valid = {"schema": "factory.habituation.resample.v1", "review_id": "r-1"}
    (directory / "resample.01.json").write_text(json.dumps(valid), encoding="utf-8")
    (directory / "resample.02.json").write_text(
        json.dumps({"schema": "other.v1"}), encoding="utf-8"
    )
    (directory / "resample.03.json").write_text("not-json", encoding="utf-8")

    assert load_resamples(tmp_path) == [valid]


def test_emit_version_formats_json_and_human_output(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from factoryline import protocol

    payload = {"version": "0.47.0", "source_commit": "abc123"}
    monkeypatch.setattr(protocol, "provenance", lambda: payload)

    assert emit_version(as_json=True) == 0
    assert json.loads(capsys.readouterr().out) == payload
    monkeypatch.setattr("factoryline.__version__", payload["version"])
    assert emit_version(as_json=False) == 0
    assert capsys.readouterr().out.strip() == "factory 0.47.0"


def test_cli_command_prefers_launcher_directory(tmp_path: Path, monkeypatch) -> None:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    launcher = scripts / "factory-launcher.py"
    launcher.write_text("", encoding="utf-8")
    executable = scripts / "factory.exe"
    executable.write_text("", encoding="utf-8")
    monkeypatch.setattr("factoryline.cli_foundations.sys.argv", [str(launcher)])

    assert cli_command("factory") == str(executable)


def test_write_metadata_audit_persists_marked_receipt(tmp_path: Path) -> None:
    source = tmp_path / "candidate.json"
    source.write_text(json.dumps({"status": "draft"}), encoding="utf-8")

    result = write_metadata_audit(tmp_path, [source], Path("audit.json"))

    persisted = json.loads((tmp_path / "audit.json").read_text(encoding="utf-8"))
    assert result["marker"] == "CODEX_METADATA_CLI_WRITTEN"
    assert result["markers"][-1] == "CODEX_METADATA_CLI_WRITTEN"
    assert persisted == result
    assert not (tmp_path / "audit.json.tmp").exists()


def test_combine_projection_reports_empty_read_only_state(tmp_path: Path) -> None:
    result = combine_projection(tmp_path)

    assert result["marker"] == "COMBINE_STATUS_READ_ONLY"
    assert result["available"] is False
    assert result["scoreboards"] == []
    assert all(value is False for value in result["authority"].values())


def test_create_app_exposes_health_and_requires_verified_identity(
    tmp_path: Path,
) -> None:
    app = create_app(tmp_path / "control.sqlite3")
    assert isinstance(app, ControlPlaneAPI)

    def call(path: str) -> tuple[str, dict]:
        captured: dict[str, str] = {}

        def start_response(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = status

        body = b"".join(
            app(
                {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": path,
                    "CONTENT_LENGTH": "0",
                    "wsgi.input": __import__("io").BytesIO(b""),
                },
                start_response,
            )
        )
        return captured["status"], json.loads(body)

    status, health = call("/healthz")
    assert status == "200 OK" and health["ok"] is True
    status, error = call("/v1/evidence")
    assert status == "400 Bad Request"
    assert error["error"]["code"] == "E_IDENTITY_REQUIRED"


def test_write_quality_harness_template_containment_and_no_overwrite(
    tmp_path: Path,
) -> None:
    result = write_quality_harness_template(
        tmp_path, Path("quality.json"), ui_in_scope=False
    )
    saved = json.loads((tmp_path / "quality.json").read_text(encoding="utf-8"))
    assert saved["checks"] == quality_harness_template(ui_in_scope=False)["checks"]
    assert result["path"] == str((tmp_path / "quality.json").resolve())

    with pytest.raises(FullStackUXHarnessError) as exists_error:
        write_quality_harness_template(
            tmp_path, Path("quality.json"), ui_in_scope=False
        )
    assert exists_error.value.code == "E_UX_MANIFEST_EXISTS"
    with pytest.raises(FullStackUXHarnessError) as path_error:
        write_quality_harness_template(
            tmp_path, Path("../outside.json"), ui_in_scope=False
        )
    assert path_error.value.code == "E_UX_MANIFEST_PATH"


def test_evaluate_release_gate_requests_input_without_approving() -> None:
    card = {
        "feature": "payments",
        "state": "BLOCKED",
        "blockers": [{"code": "MISSING_EVIDENCE"}],
    }

    first = evaluate_release_gate(card)
    second = evaluate_release_gate(card)

    assert first["type"] == "input_required"
    assert first["toolCallId"] == second["toolCallId"]
    assert first["context"]["proofDebt"] == ["MISSING_EVIDENCE"]
    assert all(value is False for value in first["authority"].values())


def test_git_lines_is_read_only_allowlisted_and_returns_root(tmp_path: Path) -> None:
    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True)

    observed_root = git_lines(tmp_path, "rev-parse", "--show-toplevel")
    assert len(observed_root) == 1
    assert Path(observed_root[0]).resolve() == tmp_path.resolve()
    with pytest.raises(RepositoryHistoryError, match="read-only allowlist"):
        git_lines(tmp_path, "status", "--short")


def test_write_output_map_binds_digest_and_lists_expected_paths(tmp_path: Path) -> None:
    source = tmp_path / "src" / "app.py"
    source.parent.mkdir()
    source.write_text("value = 1\n", encoding="utf-8")
    source_hash = hashlib.sha256(source.read_bytes()).hexdigest()

    result = write_output_map(
        tmp_path,
        name="sample",
        source_sha256=source_hash,
        status="blocked",
        expected_paths=["src/app.py"],
    )
    rendered = (tmp_path / result["path"]).read_text(encoding="utf-8")

    assert result["marker"] == OUTPUT_MAP_MARKER
    assert (
        result["sha256"]
        == hashlib.sha256((tmp_path / result["path"]).read_bytes()).hexdigest()
    )
    assert result["file_count"] >= 2
    assert "src/app.py" in rendered
    assert "output inventory, not a completion certificate" in rendered


def test_load_trace_reads_exact_json_object_and_rejects_malformed_json(
    tmp_path: Path,
) -> None:
    trace = {"feature": "payments", "nodes": [{"stage": "tests"}]}
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(trace), encoding="utf-8")
    assert load_trace(path) == trace

    path.write_text("{", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        load_trace(path)


def test_execute_replay_stops_after_failed_command(tmp_path: Path) -> None:
    (tmp_path / "input.json").write_text('{"ok": true}', encoding="utf-8")
    result = execute_replay(
        {
            "feature": "json-replay",
            "trace_sha256": "a" * 64,
            "commands": [
                {"command": "python -m json.tool input.json"},
                {"command": "python -m json.tool missing.json"},
                {"command": "python -m json.tool input.json"},
            ],
        },
        root=tmp_path,
    )

    assert result["executed"] is True
    assert result["ok"] is False
    assert [row["status"] for row in result["results"]] == ["ok", "failed"]
    assert '"ok": true' in result["results"][0]["log_tail"]


def test_ci_receipt_main_rejects_missing_or_unknown_route() -> None:
    with pytest.raises(SignedReceiptError) as exc:
        ci_receipt_main([])
    assert exc.value.code == "E_CI_RECEIPT"


def test_authorize_graph_ops_from_studio_rejects_incomplete_payload(
    tmp_path: Path,
) -> None:
    with pytest.raises(StudioRequestError) as exc:
        authorize_graph_ops_from_studio(tmp_path, {})
    assert exc.value.code == "GRAPH_AUTHORIZATION_INVALID"
    assert exc.value.status == 400


def test_run_graph_ops_reality_check_from_studio_rejects_extra_fields(
    tmp_path: Path,
) -> None:
    with pytest.raises(StudioRequestError) as exc:
        run_graph_ops_reality_check_from_studio(
            tmp_path, {"authorization": "missing.json", "unexpected": True}
        )
    assert exc.value.code == "GRAPH_AUTHORIZATION_INVALID"
    assert exc.value.status == 400


def test_prooflab_run_module_executes_and_surfaces_module_failure(
    tmp_path: Path,
) -> None:
    source = Path(__file__).parents[1] / "scripts" / "prooflab_e2e.py"
    run_module = runpy.run_path(str(source))["run_module"]
    (tmp_path / "input.json").write_text('{"ok": true}', encoding="utf-8")

    assert json.loads(run_module("json.tool", ["input.json"], tmp_path)) == {"ok": True}
    with pytest.raises(RuntimeError, match="failed"):
        run_module("json.tool", ["missing.json"], tmp_path)


def test_prooflab_challenge_decision_artifact(tmp_path: Path) -> None:
    pytest.importorskip("hsf")
    source = Path(__file__).parents[1] / "scripts" / "prooflab_e2e.py"
    suite = runpy.run_path(str(source))
    suite["run_module"]("hsf.cli", ["init", "prooflab"], tmp_path)
    receipt_path = tmp_path / "acceptance.json"
    receipt = suite["challenge_decision_artifact"](tmp_path, receipt_path)
    assert json.loads(receipt_path.read_text(encoding="utf-8")) == receipt
    assert receipt["cases_passed"] == 5
    assert receipt["divergence"]["got"]["status"] == "DENIED"


def test_release_train_write_complete_emits_every_declared_stage(
    tmp_path: Path,
) -> None:
    source = Path(__file__).parents[1] / "scripts" / "release_train_e2e.py"
    module = runpy.run_path(str(source))

    module["write_complete"](tmp_path, {"source_sha256": "a" * 64})

    receipts = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in (tmp_path / "receipts").glob("*.json")
    ]
    observed_stages = {(row["module"], row["stage"]) for row in receipts}
    expected_stages = {tuple(item.split(":", maxsplit=1)) for item in module["STAGES"]}
    assert observed_stages == expected_stages
    assert all(row["feature"] == "release-train" and row["ok"] for row in receipts)


def test_release_train_contract_writer_emits_oracle_and_policy_binding(
    tmp_path: Path,
) -> None:
    source = Path(__file__).parents[1] / "scripts" / "release_train_e2e.py"
    module = runpy.run_path(str(source))

    binding = module["write_release_contract"](tmp_path)

    release = json.loads(
        (tmp_path / ".factory/release-contracts/release-train.json").read_text()
    )
    oracle_path = tmp_path / release["oracle_contract"]
    oracle = json.loads(oracle_path.read_text())
    assert release["schema"] == "factory.release-contract.v1"
    assert release["policy_digest"] == binding["release_contract_policy_digest"]
    assert release["oracle_contract_sha256"] == binding["oracle_contract_sha256"]
    assert oracle["contract_sha256"] == binding["oracle_contract_sha256"]
    handoff_path = tmp_path / ".factory/oracles/handoffs/release-train.json"
    handoff = json.loads(handoff_path.read_text())
    assert handoff["marker"] == "ORACLE_HANDOFF_CAPTURED"
    assert handoff["original_intent"]["sha256"]


def test_cancel_deep_run_does_not_rewrite_a_terminal_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from test_deep_audit_contract import execution_fixture

    root, manifest, pin, authorization, trust, plan, _, _ = execution_fixture(tmp_path)

    def unavailable() -> None:
        raise RuntimeAuditError("E_DOCKER_UNAVAILABLE", "fixture unavailable")

    monkeypatch.setattr("factoryline.deep_audit._docker_base", unavailable)
    run = scan_deep_audit(
        root,
        manifest,
        pin,
        authorization=authorization,
        trust_root=trust,
        trust_root_sha256=plan["trust_root_sha256"],
        emit=lambda _event: None,
    )
    run_id = run["run_id"]

    cancellation = cancel_deep_run(root, run_id)

    assert run["state"] == "INCOMPLETE"
    assert deep_run_status(root, run_id)["observed_state"] == "INCOMPLETE"
    assert cancellation == {
        "run_id": run_id,
        "state": "ALREADY_STOPPED",
        "authority": "none",
    }


@pytest.mark.parametrize("commit", [None, "a" * 40, "quote'\nvalue"])
def test_write_provenance_round_trips_source_identity(tmp_path, monkeypatch, commit):
    import runpy
    import setuptools
    import ast

    monkeypatch.setattr(setuptools, "setup", lambda **kwargs: None)
    setup_module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "setup.py"))
    destination = tmp_path / "provenance.py"
    setup_module["write_provenance"](destination, commit)
    tree = ast.parse(destination.read_text())
    assert ast.literal_eval(tree.body[-1].value) == commit


def test_make_release_tree_stamps_distribution_not_checkout(tmp_path, monkeypatch):
    import runpy
    import setuptools
    from setuptools import Distribution
    from setuptools.command.sdist import sdist as base_sdist

    monkeypatch.setattr(setuptools, "setup", lambda **kwargs: None)
    setup_module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "setup.py"))

    def prepare(self, base_dir, files):
        (Path(base_dir) / "factoryline").mkdir()

    monkeypatch.setattr(base_sdist, "make_release_tree", prepare)
    command = setup_module["sdist"](Distribution())
    destination = tmp_path / "distribution"
    destination.mkdir()
    command.make_release_tree(str(destination), [])
    provenance = destination / "factoryline" / "_build_provenance.py"
    assert provenance.is_file() and "SOURCE_COMMIT = " in provenance.read_text()


def test_run_evidence_missing_manifest_is_structured_failure(tmp_path, capsys):
    from types import SimpleNamespace
    from factoryline.cli_quality import run_evidence

    args = SimpleNamespace(
        root=str(tmp_path), manifest="absent.json", execute=False, json=True
    )
    assert run_evidence(args) == 2
    error = json.loads(capsys.readouterr().err)
    assert error["marker"] == "CAPABILITY_EVIDENCE_BLOCKED"
    assert error["code"].startswith("E_")


def test_run_quality_creates_unverified_template(tmp_path, capsys):
    from types import SimpleNamespace
    from factoryline.cli_quality import run_quality

    args = SimpleNamespace(
        root=str(tmp_path),
        quality_cmd="template",
        out="quality.json",
        ui=False,
        json=True,
    )
    assert run_quality(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert (tmp_path / "quality.json").is_file()
    assert result.get("marker") or result.get("schema")
    manifest = json.loads((tmp_path / "quality.json").read_text())
    assert manifest["schema"].startswith("factory.")


def test_run_workflow_family_normalizes_os_failure(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace
    import factoryline.cli_domain as module

    def unavailable(args):
        raise OSError("fixture unavailable")

    monkeypatch.setattr(module, "_workflow_result", unavailable)
    assert module.run_workflow_family(SimpleNamespace(root=str(tmp_path))) == 1
    result = json.loads(capsys.readouterr().err)
    assert result["code"] == "E_INPUT"


def test_seal_combine_scoreboard_rejects_invalid_candidate_before_key_access(
    tmp_path, monkeypatch
):
    import factoryline.combine as module

    monkeypatch.setattr(module, "verify_combine_scoreboard", lambda path: {"ok": False})
    with pytest.raises(module.CombineError, match="scoreboard must verify") as failure:
        module.seal_combine_scoreboard(
            tmp_path / "scoreboard.json",
            private_key_path=tmp_path / "missing.key",
            keyid="fixture",
            identity="fixture",
            issuer="fixture",
            tenant_id="t",
            out=tmp_path / "sealed.json",
        )
    assert failure.value.code == "COMBINE_SIGNING_FAILED"
    assert not (tmp_path / "sealed.json").exists()


def test_adapter_main_missing_profile_returns_code_without_exception_text(
    monkeypatch, capsys
):
    import factoryline.deep_audit_io as module

    real_path = Path

    def absent(path):
        if str(path).startswith("/opt/factory/"):
            raise OSError("secret-fixture")
        return real_path(path)

    monkeypatch.setattr(module, "Path", absent)
    assert module.adapter_main(["runtime", "--mode", "coverage"]) == 2
    captured = capsys.readouterr()
    assert captured.err.strip() == "E_ADAPTER_INPUT" and captured.out == ""


def test_native_fuzz_main_rejects_unbound_harness_before_instrumentation(
    tmp_path, monkeypatch
):
    import sys
    from types import SimpleNamespace
    import factoryline.deep_audit_io as module

    contract = tmp_path / "contract.json"
    contract.write_text(json.dumps({"inventory": {"files": []}}))
    real_path = Path

    def paths(value):
        return contract if str(value) == "/factory-contract.json" else real_path(value)

    paths.cwd = lambda: real_path("/src")
    monkeypatch.setattr(module, "Path", paths)
    monkeypatch.setitem(sys.modules, "atheris", SimpleNamespace())
    with pytest.raises(KeyError):
        module.native_fuzz_main(["/src/unknown.py", str(tmp_path / "out.json")])
    assert not (tmp_path / "out.json").exists()


def test_write_release_candidate_preflight_binds_atomic_output(tmp_path, monkeypatch):
    import factoryline.release_candidate as module

    monkeypatch.setattr(
        module,
        "release_candidate_preflight",
        lambda *args, **kwargs: {"state": "BLOCKED", "reasons": ["fixture"]},
    )
    result = module.write_release_candidate_preflight(
        tmp_path, Path("contract.json"), [], Path("receipt.json")
    )
    stored = json.loads((tmp_path / "receipt.json").read_text())
    assert stored == result and stored["state"] == "BLOCKED"
    assert stored["marker"] == "RELEASE_CANDIDATE_PREFLIGHT_WRITTEN"
    assert len(stored["receipt_sha256"]) == 64
    assert not (tmp_path / "receipt.json.tmp").exists()
    with pytest.raises(ValueError, match="inside the workspace"):
        module.write_release_candidate_preflight(
            tmp_path, Path("contract.json"), [], tmp_path.parent / "escape.json"
        )


def test_compare_deep_audit_repairs_forwards_exact_bound_inputs(tmp_path, monkeypatch):
    from factoryline.repair_loop import compare_deep_audit_repairs
    import factoryline.deep_audit_loop as module

    calls = []

    def compare(root, before, after, **kwargs):
        calls.append((root, before, after, kwargs))
        return {"state": "INCOMPLETE", "authority": "none"}

    monkeypatch.setattr(module, "compare_deep_audits", compare)
    result = compare_deep_audit_repairs(
        tmp_path, "before.json", "after.json", require_attestation=True
    )
    assert result == {"state": "INCOMPLETE", "authority": "none"}
    assert calls == [
        (tmp_path, "before.json", "after.json", {"require_attestation": True})
    ]


def test_guarded_lane_evaluator_sanitizes_unknown_failure_codes():
    from factoryline.runtime_audit_common import guarded_lane_evaluator

    @guarded_lane_evaluator("runtime")
    def evaluate():
        raise ValueError("secret-fixture")

    result = evaluate()
    assert result["state"] == "INCOMPLETE"
    assert result["details"]["error_code"] == "E_ARTIFACT_INVALID"
    assert "secret-fixture" not in json.dumps(result)


@pytest.mark.parametrize(
    "extra, rejected",
    [
        ("", False),
        (".factory/run-quality.json\n", True),
        (".factory/contract.json\n", True),
    ],
)
def test_generated_output_guard_reads_exact_candidate_objects(
    monkeypatch, extra, rejected
):
    """Force-added receipts cannot bypass .gitignore or the trusted CI guard."""
    import textwrap

    workflow = (
        Path(__file__).parents[1] / ".github/workflows/repository-scope-guard.yml"
    ).read_text(encoding="utf-8")
    script = textwrap.dedent(
        workflow.split("python - <<'PY'\n", 1)[1].split("          PY", 1)[0]
    )
    monkeypatch.setenv("PR_HEAD_SHA", "a" * 40)
    commands = []

    def tracked_paths(command, **kwargs):
        commands.append(command)
        return (
            ".factory/repository-scope.json\n.factory/repository-scope-decisions.json\n.factory/tenant-read-contract.json\n"
            + extra
        )

    monkeypatch.setattr(subprocess, "check_output", tracked_paths)
    if rejected:
        with pytest.raises(SystemExit, match="Generated evidence must be"):
            exec(compile(script, "generated-output-guard", "exec"), {})
    else:
        exec(compile(script, "generated-output-guard", "exec"), {})
    assert commands == [
        ["git", "ls-tree", "-r", "--name-only", "a" * 40, "--", ".factory"]
    ]


@pytest.mark.parametrize(
    "mutation",
    [
        "none",
        "command",
        "environment",
        "expected_exit",
        "timeout",
        "output_limit",
        "contract",
        "assurance",
        "closure",
        "receipt_removed",
        "receipt_modified",
        "source_modified",
        "output_modified",
    ],
)
def test_pre_pr_reuse_binds_live_obligation_and_rechecks_real_proof(tmp_path, mutation):
    from factoryline.incremental_scheduler import (
        _pre_pr_bind_reuse,
        _pre_pr_reuse_current,
        _pre_pr_executable_identity,
    )
    from factoryline.change_review import _sha
    from factoryline.proof_reuse import evaluate_proofs

    source = tmp_path / "source.py"
    source.write_text("VALUE = 1\n")
    output = tmp_path / "result.json"
    output.write_text('{"passed": true}\n')
    live = {"contract_sha256": "a" * 64, "checks": []}
    schedule = {"assurance_level": "supervised_local", "changed_paths": [], "gates": []}
    plan = {"items": []}
    saved = []
    # Three real receipts exercise transitive invalidation, not only direct deps.
    for index in range(3):
        identifier = f"check-{index}"
        check = {
            "id": identifier,
            "paths": ["source.py"],
            "argv": ["python", "-m", "pytest", "-q"],
            "env": {},
            "expected_exit": 0,
            "timeout_seconds": 10,
            "max_output_bytes": 4096,
        }
        proof = {
            "name": identifier,
            "command": check["argv"].copy(),
            "environment": {},
            "inputs": ["source.py"],
            "outputs": ["result.json"],
            "read_only": True,
            "safe_to_skip": False,
            "toolchain": {
                "pre_pr_check_sha256": _sha(
                    {
                        "check": check,
                        "contract_sha256": live["contract_sha256"],
                        "assurance_level": schedule["assurance_level"],
                    }
                )
            },
        }
        proof["toolchain"]["pre_pr_executable_sha256"] = _pre_pr_executable_identity(
            check
        )
        saved.append(record_proof(tmp_path, proof, elapsed_ms=1))
        actual = evaluate_proofs(
            tmp_path, {"schema": "factory.proof-request.v1", "gates": [proof]}
        )["items"][0]
        assert actual["disposition"] == "REUSE"
        live["checks"].append(check)
        schedule["gates"].append({"id": identifier, "proof": proof})
        plan["items"].append(
            {
                "id": identifier,
                "disposition": "REUSE",
                "reason": actual["reason"],
                "depends_on": [f"check-{index - 1}"] if index else [],
                "dependency_paths": ["source.py"],
                "proof": {key: actual[key] for key in ("proof_key", "receipt_sha256")},
            }
        )
    first = live["checks"][0]
    replacements = {
        "command": (first, "argv", ["python", "security.py"]),
        "environment": (first, "env", {"MODE": "strict"}),
        "expected_exit": (first, "expected_exit", 1),
        "timeout": (first, "timeout_seconds", 20),
        "output_limit": (first, "max_output_bytes", 8192),
        "contract": (live, "contract_sha256", "b" * 64),
        "assurance": (schedule, "assurance_level", "isolated_worker"),
    }
    if mutation in replacements:
        target, key, value = replacements[mutation]
        target[key] = value
    elif mutation == "closure":
        plan["items"][0]["dependency_paths"].append("uncovered.py")
    _pre_pr_bind_reuse(plan, schedule, live)
    mismatch = mutation in {*replacements, "closure"}
    if mismatch:
        assert [item["disposition"] for item in plan["items"]] == ["RUN"] * 3
        assert plan["counts"]["RUN"] == 3
        assert plan["items"][0]["reason"] == "CHECK_PROOF_MISMATCH"
    else:
        assert plan["counts"]["REUSE"] == 3
        assert _pre_pr_reuse_current(tmp_path, plan["items"][0], schedule)
        receipt_path = Path(saved[0]["receipt"])
        if mutation == "receipt_removed":
            receipt_path.unlink()
        elif mutation == "receipt_modified":
            payload = json.loads(receipt_path.read_text())
            payload["status"] = "red"
            receipt_path.write_text(json.dumps(payload))
        elif mutation == "source_modified":
            source.write_text("VALUE = 2\n")
        elif mutation == "output_modified":
            output.write_text('{"passed": false}\n')
        assert _pre_pr_reuse_current(tmp_path, plan["items"][0], schedule) is (
            mutation == "none"
        )
    assert plan["plan_sha256"] == _sha(
        {key: value for key, value in plan.items() if key != "plan_sha256"}
    )


@pytest.mark.parametrize(
    "mode", ["new", "rewrite", "missing", "failure", "host_hook", "tamper"]
)
def test_pre_pr_runner_generated_report(tmp_path, monkeypatch, mode):
    import factoryline.live_feedback as feedback
    from factoryline.change_review import _sha
    from factoryline.live_feedback import validate_live_manifest
    from factoryline.incremental_scheduler import run_pre_pr

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    relative = ".factory/reports/check.json"
    report = tmp_path / relative
    code = "from pathlib import Path\np=Path('.factory/reports/check.json')\np.parent.mkdir(parents=True,exist_ok=True)\np.write_text('actual runner report')\n"
    if mode in {"missing", "host_hook"}:
        code = "pass\n"
    if mode == "failure":
        code += "raise SystemExit(1)\n"
    (tmp_path / "check.py").write_text(code)
    manifest["schedule"]["changed_paths"] = ["app.py", "check.py"]
    manifest["live"]["changed_paths"] = ["app.py", "check.py"]
    if mode == "rewrite":
        report.parent.mkdir(parents=True)
        report.write_text("previous report")
    manifest["live"]["checks"][0]["capture_outputs"] = [relative]
    check = validate_live_manifest(tmp_path, manifest["live"])["checks"][0]
    manifest["schedule"]["gates"][0]["proof"] = {
        "name": "unit",
        "command": check["argv"],
        "environment": check["env"],
        "inputs": ["app.py", "check.py"],
        "outputs": [relative],
        "read_only": True,
        "safe_to_skip": False,
        "toolchain": {
            "pre_pr_check_sha256": _sha(
                {
                    "check": check,
                    "contract_sha256": manifest["live"]["contract_sha256"],
                    "assurance_level": manifest["schedule"]["assurance_level"],
                }
            )
        },
    }
    calls = []
    original = feedback._run_check

    def counted(*args, **kwargs):
        calls.append(True)
        result = original(*args, **kwargs)
        if mode == "host_hook":
            report.parent.mkdir(parents=True, exist_ok=True)
            report.write_text("host only")
        return result

    monkeypatch.setattr(feedback, "_run_check", counted)
    first = run_pre_pr(tmp_path, manifest, execute=True)
    proofs = list((tmp_path / ".factory/proofs").glob("*.json"))
    if mode in {"missing", "failure", "host_hook"}:
        assert not proofs
        assert first["state"] == "BLOCKED"
        return
    assert len(proofs) == 1
    assert report.read_text() == "actual runner report"
    if mode == "tamper":
        report.write_text("tampered")
    second = run_pre_pr(tmp_path, manifest, execute=True)
    assert len(calls) == (2 if mode == "tamper" else 1)
    assert second["state"] == "PASS"


def _pre_pr_capture_cli_protected(tmp_path, manifest, proof, check, paths, mode):
    """Construct existing-output and governance conflicts without changing checks."""
    if mode in {"rewrite", "tamper"}:
        for relative in paths:
            path = tmp_path / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("old")
    if mode == "overlap":
        _add_pre_pr_gate(manifest, "other")
        manifest["live"]["checks"][1]["capture_outputs"] = [paths[0]]
    if mode in {"input", "closure", "check_path"}:
        target = tmp_path / paths[0]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("protected")
        if mode == "input":
            proof["inputs"].append(paths[0])
        elif mode == "closure":
            manifest["schedule"]["dependency_closure"]["unit"].append(paths[0])
        else:
            check["paths"].append(paths[0])
    if mode in {"oracle", "intent", "authority", "contract"}:
        directory = tmp_path / ".factory"
        directory.mkdir(exist_ok=True)
        if mode == "oracle":
            manifest["oracle"]["contract"] = paths[0]
        else:
            (directory / "contract.json").write_text(
                json.dumps({mode: {"path": paths[0]}})
            )
        target = tmp_path / paths[0]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("{}")


def _pre_pr_capture_cli_setup(tmp_path, monkeypatch, mode):
    from factoryline.change_review import _sha
    from factoryline.live_feedback import validate_live_manifest

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    count = 16 if mode in {"sixteen", "one_mib"} else 2
    if mode == "count":
        count = 17
    paths = sorted(f".factory/reports/check-{index}.json" for index in range(count))
    size = 65536 if mode == "one_mib" else 8
    if mode == "aggregate":
        size = 3000
    code = "from pathlib import Path\n"
    for relative in paths:
        code += f"p=Path({relative!r}); p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(b'x'*{size})\n"
    if mode == "missing":
        code = "pass\n"
    elif mode in {"linked", "escaping"}:
        code = "from pathlib import Path\np=Path('.factory/reports'); p.mkdir(parents=True,exist_ok=True)\n"
        code += f"(p/'check-0.json').symlink_to({str(tmp_path / 'app.py')!r})\n"
    elif mode == "failure":
        code += "raise SystemExit(1)\n"
    (tmp_path / "check.py").write_text(code)
    manifest["schedule"]["changed_paths"] = ["app.py", "check.py"]
    manifest["live"]["changed_paths"] = ["app.py", "check.py"]
    check = manifest["live"]["checks"][0]
    check["capture_outputs"] = paths
    check["max_output_bytes"] = 1048576 if mode == "one_mib" else 4096
    if mode == "escaping":
        check["capture_outputs"] = [".factory/reports/../escape.json"]
    if mode in {"count", "escaping"}:
        return manifest, paths
    normalized = validate_live_manifest(tmp_path, manifest["live"])["checks"][0]
    proof = {
        "name": "unit",
        "command": normalized["argv"],
        "environment": normalized["env"],
        "inputs": ["app.py", "check.py"],
        "outputs": paths,
        "read_only": True,
        "safe_to_skip": False,
        "toolchain": {
            "pre_pr_check_sha256": _sha(
                {
                    "check": normalized,
                    "contract_sha256": manifest["live"]["contract_sha256"],
                    "assurance_level": manifest["schedule"]["assurance_level"],
                }
            )
        },
    }
    manifest["schedule"]["gates"][0]["proof"] = proof
    _pre_pr_capture_cli_protected(tmp_path, manifest, proof, check, paths, mode)
    return manifest, paths


def _pre_pr_capture_cli_execution(tmp_path, monkeypatch, mode, calls):
    """Observe real execution and inject only the named terminal failure."""
    import factoryline.senior_assurance as assurance

    actual = assurance.run_cli_detailed

    def observed(*args, **kwargs):
        calls.append(True)
        result = actual(*args, **kwargs)
        if mode == "cleanup":
            result["cleanup_confirmed"] = False
        if mode == "cancelled":
            result.update(ok=False, reason="cancelled")
        if mode == "source_drift":
            (tmp_path / "app.py").write_text("VALUE=3\n")
        return result

    monkeypatch.setattr(assurance, "run_cli_detailed", observed)


def _pre_pr_capture_cli_rejected(tmp_path, paths, mode, calls, code, first, proofs):
    """Keep pre-dispatch and post-execution rejection assertions distinct."""
    assert code == 2 and first["state"] == "BLOCKED"
    assert not proofs
    if mode in {
        "count",
        "escaping",
        "overlap",
        "input",
        "closure",
        "check_path",
        "oracle",
        "intent",
        "authority",
        "contract",
        "manifest",
        "plan",
    }:
        assert not calls
    elif mode != "source_drift":
        assert not (tmp_path / paths[0]).exists()


@pytest.mark.parametrize(
    "mode",
    [
        "new",
        "rewrite",
        "tamper",
        "sixteen",
        "one_mib",
        "count",
        "aggregate",
        "missing",
        "linked",
        "escaping",
        "overlap",
        "input",
        "closure",
        "check_path",
        "oracle",
        "intent",
        "authority",
        "contract",
        "manifest",
        "failure",
        "plan",
        "cancelled",
        "cleanup",
        "source_drift",
        "environment",
        "executable",
    ],
)
def test_pre_pr_generated_outputs_actual_cli(tmp_path, monkeypatch, capsys, mode):
    """CLI+real process controls; unchanged oracle/release authority uses fixtures."""
    manifest, paths = _pre_pr_capture_cli_setup(tmp_path, monkeypatch, mode)
    path = tmp_path / ".factory/pre-pr.json"
    if mode == "manifest":
        path = tmp_path / paths[0]
    path.parent.mkdir(parents=True, exist_ok=True)
    calls = []
    _pre_pr_capture_cli_execution(tmp_path, monkeypatch, mode, calls)

    def invoke(execute=True):
        path.write_text(json.dumps(manifest))
        code = main(
            ["change", "pre-pr", str(path), "--root", str(tmp_path), "--json"]
            + (["--execute"] if execute else [])
        )
        return code, json.loads(capsys.readouterr().out)

    code, first = invoke(mode != "plan")
    proofs = list((tmp_path / ".factory/proofs").glob("*.json"))
    positive = mode in {
        "new",
        "rewrite",
        "tamper",
        "sixteen",
        "one_mib",
        "environment",
        "executable",
    }
    if not positive:
        _pre_pr_capture_cli_rejected(tmp_path, paths, mode, calls, code, first, proofs)
        return
    assert code == 0 and first["state"] == "PASS" and len(proofs) == 1
    assert (tmp_path / paths[0]).read_bytes() == b"x" * (
        65536 if mode == "one_mib" else 8
    )
    if mode == "tamper":
        (tmp_path / paths[0]).write_text("tampered")
    elif mode == "environment":
        manifest["live"]["checks"][0]["env"] = {"MODE": "changed"}
    elif mode == "executable":
        # Resolution drift is independently covered by native alias controls.
        manifest["live"]["checks"][0]["argv"][0] = "python"
    before = len(calls)
    code, second = invoke()
    assert code == 0 and second["state"] == "PASS"
    assert len(calls) - before == (
        1 if mode in {"tamper", "environment", "executable"} else 0
    )
    if mode not in {"tamper", "environment", "executable"}:
        assert second["checks"][0]["reason"] == "VERIFIED_REUSE"


def test_pre_pr_generated_report_late_hardlink_rejects_proof(
    tmp_path, monkeypatch, capsys
):
    """Exact bytes do not admit a report whose ownership changed after export."""
    import os
    import factoryline.incremental_scheduler as scheduler

    manifest, paths = _pre_pr_capture_cli_setup(tmp_path, monkeypatch, "new")
    actual = scheduler._pre_pr_export_reports
    observed = []

    def linked_after_export(root, check, observation):
        exported = actual(root, check, observation)
        if exported:
            report = root / paths[0]
            os.link(report, root / ".factory/late-report-alias")
            observed.append(report.stat().st_nlink)
        return exported

    monkeypatch.setattr(scheduler, "_pre_pr_export_reports", linked_after_export)
    path = tmp_path / ".factory/pre-pr.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest))
    main(
        ["change", "pre-pr", str(path), "--root", str(tmp_path), "--json", "--execute"]
    )
    capsys.readouterr()
    assert observed == [2]
    assert not list((tmp_path / ".factory/proofs").glob("*.json"))


def _pre_pr_seed_owned_tool(tmp_path, monkeypatch, manifest, mutation):
    import os
    import shutil

    if mutation not in {
        "executable_bytes",
        "executable_resolution",
        "executable_drift",
    }:
        return None, []
    executable = shutil.which("where.exe" if os.name == "nt" else "true")
    tool_dirs = [tmp_path / ".factory" / name for name in ("tools-a", "tools-b")]
    for directory in tool_dirs:
        directory.mkdir(parents=True)
        # Preserve runnable bytes/mode, not macOS system-file restriction flags.
        shutil.copy(executable, directory / Path(executable).name)
    tool = tool_dirs[0] / Path(executable).name
    manifest["live"]["checks"][0]["argv"] = [
        tool.name if mutation == "executable_resolution" else str(tool),
        *(["/?"] if os.name == "nt" else []),
    ]
    monkeypatch.setenv("PATH", str(tool_dirs[0]) + os.pathsep + os.environ["PATH"])
    return tool, tool_dirs


def _pre_pr_seed_setup(tmp_path, monkeypatch, mutation):
    from factoryline.change_review import _sha
    from factoryline.live_feedback import validate_live_manifest

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    tool, tool_dirs = _pre_pr_seed_owned_tool(tmp_path, monkeypatch, manifest, mutation)
    check = validate_live_manifest(tmp_path, manifest["live"])["checks"][0]
    (tmp_path / ".factory").mkdir(exist_ok=True)
    config = tmp_path / ".factory" / "check-config.json"
    output = tmp_path / ".factory" / "check-output.json"
    config.write_text('{"mode": "strict"}')
    output.write_text('{"passed": true}')
    proof = {
        "name": "unit",
        "command": check["argv"],
        "environment": check["env"],
        "inputs": ["app.py", "check.py", ".factory/check-config.json"],
        "outputs": [".factory/check-output.json"],
        "read_only": True,
        "safe_to_skip": False,
        "toolchain": {
            "pre_pr_check_sha256": _sha(
                {
                    "check": check,
                    "contract_sha256": manifest["live"]["contract_sha256"],
                    "assurance_level": manifest["schedule"]["assurance_level"],
                }
            )
        },
    }
    manifest["schedule"]["gates"][0]["proof"] = proof
    _pre_pr_seed_initial_controls(tmp_path, monkeypatch, proof, mutation)
    return manifest, config, output, tool, tool_dirs


def _pre_pr_seed_initial_controls(tmp_path, monkeypatch, proof, mutation):
    if mutation == "identity":
        proof["toolchain"]["pre_pr_check_sha256"] = "b" * 64
    if mutation == "failure":
        (tmp_path / "app.py").write_text("VALUE = 3\n")
    if mutation == "oracle":
        monkeypatch.setattr(
            "factoryline.incremental_scheduler._pre_pr_oracle",
            lambda *args: {"ok": False},
        )
    elif mutation == "release":
        monkeypatch.setattr(
            "factoryline.verification.verify_feature",
            lambda *args, **kwargs: {
                "shippable": False,
                "release_contract": {"oracle_contract_sha256": "a" * 64},
            },
        )


def _pre_pr_seed_assert_receipts(receipts, mutation):
    if mutation in {
        "plan",
        "failure",
        "drift",
        "identity",
        "input_drift",
        "output_drift",
        "executable_drift",
        "oracle",
        "release",
    }:
        assert not receipts
    else:
        assert len(receipts) == 1


def _pre_pr_seed_mutate(
    tmp_path, monkeypatch, manifest, mutation, config, output, tool, tool_dirs, receipts
):
    import os

    proof = manifest["schedule"]["gates"][0]["proof"]
    if mutation == "source":
        (tmp_path / "app.py").write_text("VALUE = 2\n# changed\n")
    elif mutation == "tool":
        proof["toolchain"]["runtime"] = "changed"
    elif mutation == "executable_bytes":
        tool.write_bytes(tool.read_bytes() + b"changed executable bytes")
    elif mutation == "executable_resolution":
        monkeypatch.setenv("PATH", str(tool_dirs[1]) + os.pathsep + os.environ["PATH"])
    elif mutation == "config":
        config.write_text('{"mode": "changed"}')
    elif mutation == "environment":
        manifest["live"]["checks"][0]["env"] = {"MODE": "changed"}
    elif mutation == "output":
        output.write_text('{"passed": false}')
    elif mutation == "missing":
        receipts[0].unlink()
    elif mutation == "corrupt":
        receipts[0].write_text("{corrupt")


@pytest.mark.parametrize(
    "mutation",
    [
        "none",
        "source",
        "tool",
        "executable_bytes",
        "executable_resolution",
        "executable_drift",
        "config",
        "environment",
        "output",
        "output_drift",
        "input_drift",
        "missing",
        "corrupt",
        "plan",
        "failure",
        "drift",
        "identity",
        "oracle",
        "release",
    ],
)
def test_pre_pr_cli_execution_seeds_exact_proof(
    tmp_path, monkeypatch, capsys, mutation
):
    import factoryline.live_feedback as feedback

    manifest, config, output, tool, tool_dirs = _pre_pr_seed_setup(
        tmp_path, monkeypatch, mutation
    )
    calls = []
    original = feedback._run_check

    def counted(*args, **kwargs):
        calls.append(True)
        result = original(*args, **kwargs)
        if mutation == "drift":
            (tmp_path / "app.py").write_text("VALUE = 2\n" + "# drift\n" * len(calls))
        elif mutation == "input_drift":
            config.write_text(str(len(calls)))
        elif mutation == "output_drift":
            output.write_text(str(len(calls)))
        elif mutation == "executable_drift":
            tool.write_bytes(tool.read_bytes() + b"drift during check")
        return result

    monkeypatch.setattr(feedback, "_run_check", counted)
    path = tmp_path / ".factory" / "pre-pr.json"
    path.parent.mkdir(exist_ok=True)

    def invoke(execute=True):
        path.write_text(json.dumps(manifest))
        main(
            ["change", "pre-pr", str(path), "--root", str(tmp_path), "--json"]
            + (["--execute"] if execute else [])
        )
        return json.loads(capsys.readouterr().out)

    first = invoke(mutation != "plan")
    assert len(calls) == (0 if mutation in {"plan", "oracle"} else 1)
    receipts = list((tmp_path / ".factory" / "proofs").glob("*.json"))
    _pre_pr_seed_assert_receipts(receipts, mutation)
    _pre_pr_seed_mutate(
        tmp_path,
        monkeypatch,
        manifest,
        mutation,
        config,
        output,
        tool,
        tool_dirs,
        receipts,
    )
    before = len(calls)
    second = invoke()
    assert len(calls) - before == (0 if mutation in {"none", "oracle"} else 1)
    if mutation == "none":
        assert first["state"] == second["state"] == "PASS"
        assert second["checks"][0]["reason"] == "VERIFIED_REUSE"
    if mutation == "corrupt":
        assert receipts[0].read_text() == "{corrupt"


@pytest.mark.parametrize("failure", ["git_exit", "git_timeout"])
def test_pre_pr_final_git_failure_is_structured(tmp_path, monkeypatch, capsys, failure):
    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    path = tmp_path / ".factory" / "pre-pr.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(manifest))

    def unavailable(*args, **kwargs):
        if failure == "git_exit":
            raise RepositoryHistoryError("Git query failed")
        raise subprocess.TimeoutExpired(args[0], 15)

    monkeypatch.setattr("factoryline.migration.git_lines", unavailable)
    code = main(["change", "pre-pr", str(path), "--root", str(tmp_path), "--json"])
    result = json.loads(capsys.readouterr().out)
    assert code == 2
    assert result["state"] == "BLOCKED"
    assert result["authority"] == "none"


def test_pre_pr_final_empty_repository_is_structured(tmp_path, monkeypatch, capsys):
    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    path = tmp_path / ".factory" / "pre-pr.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(manifest))
    empty = tmp_path / "empty"
    empty.mkdir()
    _scope_git(empty, "init")
    code = main(["change", "pre-pr", str(path), "--root", str(empty), "--json"])
    result = json.loads(capsys.readouterr().out)
    assert code == 2
    assert result["state"] == "BLOCKED"
    assert result["release_approval"] is False


@pytest.mark.parametrize("mutation", ["none", "removed", "policy_changed"])
def test_pre_pr_final_revalidates_release_contract(tmp_path, monkeypatch, mutation):
    import factoryline.change_review as review
    import factoryline.verification as verification

    manifest = _pre_pr_fixture(tmp_path, monkeypatch)
    path = tmp_path / ".factory" / "release-contracts" / "demo.json"
    path.parent.mkdir(parents=True)
    path.write_text("original policy")
    observed = []

    def verified(root, feature, *, strict_release):
        assert strict_release is True
        policy = path.read_text() if path.exists() else None
        observed.append(policy)
        return {
            "shippable": policy is not None,
            "release_contract": {
                "oracle_contract_sha256": "a" * 64,
                "policy_digest": policy,
            },
        }

    original_review = review.review_change

    def reviewed(*args, **kwargs):
        result = original_review(*args, **kwargs)
        if mutation == "removed":
            path.unlink()
        elif mutation == "policy_changed":
            path.write_text("replacement policy")
        return result

    monkeypatch.setattr(verification, "verify_feature", verified)
    monkeypatch.setattr(review, "review_change", reviewed)
    from factoryline.incremental_scheduler import run_pre_pr

    result = run_pre_pr(tmp_path, manifest, execute=True)
    assert result["checks"][0]["state"] == "PASS"
    assert result["state"] == ("PASS" if mutation == "none" else "BLOCKED")
    assert len(observed) == 2
    assert observed[0] == "original policy"


def test_pre_pr_executable_native_alias_retargets_fail_closed(tmp_path):
    import shutil
    import sys
    from factoryline.incremental_scheduler import _pre_pr_executable_identity

    native = Path(sys.executable).resolve(strict=True)
    other = tmp_path / native.name
    shutil.copy2(native, other)
    alias = tmp_path / ("alias" + native.suffix)
    try:
        alias.symlink_to(native)
    except OSError:
        pytest.skip("Host cannot create an executable symlink")
    check = {"argv": [str(alias)], "env": {}}
    first = _pre_pr_executable_identity(check)
    assert first is not None
    assert first == _pre_pr_executable_identity({"argv": [str(native)], "env": {}})
    alias.unlink()
    alias.symlink_to(other)
    assert _pre_pr_executable_identity(check) != first
    alias.unlink()
    alias.symlink_to(tmp_path / "missing-native")
    assert _pre_pr_executable_identity(check) is None


def test_pre_pr_owned_tool_copy_does_not_copy_system_metadata(tmp_path, monkeypatch):
    import shutil

    def forbidden_metadata(*args, **kwargs):
        raise AssertionError("System metadata must not enter owned test executables")

    monkeypatch.setattr(shutil, "copystat", forbidden_metadata)
    manifest = {"live": {"checks": [{}]}}
    tool, directories = _pre_pr_seed_owned_tool(
        tmp_path, monkeypatch, manifest, "executable_bytes"
    )
    assert tool.is_file()
    assert len(directories) == 2
    assert tool.read_bytes() == (directories[1] / tool.name).read_bytes()


def test_proof_review_without_diff_base_is_a_one_line_coded_error(tmp_path, capsys):
    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True)
    (tmp_path / "a.txt").write_text("a\n")
    _scope_commit(tmp_path, "only commit")
    _scope_git(tmp_path, "branch", "-M", "trunk")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, capture_output=True, text=True
    ).stdout.strip()
    args = ["github", "proof-review", "--root", str(tmp_path), "--head-sha", head]
    assert main([*args, "--json"]) == 2
    error = json.loads(capsys.readouterr().err)
    assert error["code"] == "DIFF_BASE_UNAVAILABLE"
    assert error["message"] and "\n" not in error["message"]
