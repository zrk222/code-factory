from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import pytest
from factoryline.proof_delta_telemetry import build_learning_summary
from factoryline.cli import main
from factoryline.e2e_proof import (
    E2EProofError,
    _semantic_return,
    public_e2e_proof_receipt,
    validate_e2e_proof_manifest,
    validate_e2e_proof_receipt,
    verify_e2e_proof,
    write_e2e_proof_artifacts,
)
from factoryline.github_plan_proof_review import (
    GitHubPlanProofReviewError,
    compile_github_plan_proof_review,
    render_github_plan_proof_review,
    write_github_plan_proof_review_artifacts,
)
from factoryline.plan_proof_review import (
    PlanProofReviewError,
    review_plan_proof,
    validate_agent_plan,
    write_plan_proof_review_artifacts,
)
from hashlib import sha256
from factoryline.mission_graph import MissionGraphError, apply_mission_event
from factoryline.proof_delta import (
    ProofDeltaError,
    create_proof_delta,
    proof_delta_status,
    verify_proof_delta,
)
from test_continuity import _approve, _pipeline, _receipt
import hashlib
from factoryline.graph_ops import graph_ops_snapshot
from factoryline.mcp import dispatch
from factoryline.oracle_firewall import capture_intent_handoff, seal_oracle_contract
from factoryline.proof_continuity_ledger import (
    ProofContinuityError,
    proof_continuity_projection,
    record_proof_continuity_observation,
    seal_proof_continuity,
)
from factoryline.proof_reuse import (
    ProofReuseError,
    challenge_proof_receipt,
    evaluate_proofs,
    plan_proofs,
    proof_facts,
    proof_key,
    record_proof,
    verify_proof_receipt,
)
from factoryline import proof_reuse
from factoryline.assembly import rollup_receipts
from factoryline.contract import Receipt
import subprocess
from factoryline.proof_worklog import (
    MARKER,
    create_proof_worklog,
    proof_worklog_projection,
    verify_proof_worklog,
)
from factoryline.saas_proof import (
    SaasProofError,
    saas_proof_projection,
    verify_saas_proof,
)
from datetime import datetime, timezone
from factoryline.continuous_proof import (
    assess_continuous_proof,
    continuous_proof_history,
    verify_continuous_proof,
)
from factoryline.repair_sandbox import create_repair_scope, write_repair_scope_artifacts
from factoryline.graph_forensics import seal_graph_lineage
from factoryline.proofsearch import (
    ProofSearchError,
    create_proofsearch_plan,
    evaluate_proofsearch,
    verify_proofsearch_evaluation,
)


def test_native_proof_uses_repository_and_metrics_owners():
    from factoryline import adoption, cli_ops, e2e_proof, repo_coordination, run_metrics
    from factoryline.architecture_guard import _module_imports_and_locals

    dependencies, _ = _module_imports_and_locals(
        Path(e2e_proof.__file__), "factoryline"
    )
    assert {"repo_coordination", "run_metrics"} <= dependencies
    assert dependencies.isdisjoint({"adoption", "cli_ops"})
    assert adoption.AdoptionError is run_metrics.AdoptionError
    assert adoption.record_adoption_event is run_metrics.record_adoption_event
    assert cli_ops._janitor_git is repo_coordination.run_workspace_git
    assert cli_ops._janitor_inside is repo_coordination.workspace_path_without_links


def test_native_repo_boundary_does_not_follow_links(tmp_path):
    import subprocess

    from factoryline.repo_coordination import (
        is_workspace_link,
        workspace_path_without_links,
    )

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    regular = workspace / "document.txt"
    regular.write_text("document", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / regular.name).write_text("outside", encoding="utf-8")
    alias = workspace / "alias"
    if sys.platform == "win32":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(alias), str(outside)],
            check=True,
            capture_output=True,
        )
    else:
        alias.symlink_to(outside, target_is_directory=True)

    try:
        assert not is_workspace_link(regular)
        assert is_workspace_link(alias)
        assert workspace_path_without_links(workspace, regular) == regular
        with pytest.raises(ValueError, match="symbolic links or junctions"):
            workspace_path_without_links(workspace, alias / regular.name)
    finally:
        if sys.platform == "win32":
            alias.rmdir()
        else:
            alias.unlink()


def test_native_git_environment_ignores_active_git_overrides(tmp_path, monkeypatch):
    import os

    from factoryline.repo_coordination import (
        git_environment_without_overrides,
        run_workspace_git,
    )

    workspace = tmp_path / "workspace"
    alternate = tmp_path / "alternate"
    for root in (workspace, alternate):
        root.mkdir()
        run_workspace_git(
            root, "init", "--template=", env=git_environment_without_overrides()
        )

    # On Windows restoring an empty inherited GIT_CONFIG_VALUE_n via putenv
    # deletes it, leaving GIT_CONFIG_COUNT invalid for subsequent Git calls.
    monkeypatch.setattr(os, "environ", os.environ.copy())
    monkeypatch.setenv("GIT_DIR", str(alternate / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(alternate))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "factory.test-setting")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "from-override")
    monkeypatch.setenv("FACTORY_NATIVE_SETTING", "safe-value")

    def git_dir(env):
        observed = run_workspace_git(
            workspace, "rev-parse", "--absolute-git-dir", env=env
        )
        return Path(os.fsdecode(observed.strip())).resolve()

    assert git_dir(os.environ) == (alternate / ".git").resolve()
    assert (
        run_workspace_git(
            workspace, "config", "--get", "factory.test-setting", env=os.environ
        ).strip()
        == b"from-override"
    )

    isolated = git_environment_without_overrides()
    assert isolated["PATH"] == os.environ["PATH"]
    assert isolated["FACTORY_NATIVE_SETTING"] == "safe-value"
    assert not any(key.upper().startswith("GIT_") for key in isolated)
    assert git_dir(isolated) == (workspace / ".git").resolve()
    with pytest.raises(ValueError, match="Git operation failed: config"):
        run_workspace_git(
            workspace,
            "config",
            "--local",
            "--get",
            "factory.test-setting",
            env=isolated,
        )


def _manifest(
    root: Path,
    *,
    positive: list[str] | None = None,
    negative: list[str] | None = None,
    artifacts: list[str] | None = None,
    timeout_seconds: int = 10,
    **overrides: object,
) -> Path:
    value: dict[str, object] = {
        "schema": "factory.e2e_proof_manifest.v1",
        "id": "login-e2e",
        "approval": {"state": "approved", "approved_by": "qa-owner"},
        "working_directory": ".",
        "timeout_seconds": timeout_seconds,
        "network_egress": "not_granted",
        "positive": {
            "argv": positive
            or [
                sys.executable,
                "-c",
                "from pathlib import Path; Path('artifact.txt').write_text('ok')",
            ]
        },
        "negative": {
            "argv": negative or [sys.executable, "-c", "import sys; sys.exit(1)"]
        },
        "artifact_paths": artifacts or ["artifact.txt"],
    }
    value.update(overrides)
    path = root / "e2e-proof.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_run_captured_command_preserves_binary_logs_and_receipt_hashes(
    tmp_path: Path,
) -> None:
    from base64 import b64decode
    from hashlib import sha256

    from factoryline.assembly_process import run_captured_command

    expected = {"stdout": b"output\x00\xff\n", "stderr": b"error\xfe\n"}
    argv = [
        sys.executable,
        "-c",
        "import sys; "
        f"sys.stdout.buffer.write({expected['stdout']!r}); "
        f"sys.stderr.buffer.write({expected['stderr']!r}); "
        "sys.exit(7)",
    ]
    receipt, captures = run_captured_command(argv, cwd=tmp_path, timeout_seconds=10)

    assert (receipt["argv"], receipt["status"], receipt["exit_code"]) == (
        argv,
        "completed",
        7,
    )
    assert set(captures) == set(expected)
    for stream, raw in expected.items():
        assert b64decode(captures[stream], validate=True) == raw
        assert receipt[f"{stream}_sha256"] == sha256(raw).hexdigest()


def test_native_e2e_gate_proves_a_declared_negative_case_and_writes_explicit_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from threading import get_ident

    from factoryline import e2e_proof

    manifest = _manifest(tmp_path)
    validated_manifest = validate_e2e_proof_manifest(tmp_path, manifest)
    calls = []
    run = e2e_proof._run_command

    def observe(argv, **kwargs):
        calls.append((argv, get_ident()))
        return run(argv, **kwargs)

    monkeypatch.setattr(e2e_proof, "_run_command", observe)
    # Shared outputs require ordered commands even when parallelism is requested.
    receipt = verify_e2e_proof(tmp_path, manifest, parallel=True)
    assert calls == [
        (validated_manifest[case]["argv"], get_ident())
        for case in ("positive", "negative")
    ]

    assert validated_manifest["approval"] == {
        "state": "approved",
        "approved_by": "qa-owner",
    }
    assert receipt["schema"] == "factory.e2e_proof_receipt.v1"
    assert receipt["marker"] == "E2E_PROOF_PASS"
    assert receipt["ok"] is True
    assert receipt["commands"]["positive"]["exit_code"] == 0
    assert receipt["commands"]["negative"]["exit_code"] == 1
    assert receipt["artifacts"][0]["path"] == "artifact.txt"
    assert receipt["authority"]["execution"] is True
    assert receipt["authority"]["publication"] is False
    assert (
        "does not enforce host or process network isolation"
        in receipt["scope_limits"][1]
    )
    assert "_captures" not in public_e2e_proof_receipt(receipt)
    assert validate_e2e_proof_receipt(receipt) is receipt

    packet = write_e2e_proof_artifacts(receipt, tmp_path / "packet")
    assert packet["marker"] == "E2E_PROOF_ARTIFACTS_WRITTEN"
    assert set(packet["paths"]) == {
        "json",
        "markdown",
        "mermaid",
        "positive_stdout",
        "positive_stderr",
        "negative_stdout",
        "negative_stderr",
    }
    public_file = json.loads(Path(packet["paths"]["json"]).read_text(encoding="utf-8"))
    assert "_captures" not in public_file
    assert public_file["receipt_sha256"] == receipt["receipt_sha256"]


def test_native_e2e_child_does_not_inherit_issue_credentials(tmp_path, monkeypatch):
    import sys

    from factoryline.e2e_proof import proof_child_environment, run_supervised_command

    keys = [
        "FACTORY_GITHUB_TOKEN",
        "FACTORY_JIRA_EMAIL",
        "FACTORY_JIRA_TOKEN",
        "FACTORY_LINEAR_TOKEN",
    ]
    for key in keys:
        monkeypatch.setenv(key, "fixture-control-credential")
    monkeypatch.setenv("FIXTURE_APP_CONFIGURATION", "enabled")
    projected = proof_child_environment()
    assert set(keys).isdisjoint(projected)
    assert projected["FIXTURE_APP_CONFIGURATION"] == "enabled"
    command = (
        f"import os; assert not any(key in os.environ for key in {keys!r}); "
        "assert os.environ['FIXTURE_APP_CONFIGURATION'] == 'enabled'"
    )
    facts = run_supervised_command(
        [sys.executable, "-I", "-c", command], cwd=tmp_path, timeout_seconds=15
    )
    assert facts["exit_code"] == 0


def test_native_e2e_gate_reports_hollow_when_negative_command_succeeds(
    tmp_path: Path,
) -> None:
    manifest = _manifest(tmp_path, negative=[sys.executable, "-c", "pass"])

    receipt = verify_e2e_proof(tmp_path, manifest)

    assert receipt["marker"] == "HOLLOW_E2E_TEST"
    assert receipt["run_state"] == "negative_zero"
    assert receipt["ok"] is False
    assert receipt["commands"]["negative"]["exit_code"] == 0


def test_native_e2e_gate_records_positive_failures_and_timeouts_without_claiming_success(
    tmp_path: Path,
) -> None:
    positive_failure = _manifest(
        tmp_path,
        positive=[sys.executable, "-c", "import sys; sys.exit(7)"],
        artifacts=[],
    )
    failed = verify_e2e_proof(tmp_path, positive_failure)
    assert (failed["marker"], failed["run_state"], failed["ok"]) == (
        "E2E_POSITIVE_FAILED",
        "positive_nonzero",
        False,
    )

    timeout_root = tmp_path / "timeout"
    timeout_root.mkdir()
    timed_manifest = _manifest(
        timeout_root,
        positive=[sys.executable, "-c", "import time; time.sleep(1.5)"],
        negative=[sys.executable, "-c", "import sys; sys.exit(1)"],
        artifacts=[],
        timeout_seconds=1,
    )
    timed = verify_e2e_proof(timeout_root, timed_manifest)
    assert (timed["marker"], timed["run_state"], timed["ok"]) == (
        "E2E_POSITIVE_TIMEOUT",
        "positive_timeout",
        False,
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"approval": {"state": "draft", "approved_by": "qa-owner"}},
        {"network_egress": "external_upload"},
        {"positive": {"argv": "python -m pytest"}},
        {"artifact_paths": ["../outside.txt"]},
    ],
)
def test_native_e2e_gate_rejects_unapproved_or_unsafe_manifests_before_execution(
    tmp_path: Path, overrides: dict[str, object]
) -> None:
    positive = [
        sys.executable,
        "-c",
        "from pathlib import Path; Path('should-not-run.txt').write_text('bad')",
    ]
    values: dict[str, object] = {"positive": positive, "artifacts": []}
    values.update(overrides)
    manifest = _manifest(tmp_path, **values)

    with pytest.raises(E2EProofError) as exc:
        verify_e2e_proof(tmp_path, manifest)

    assert exc.value.code in {
        "E2E_MANIFEST_UNAPPROVED",
        "E2E_EGRESS_NOT_GRANTED",
        "E2E_MANIFEST_INVALID",
    }
    assert not (tmp_path / "should-not-run.txt").exists()


def test_native_e2e_gate_reports_missing_declared_artifact_and_rejects_tampered_receipts(
    tmp_path: Path,
) -> None:
    manifest = _manifest(
        tmp_path, positive=[sys.executable, "-c", "pass"], artifacts=["missing.png"]
    )
    receipt = verify_e2e_proof(tmp_path, manifest)

    assert (receipt["marker"], receipt["run_state"], receipt["ok"]) == (
        "E2E_ARTIFACT_MISSING",
        "artifact_missing",
        False,
    )
    receipt["marker"] = "E2E_PROOF_PASS"
    with pytest.raises(E2EProofError) as exc:
        write_e2e_proof_artifacts(receipt, tmp_path / "tampered")
    assert exc.value.code == "E2E_PROOF_RECEIPT_INVALID"

    proof_manifest = _manifest(tmp_path, artifacts=[])
    proof_receipt = verify_e2e_proof(tmp_path, proof_manifest)
    proof_receipt["mermaid"] = "flowchart LR\n  A --> B\n"
    with pytest.raises(E2EProofError) as exc:
        public_e2e_proof_receipt(proof_receipt)
    assert exc.value.code == "E2E_PROOF_RECEIPT_INVALID"


def test_native_e2e_cli_is_json_safe_and_returns_one_for_a_hollow_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = _manifest(tmp_path, negative=[sys.executable, "-c", "pass"])

    code = main(
        [
            "e2e",
            "verify",
            "--root",
            str(tmp_path),
            "--manifest",
            manifest.name,
            "--out-dir",
            str(tmp_path / "packet"),
            "--json",
        ]
    )

    output = json.loads(capsys.readouterr().out)
    assert code == 1
    assert output["receipt"]["marker"] == "HOLLOW_E2E_TEST"
    assert output["artifacts"]["marker"] == "E2E_PROOF_ARTIFACTS_WRITTEN"
    assert "_captures" not in output["receipt"]


def test_reviewed_go_project_receipt(tmp_path):
    import shutil
    import subprocess
    from factoryline.e2e_proof import run_native_first_proof
    from factoryline.studio import _latest_reviewed_proof

    if not shutil.which("go"):
        pytest.skip("Go toolchain unavailable")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "go.mod").write_text("module example.test/shipping\n\ngo 1.20\n")
    source = "package shipping\nfunc Free(total int) bool { return total >= 50 }\n"
    (tmp_path / "shipping.go").write_text(source)
    (tmp_path / "shipping_test.go").write_text(
        'package shipping\nimport "testing"\nfunc TestShipping(t *testing.T) {\n'
        ' if !Free(50) { t.Errorf("threshold excluded") }\n}\n'
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    manifest = {
        "schema": "factory.native-mutant.v1",
        "language": "go",
        # The private Go cache starts cold on shared Windows CI runners.
        "timeout_s": 120,
        "source_path": "shipping.go",
        "test_path": "shipping_test.go",
        "test_name": "TestShipping",
        "original": "total >= 50",
        "replacement": "total > 50",
    }
    (tmp_path / "mutant.json").write_text(json.dumps(manifest))
    result = run_native_first_proof(tmp_path, Path("mutant.json"))
    assert result["status"] == "CAUGHT", result
    assert [phase["observation"] for phase in result["phases"]] == [
        "passed",
        "assertion",
        "passed",
    ]
    assert (tmp_path / "shipping.go").read_text() == source
    assert _latest_reviewed_proof(tmp_path)["status"] == "CAUGHT"
    (tmp_path / "go.mod").write_text("module example.test/changed\n\ngo 1.20\n")
    assert _latest_reviewed_proof(tmp_path)["status"] == "STALE"


@pytest.mark.parametrize(
    "language,extension", [("java", "java"), ("php", "php"), ("swift", "swift")]
)
def test_native_xml_requires_named_assertion(tmp_path, language, extension):
    from factoryline.e2e_proof import _native_xml_result

    reports = tmp_path / "target/surefire-reports" if language == "java" else tmp_path
    reports.mkdir(parents=True, exist_ok=True)
    report = reports / ("TEST-ShippingTest.xml" if language == "java" else "result.xml")
    test = Path("ShippingTest." + extension)
    for body, outcome in [
        ("", "passed"),
        (
            '<failure message="XCTAssertTrue failed"/>'
            if language == "swift"
            else '<failure type="org.opentest4j.AssertionFailedError"/>',
            "assertion",
        ),
        ('<failure type="RuntimeException"/>', "incomplete"),
        ('<error type="TypeError"/>', "incomplete"),
        ("<skipped/>", "incomplete"),
    ]:
        report.write_text(
            f'<testsuite><testcase classname="ShippingTest" name="testFree">{body}</testcase></testsuite>'
        )
        assert (
            _native_xml_result(language, reports, tmp_path, test, "testFree") == outcome
        )
        assert (
            _native_xml_result(language, reports, tmp_path, test, "testOther")
            == "incomplete"
        )


def test_swift_native_trial_leaves_xctest_discovery_to_swiftpm(tmp_path, monkeypatch):
    import shutil

    from factoryline import e2e_proof, runtime_audit_process

    sdk = tmp_path / "Windows.sdk"
    monkeypatch.setattr(e2e_proof, "_windows_swift_sdk", lambda: sdk)
    monkeypatch.setattr(
        shutil, "which", lambda name: "swift" if name == "swift" else None
    )

    def run(argv, cwd, timeout, workdir, *, stdout_path, swift_sdk):
        assert "--sdk" not in argv
        assert swift_sdk == sdk
        assert argv[0:2] == ["swift", "test"]
        return {"exit_code": None}

    monkeypatch.setattr(runtime_audit_process, "run_bounded_command", run)
    result = e2e_proof._native_trial(
        tmp_path,
        "baseline",
        {},
        {
            "language": "swift",
            "test_path": "Tests/ShippingTests.swift",
            "test_name": "testFree",
        },
    )

    assert result["observation"] == "incomplete"


def test_first_proof_ci_runs_every_registered_native_runner_and_node_format():
    import json
    import shutil
    import subprocess

    from factoryline.e2e_proof import _NATIVE_SUFFIX

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for the installed CLI fixture inventory")
    script = Path(__file__).with_name("qualify_native_first_proof.mjs")
    output = subprocess.check_output([node, str(script), "--list"], timeout=20)
    names = json.loads(output)
    assert len(names) == len(set(names))
    assert set(names) == set(_NATIVE_SUFFIX) | {"js", "mjs", "cjs", "ts", "mts", "cts"}
    workflow = script.parents[1] / ".github/workflows/ci.yml"
    commands = {
        line.strip() for line in workflow.read_text(encoding="utf-8").splitlines()
    }
    assert "node tests/qualify_native_first_proof.mjs --all" in commands


def test_maven_fixture_retries_only_transient_dependency_transfers(tmp_path):
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required to exercise the Maven fixture warmup")
    script = Path(__file__).with_name("qualify_native_first_proof.mjs").as_uri()
    source = """
import assert from 'node:assert/strict';
const { warmMaven } = await import(process.argv[2]);
const transfer = Error('Could not transfer artifact from central: status code: 429');
const waits = [];
const pause = async (ms) => { waits.push(ms); };
let calls = 0;
await warmMaven('.', () => { if (++calls < 3) throw transfer; }, pause);
assert.equal(calls, 3);
assert.deepEqual(waits, [5000, 15000]);
calls = 0;
await assert.rejects(warmMaven('.', () => { calls++; throw transfer; }, pause), /429/);
assert.equal(calls, 3);
calls = 0;
await assert.rejects(warmMaven('.', () => { calls++; throw Error('TestShipping failed'); }, pause), /TestShipping failed/);
assert.equal(calls, 1);
console.log('warmup checks finished');
"""
    # Some Windows launchers drop a multi-line --eval script and still exit 0.
    program = tmp_path / "warmup.mjs"
    program.write_text(source, encoding="utf-8")
    result = subprocess.run(
        [node, str(program), script],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
    assert "warmup checks finished" in result.stdout


def test_java_native_trial_uses_bounded_disposable_maven_cache(tmp_path, monkeypatch):
    import shutil

    from factoryline import e2e_proof, runtime_audit_process

    home = tmp_path / "host"
    host_repository = home / ".m2/repository"
    artifact = host_repository / "org/example/dependency.jar"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"host-cache")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(shutil, "which", lambda name: "mvn" if name == "mvn" else None)

    parent = tmp_path / "proof-run"
    parent.mkdir()
    observed = {}

    def run(argv, cwd, timeout, workdir, *, stdout_path, **kwargs):
        assert "--offline" in argv
        local_arg = next(arg for arg in argv if arg.startswith("-Dmaven.repo.local="))
        repository = Path(local_arg.split("=", 1)[1])
        repository.relative_to(parent)
        assert repository != host_repository
        assert (repository / "org/example/dependency.jar").read_bytes() == b"host-cache"
        (repository / "org/example/dependency.jar").write_bytes(b"trial-write")
        observed["repository"] = repository
        stdout_path.write_text("", encoding="utf-8")
        return {"exit_code": 0}

    monkeypatch.setattr(runtime_audit_process, "run_bounded_command", run)
    monkeypatch.setattr(
        runtime_audit_process,
        "validate_production_mutation_process",
        lambda process: True,
    )
    monkeypatch.setattr(e2e_proof, "_native_observation", lambda *args: "passed")
    result = e2e_proof._native_trial(
        parent,
        "baseline",
        {"ShippingTest.java": b"class ShippingTest {}"},
        {
            "language": "java",
            "test_path": "ShippingTest.java",
            "test_name": "testFree",
            "timeout_s": 10,
        },
    )

    assert result["observation"] == "passed", result
    assert observed["repository"].is_dir()
    assert artifact.read_bytes() == b"host-cache"


def test_private_maven_repository_rejects_cache_over_budget(tmp_path, monkeypatch):
    from factoryline import e2e_proof

    home = tmp_path / "host"
    (home / ".m2/repository").mkdir(parents=True)
    (home / ".m2/repository/cache.bin").write_bytes(b"too large")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(e2e_proof, "MAX_MAVEN_REPOSITORY_BYTES", 4)

    with pytest.raises(ValueError, match="isolated-copy limit"):
        e2e_proof._private_maven_repository(tmp_path, "baseline")


def test_private_maven_repository_rejects_entry_count_over_budget(
    tmp_path, monkeypatch
):
    from factoryline import e2e_proof

    home = tmp_path / "host"
    repository = home / ".m2/repository"
    repository.mkdir(parents=True)
    for index in range(3):
        (repository / f"entry-{index}.pom").write_text("", encoding="utf-8")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(e2e_proof, "MAX_MAVEN_REPOSITORY_ENTRIES", 2)

    with pytest.raises(ValueError, match="entry isolated-copy limit"):
        e2e_proof._private_maven_repository(tmp_path, "baseline")


def test_maven_cache_copy_rejects_changed_entry_identity():
    from factoryline.e2e_proof import _maven_windows_validate

    opened = {
        "volume": 1,
        "file_id": 2,
        "attributes": 32,
        "size": 8,
        "creation": 3,
        "write": 4,
        "change": 5,
    }
    enumerated = {**opened, "file_id": 9}

    with pytest.raises(ValueError, match="changed during isolated copy"):
        _maven_windows_validate(opened, False, enumerated, volume=1)


def test_maven_cache_copy_rejects_changed_entry_metadata():
    from factoryline.e2e_proof import _maven_windows_validate

    enumerated = {
        "volume": 1,
        "file_id": 2,
        "attributes": 32,
        "size": 8,
        "creation": 3,
        "write": 4,
        "change": 5,
    }
    opened = {**enumerated, "write": 6}

    with pytest.raises(ValueError, match="write"):
        _maven_windows_validate(opened, False, enumerated, volume=1)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX cache race check")
def test_maven_posix_repository_rejects_file_changed_after_stat(tmp_path, monkeypatch):
    import os

    from factoryline.e2e_proof import _maven_posix_repository

    source = tmp_path / "host" / ".m2" / "repository"
    source.mkdir(parents=True)
    cache_file = source / "sentinel.pom"
    cache_file.write_bytes(b"original")
    destination = tmp_path / "isolated"
    destination.mkdir()
    real_open = os.open
    changed = False

    def mutate_before_open(path, flags, *args, **kwargs):
        nonlocal changed
        if path == "sentinel.pom" and kwargs.get("dir_fd") is not None and not changed:
            changed = True
            cache_file.write_bytes(b"replaced")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", mutate_before_open)
    with pytest.raises(ValueError, match="changed during isolated copy"):
        _maven_posix_repository(source, destination)
    assert changed
    assert not tuple(destination.iterdir())


@pytest.mark.skipif(
    sys.platform != "win32", reason="Windows handle-relative path check"
)
def test_maven_windows_repository_rejects_ancestor_junction(tmp_path):
    import subprocess

    from factoryline.e2e_proof import _maven_windows_repository

    home = tmp_path / "home"
    home.mkdir()
    outside = tmp_path / "outside"
    (outside / "repository").mkdir(parents=True)
    (outside / "repository" / "sentinel.pom").write_text("sentinel", encoding="utf-8")
    junction = home / ".m2"
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
        check=True,
        capture_output=True,
        text=True,
    )
    destination = tmp_path / "isolated"
    destination.mkdir()

    try:
        with pytest.raises(ValueError, match="link"):
            _maven_windows_repository(junction / "repository", destination)
        assert not tuple(destination.iterdir())
    finally:
        junction.rmdir()


@pytest.mark.skipif(
    sys.platform != "win32", reason="Windows handle-relative race check"
)
def test_maven_windows_repository_rejects_file_changed_after_enumeration(
    tmp_path, monkeypatch
):
    from factoryline import e2e_proof

    source = tmp_path / "host" / ".m2" / "repository"
    source.mkdir(parents=True)
    cache_file = source / "sentinel.pom"
    cache_file.write_bytes(b"original")
    before = cache_file.stat()
    destination = tmp_path / "isolated"
    destination.mkdir()
    real_open = e2e_proof._maven_windows_open_relative
    changed = False

    def mutate_before_open(api, parent, name, directory, expected=None, volume=None):
        nonlocal changed
        if name == cache_file.name and not directory and not changed:
            changed = True
            cache_file.write_bytes(b"replaced")
            # A same-size write can land in the original filesystem clock tick.
            os.utime(
                cache_file,
                ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000),
            )
            assert cache_file.stat().st_mtime_ns != before.st_mtime_ns
            assert cache_file.stat().st_size == before.st_size
        return real_open(api, parent, name, directory, expected, volume)

    monkeypatch.setattr(e2e_proof, "_maven_windows_open_relative", mutate_before_open)
    with pytest.raises(ValueError, match="changed during isolated copy"):
        e2e_proof._maven_windows_repository(source, destination)
    assert changed
    assert not tuple(destination.iterdir())


@pytest.mark.skipif(sys.platform != "win32", reason="Windows handle-relative identity")
def test_maven_windows_repository_rejects_replaced_file_identity(tmp_path):
    from factoryline import e2e_proof

    api = e2e_proof._maven_windows_api()
    source = tmp_path / "sentinel.pom"
    source.write_bytes(b"original")
    replacement = tmp_path / "replacement.pom"
    replacement.write_bytes(b"replaced")
    handle, info = e2e_proof._maven_windows_open_root(api, tmp_path)
    try:
        expected = dict(e2e_proof._maven_windows_directory_entries(api, handle))[
            source.name
        ]
    finally:
        api["kernel"].CloseHandle(handle)
    # Windows may prohibit replacement while the directory handle is open.
    os.replace(replacement, source)
    handle, _ = e2e_proof._maven_windows_open_root(api, tmp_path)
    try:
        with pytest.raises(ValueError, match="file_id"):
            e2e_proof._maven_windows_open_relative(
                api, handle, source.name, False, expected, info["volume"]
            )
    finally:
        api["kernel"].CloseHandle(handle)


def test_java_native_trial_returns_incomplete_when_cache_exceeds_limit(
    tmp_path, monkeypatch
):
    import shutil

    from factoryline import e2e_proof, runtime_audit_process

    home = tmp_path / "host"
    cache_file = home / ".m2/repository/large.pom"
    cache_file.parent.mkdir(parents=True)
    cache_file.write_bytes(b"too large")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(shutil, "which", lambda name: "mvn")
    monkeypatch.setattr(e2e_proof, "MAX_MAVEN_REPOSITORY_BYTES", 1)
    monkeypatch.setattr(
        runtime_audit_process,
        "run_bounded_command",
        lambda *args, **kwargs: pytest.fail(
            "Maven must not run on an incomplete cache"
        ),
    )

    parent = tmp_path / "proof-run"
    parent.mkdir()
    row = e2e_proof._native_trial(
        parent,
        "baseline",
        {"ShippingTest.java": b"class ShippingTest {}"},
        {
            "language": "java",
            "test_path": "ShippingTest.java",
            "test_name": "testFree",
            "timeout_s": 10,
        },
    )

    assert row["observation"] == "incomplete"
    assert row["process"]["exit_code"] is None
    assert "byte isolated-copy limit" in row["process"]["isolation_error"]


def test_native_ruby_error_never_counts_as_assertion(tmp_path):
    from factoryline.e2e_proof import _native_observation

    manifest = {
        "language": "ruby",
        "test_name": "test_free",
        "test_path": "test/shipping_test.rb",
    }
    output = (
        "ShippingTest#test_free = 0.00 s = F\nFailure:\nShippingTest#test_free [test/shipping_test.rb:7]:\n"
        "Expected false to be truthy\n1 runs, 1 assertions, 1 failures, 0 errors, 0 skips"
    )
    assert _native_observation(manifest, output, tmp_path, tmp_path) == "assertion"
    assert (
        _native_observation(
            manifest, output.replace("0 errors", "1 errors"), tmp_path, tmp_path
        )
        == "incomplete"
    )


@pytest.mark.parametrize(
    "outcomes,expected",
    [
        ([("passed", 0), ("passed", 0), ("passed", 0)], "MISSED"),
        ([("passed", 0), ("incomplete", 1), ("passed", 0)], "INCOMPLETE"),
        ([("passed", 0), ("assertion", 1), ("incomplete", 1)], "INCOMPLETE"),
        ([("incomplete", None)], "INCOMPLETE"),
    ],
)
def test_reviewed_native_status_requires_complete_sequence(
    tmp_path, monkeypatch, outcomes, expected
):
    from factoryline import e2e_proof

    (tmp_path / "shipping.rb").write_text("def free(total)\n total >= 50\nend\n")
    (tmp_path / "shipping_test.rb").write_text("def test_free\n assert free(50)\nend\n")
    manifest = {
        "schema": "factory.native-mutant.v1",
        "language": "ruby",
        "source_path": "shipping.rb",
        "test_path": "shipping_test.rb",
        "test_name": "test_free",
        "original": "total >= 50",
        "replacement": "total > 50",
    }
    (tmp_path / "mutant.json").write_text(json.dumps(manifest))
    replies = iter(outcomes)

    def trial(parent, phase, files, manifest):
        observation, code = next(replies)
        assert (b"total > 50" in files["shipping.rb"]) == (phase == "mutant")
        return {
            "phase": phase,
            "observation": observation,
            "process": {"exit_code": code},
        }

    monkeypatch.setattr(e2e_proof, "_native_trial", trial)
    paths = ("shipping.rb", "shipping_test.rb")
    result = e2e_proof.run_native_first_proof(
        tmp_path, Path("mutant.json"), snapshot_paths=paths
    )
    assert result["status"] == expected
    assert result["snapshot_sha256"] == e2e_proof.native_snapshot_sha256(
        tmp_path, paths
    )
    assert Path(result["receipt_path"]).is_file()


@pytest.mark.parametrize(
    ("language", "suffix", "case", "expected"),
    [
        ("c", ".c", "caught", "CAUGHT"),
        ("cpp", ".cc", "caught", "CAUGHT"),
        ("cpp", ".cxx", "quiet", "INCOMPLETE"),
        ("c", ".c", "compile-error", "INCOMPLETE"),
        ("c", ".c", "missing", "INCOMPLETE"),
        ("c", ".c", "missed", "MISSED"),
    ],
)
def test_c_family_first_proof_rebuilds_named_trial(
    tmp_path, monkeypatch, language, suffix, case, expected
):
    from factoryline import e2e_proof, runtime_audit_process

    source, test = "shipping" + suffix, "shipping_test" + suffix
    (tmp_path / source).write_text(
        "int free_shipping(int total) { return total >= 50; }"
    )
    (tmp_path / test).write_text("int boundary(void) { return 0; }")
    manifest = dict(
        schema="factory.native-mutant.v1",
        language=language,
        source_path=source,
        test_path=test,
        test_name="boundary",
        original="total >= 50",
        replacement="total > 50",
    )
    (tmp_path / "review.json").write_text(json.dumps(manifest))
    monkeypatch.setattr(
        "shutil.which", lambda name: None if case == "missing" else name
    )
    builds, executions = set(), set()

    def bounded(
        argv,
        cwd,
        timeout,
        scratch,
        *,
        stdout_path=None,
        windows_compiler_discovery=False,
    ):
        mutant = cwd.name == "mutant"
        assert (b"total > 50" in (cwd / source).read_bytes()) == mutant
        if argv[0] in {"clang", "clang++"}:
            assert windows_compiler_discovery == (os.name == "nt")
            builds.add(cwd.name)
            assert argv[0] == ("clang" if language == "c" else "clang++")
            assert f"./{source}" in argv and f"./{test}" in argv
            assert "int status = boundary();" in Path(argv[-3]).read_text()
            if not (mutant and case == "compile-error"):
                Path(argv[-1]).write_bytes(cwd.name.encode())
            exit_code = int(mutant and case == "compile-error")
        else:
            assert windows_compiler_discovery is False
            executions.add(cwd.name)
            assert Path(argv[0]).read_bytes() == cwd.name.encode()
            exit_code = int(mutant and case != "missed")
            output = (
                ""
                if mutant and case == "quiet"
                else f"FACTORY_NATIVE_TEST boundary {exit_code}\n"
            )
            stdout_path.write_text(output)
        return {
            "exit_code": exit_code,
            "timed_out": False,
            "output_limit_exceeded": False,
            "cleanup_confirmed": True,
            "launch_error": False,
        }

    monkeypatch.setattr(runtime_audit_process, "run_bounded_command", bounded)
    result = e2e_proof.run_native_first_proof(
        tmp_path, Path("review.json"), snapshot_paths=(source, test)
    )
    assert result["status"] == expected
    if case == "missing":
        assert "clang unavailable" in result["reason"]
        assert builds == executions == set()
    else:
        assert builds == {"baseline", "mutant", "recheck"}
        assert executions == builds - ({"mutant"} if case == "compile-error" else set())
        assert all(row["build"]["cleanup_confirmed"] for row in result["phases"])
    assert b"total >= 50" in (tmp_path / source).read_bytes()


def test_rust_proof_reports_untracked_lockfile(tmp_path, capsys):
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src/lib.rs").write_text(
        "pub fn free(total: u32) -> bool { total >= 50 }\n", encoding="utf-8"
    )
    (tmp_path / "tests/shipping.rs").write_text(
        "#[test] fn boundary() { assert!(shipping::free(50)); }\n",
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "src", "tests"], check=True)
    (tmp_path / "mutant.json").write_text(
        json.dumps(
            {
                "schema": "factory.native-mutant.v1",
                "language": "rust",
                "source_path": "src/lib.rs",
                "test_path": "tests/shipping.rs",
                "test_name": "boundary",
                "original": "total >= 50",
                "replacement": "total > 50",
            }
        ),
        encoding="utf-8",
    )
    argv = ["first-proof", "--root", str(tmp_path), "--native-manifest", "mutant.json"]
    assert main(argv) == 2
    assert "requires a root Cargo.lock in the Git snapshot" in capsys.readouterr().out
    assert main([*argv, "--json"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert "then stage it" in result["reason"]
    assert result["phases"] == []


def test_read_native_manifest_rejects_paths_outside_the_project(tmp_path):
    from factoryline.e2e_proof import read_native_manifest

    manifest = dict(
        schema="factory.native-mutant.v1",
        language="go",
        source_path="../other.go",
        test_path="shipping_test.go",
        test_name="TestBoundary",
        original="n >= 50",
        replacement="n > 50",
    )
    (tmp_path / "review.json").write_text(json.dumps(manifest))
    (tmp_path / "shipping_test.go").write_text("package shipping")
    with pytest.raises(ValueError, match="invalid relative native source"):
        read_native_manifest(tmp_path, Path("review.json"))


def test_polyglot_mutation_flips_support_strict_equality_and_logical_operators(
    tmp_path: Path,
) -> None:
    from factoryline.e2e_proof import read_native_manifest

    (tmp_path / "shipping.php").write_text(
        "<?php\nfunction free($a, $b) { return $a === 50 && $b !== 0; }\n",
        encoding="utf-8",
    )
    (tmp_path / "ShippingTest.php").write_text(
        "<?php\nclass ShippingTest { function testFree() {} }\n",
        encoding="utf-8",
    )
    for original, replacement in (
        ("$a === 50", "$a !== 50"),
        ("$a === 50 && $b !== 0", "$a === 50 || $b !== 0"),
    ):
        manifest = {
            "schema": "factory.native-mutant.v1",
            "language": "php",
            "source_path": "shipping.php",
            "test_path": "ShippingTest.php",
            "test_name": "testFree",
            "original": original,
            "replacement": replacement,
        }
        (tmp_path / "mutant.json").write_text(json.dumps(manifest), encoding="utf-8")
        _, parsed = read_native_manifest(tmp_path, Path("mutant.json"))
        assert parsed["replacement"] == replacement


def test_polyglot_go_java_php_ruby_and_typescript_accuracy(
    tmp_path: Path, monkeypatch
) -> None:
    import shutil
    from factoryline.adoption import (
        AdoptionError,
        _read_reviewed_typescript_manifest,
        _reviewed_typescript_mutant,
    )
    from factoryline.e2e_proof import (
        _native_command,
        _native_files,
        _native_go_observation,
        _native_inputs_digest,
        _native_ruby_observation,
        _native_xml_result,
        native_snapshot_sha256,
    )

    # Go: non-JSON compile output -> incomplete; assert/require/Fail -> assertion; -vet=off present
    go_test = tmp_path / "shipping_test.go"
    go_test.write_text(
        "package shipping\nfunc TestFree(t *testing.T) {\n"
        "    assert.Equal(t, true, Free(50))\n"
        "    t.FailNow()\n"
        "}\n",
        encoding="utf-8",
    )
    assert (
        _native_go_observation(
            "syntax error: unexpected }", tmp_path, Path("shipping_test.go"), "TestFree"
        )
        == "incomplete"
    )
    go_fail_assert = "\n".join(
        json.dumps(row)
        for row in (
            {
                "Test": "TestFree",
                "Action": "output",
                "Output": "    shipping_test.go:3: not equal\n",
            },
            {"Test": "TestFree", "Action": "fail"},
        )
    )
    assert (
        _native_go_observation(
            go_fail_assert, tmp_path, Path("shipping_test.go"), "TestFree"
        )
        == "assertion"
    )
    go_fail_panic = "\n".join(
        json.dumps(row)
        for row in (
            {
                "Test": "TestFree",
                "Action": "output",
                "Output": "panic: nil pointer\n    shipping_test.go:3: boom\n",
            },
            {"Test": "TestFree", "Action": "fail"},
        )
    )
    assert (
        _native_go_observation(
            go_fail_panic, tmp_path, Path("shipping_test.go"), "TestFree"
        )
        == "incomplete"
    )
    monkeypatch.setattr(shutil, "which", lambda name: name)
    go_cmd = _native_command(
        {"language": "go", "test_path": "shipping_test.go", "test_name": "TestFree"},
        tmp_path,
    )
    assert "-vet=off" in go_cmd

    # Java JUnit 5 empty-paren method name & AssertJError
    surefire = tmp_path / "target/surefire-reports"
    surefire.mkdir(parents=True)
    (surefire / "TEST-ShippingTest.xml").write_text(
        '<testsuite><testcase classname="ShippingTest" name="testFree()">'
        '<failure type="org.assertj.core.error.AssertJError"/></testcase></testsuite>',
        encoding="utf-8",
    )
    assert (
        _native_xml_result(
            "java", tmp_path, tmp_path, Path("ShippingTest.java"), "testFree"
        )
        == "assertion"
    )

    # PHP PHPUnit 10+ empty type with "Failed asserting that"
    (tmp_path / "result.xml").write_text(
        '<testsuite><testcase classname="ShippingTest" name="testFree">'
        '<failure message="Failed asserting that false is true.">Failed asserting that false is true.</failure>'
        "</testcase></testsuite>",
        encoding="utf-8",
    )
    assert (
        _native_xml_result(
            "php", tmp_path, tmp_path, Path("ShippingTest.php"), "testFree"
        )
        == "assertion"
    )

    # Ruby CRLF output
    ruby_crlf = (
        "ShippingTest#test_free = 0.00 s = F\r\n"
        "Failure:\r\nShippingTest#test_free [shipping_test.rb:7]:\r\n"
        "Expected false to be truthy\r\n"
        "1 runs, 1 assertions, 1 failures, 0 errors, 0 skips\r\n"
    )
    assert (
        _native_ruby_observation(ruby_crlf, Path("shipping_test.rb"), "test_free")
        == "assertion"
    )

    # Streamed native_snapshot_sha256 parity
    paths = ("shipping_test.go", "result.xml")
    assert native_snapshot_sha256(tmp_path, paths) == _native_inputs_digest(
        _native_files(tmp_path, paths)
    )

    # TypeScript structured errors for invalid JSON and missing path
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(AdoptionError) as exc:
        _read_reviewed_typescript_manifest(bad_json)
    assert exc.value.code == "E_FIRST_PROOF_TS_MANIFEST"

    with pytest.raises(AdoptionError) as exc2:
        _reviewed_typescript_mutant(
            tmp_path,
            {"schema": "forgeline.typescript_mutants.v1", "mutants": [{}]},
        )
    assert exc2.value.code == "E_FIRST_PROOF_TS_MANIFEST"


# Consolidated tests from tests/test_e2e_proof.py

HEAD_SHA = "abcdefabcdefabcdefabcdefabcdefabcdefabcd"


def _plan(root: Path, *, deep: bool = False) -> Path:
    item = {
        "id": "auth-flow" if deep else "service-flow",
        "paths": ["src/auth.py" if deep else "src/service.py"],
        "test_paths": ["tests/test_auth.py" if deep else "tests/test_service.py"],
        "review_tier": "deep" if deep else "standard",
    }
    if deep:
        item["review_owner"] = "security-owner"
    plan = {
        "schema": "factory.agent_plan.v1",
        "provider": "generic",
        "plan_id": "AAP-42",
        "approval": {"state": "approved", "approved_by": "Engineering Lead"},
        "items": [item],
    }
    path = root / "agent-plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return path


def _files(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }


def test_plan_review_prioritizes_unplanned_paths_and_opens_deterministic_proof_debt(
    tmp_path: Path,
) -> None:
    plan = _plan(tmp_path)
    before = _files(tmp_path)

    review = review_plan_proof(
        tmp_path, plan, changed=["src/service.py", "src/secret.py"]
    )

    assert review["schema"] == "factory.plan_proof_review.v1"
    assert {
        "PLAN_TO_PROOF_UNPLANNED_PATH_PRIORITY",
        "PLAN_TO_PROOF_DECLARED_TEST_EXACT",
        "PLAN_TO_PROOF_DEEP_REVIEW_ROUTED",
        "PLAN_TO_PROOF_INVALID_REJECTED",
    }.issubset(review["markers"])
    assert review["findings"][0]["kind"] == "unplanned_changed_path"
    assert review["next_action"]["action"] == "reconcile_unplanned_change"
    assert review["alignment"]["unplanned_changed_paths"] == ["src/secret.py"]
    assert review["proof_debt"]["schema"] == "factory.proof_debt.v1"
    assert review["proof_debt"]["state"] == "open"
    assert review["proof_debt"]["items"][0]["kind"] == "unplanned_changed_path"
    assert "agent plan as complete" not in review["review_markdown"].lower()
    assert _files(tmp_path) == before


def test_plan_review_requires_declared_test_change_without_claiming_execution(
    tmp_path: Path,
) -> None:
    plan = _plan(tmp_path)

    review = review_plan_proof(tmp_path, plan, changed=["src/service.py"])

    finding = next(
        item
        for item in review["findings"]
        if item["kind"] == "declared_test_path_missing"
    )
    assert finding["facts"]["test_paths"] == ["tests/test_service.py"]
    assert review["next_action"]["action"] == "provide_declared_test_change"
    assert "test executed" not in review["review_markdown"].lower()
    assert "not evidence" in review["scope_limits"][1].lower()


def test_deep_plan_review_routes_to_named_human_without_claiming_completed_review(
    tmp_path: Path,
) -> None:
    plan = _plan(tmp_path, deep=True)

    review = review_plan_proof(
        tmp_path, plan, changed=["src/auth.py", "tests/test_auth.py"]
    )

    finding = next(
        item
        for item in review["findings"]
        if item["kind"] == "named_human_review_required"
    )
    assert finding["facts"]["review_owner"] == "security-owner"
    assert review["next_action"]["action"] == "route_to_named_reviewer"
    assert "completed human review" not in review["review_markdown"].lower()


@pytest.mark.parametrize(
    "mutator",
    [
        lambda payload: payload.__setitem__("extra", True),
        lambda payload: payload["approval"].__setitem__("state", "draft"),
        lambda payload: payload["items"].append(dict(payload["items"][0])),
        lambda payload: payload["items"][0].__setitem__("paths", ["../escape.py"]),
    ],
)
def test_plan_validation_rejects_malformed_or_unapproved_inputs_before_artifacts(
    tmp_path: Path, mutator
) -> None:
    plan_path = _plan(tmp_path)
    payload = json.loads(plan_path.read_text(encoding="utf-8"))
    mutator(payload)
    malformed = tmp_path / "malformed.json"
    malformed.write_text(json.dumps(payload), encoding="utf-8")
    out_dir = tmp_path / "out"

    with pytest.raises(PlanProofReviewError) as exc:
        review_plan_proof(tmp_path, malformed, changed=["src/service.py"])

    assert exc.value.code == "PLAN_TO_PROOF_PLAN_INVALID"
    assert not out_dir.exists()


def test_plan_review_writes_only_explicit_artifacts_and_rejects_tampered_payload(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    plan = _plan(workspace)
    review = review_plan_proof(
        workspace, plan, changed=["src/service.py", "tests/test_service.py"]
    )
    before = _files(workspace)
    artifacts = write_plan_proof_review_artifacts(review, tmp_path / "packet")

    assert artifacts["marker"] == "PLAN_TO_PROOF_ARTIFACTS_WRITTEN"
    assert set(artifacts["paths"]) == {"json", "markdown", "mermaid"}
    assert all(Path(path).is_file() for path in artifacts["paths"].values())
    assert _files(workspace) == before
    review["next_action"]["action"] = "tampered"
    with pytest.raises(PlanProofReviewError) as exc:
        write_plan_proof_review_artifacts(review, tmp_path / "tampered")
    assert exc.value.code == "PLAN_TO_PROOF_REVIEW_INVALID"


def test_github_plan_review_is_sha_bound_neutral_and_uses_existing_stable_marker(
    tmp_path: Path,
) -> None:
    plan = _plan(tmp_path)
    review = review_plan_proof(
        tmp_path, plan, changed=["src/service.py", "tests/test_service.py"]
    )
    payload = render_github_plan_proof_review(review, HEAD_SHA)

    assert payload["schema"] == "factory.github_plan_proof_review.v1"
    assert payload["head_sha"] == HEAD_SHA
    assert {
        "GITHUB_PLAN_PROOF_REVIEW_CHECK_ADVISORY",
        "GITHUB_PLAN_PROOF_REVIEW_WORKFLOW_SCOPED",
    }.issubset(payload["markers"])
    assert payload["check"]["name"] == "FactoryLine / Proof Review"
    assert payload["check"]["conclusion"] == "neutral"
    assert "<!-- factoryline-proof-review -->" in payload["github_comment"]
    assert "CodeRabbit" not in payload["github_comment"]
    assert payload["proof_debt"] == review["proof_debt"]
    assert (
        render_github_plan_proof_review(review, HEAD_SHA)["payload_sha256"]
        == payload["payload_sha256"]
    )
    with pytest.raises(GitHubPlanProofReviewError):
        render_github_plan_proof_review(review, "ABC")


def test_github_plan_review_artifacts_and_cli_are_local_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = _plan(tmp_path)
    payload = compile_github_plan_proof_review(
        tmp_path,
        plan,
        changed=["src/service.py", "tests/test_service.py"],
        head_sha=HEAD_SHA,
    )
    artifacts = write_github_plan_proof_review_artifacts(
        payload, tmp_path / "github-packet"
    )

    assert artifacts["marker"] == "GITHUB_PLAN_PROOF_REVIEW_ARTIFACTS_WRITTEN"
    payload["github_comment"] = "tampered"
    with pytest.raises(GitHubPlanProofReviewError):
        write_github_plan_proof_review_artifacts(
            payload, tmp_path / "tampered-github-packet"
        )
    assert (
        main(
            [
                "plan",
                "verify",
                "--root",
                str(tmp_path),
                "--plan",
                str(plan),
                "--changed",
                "src/service.py",
                "--json",
            ]
        )
        == 0
    )
    cli = json.loads(capsys.readouterr().out)
    assert cli["schema"] == "factory.plan_proof_review.v1"
    assert (
        main(
            [
                "github",
                "plan-proof-review",
                "--root",
                str(tmp_path),
                "--plan",
                str(plan),
                "--changed",
                "src/service.py",
                "--head-sha",
                HEAD_SHA,
                "--json",
            ]
        )
        == 0
    )
    github = json.loads(capsys.readouterr().out)
    assert github["schema"] == "factory.github_plan_proof_review.v1"
    assert github["check"]["conclusion"] == "neutral"


def test_agent_plan_canonicalization_preserves_required_human_approval() -> None:
    plan = {
        "schema": "factory.agent_plan.v1",
        "provider": "blitzy",
        "plan_id": "AAP-9",
        "approval": {"state": "approved", "approved_by": "Ari"},
        "items": [
            {
                "id": "one",
                "paths": ["src/a.py"],
                "test_paths": [],
                "review_tier": "light",
            }
        ],
    }
    normalized = validate_agent_plan(plan)

    assert normalized == plan | {"items": [plan["items"][0] | {"review_owner": None}]}


# --- Merged from test_proof_delta.py; test definitions and fixtures retained ---


def _candidate(
    root: Path,
    name: str,
    mission: dict,
    diff: str,
    evidence_name: str,
    evidence_text: str = "proof",
) -> Path:
    evidence = root / evidence_name
    evidence.write_text(evidence_text, encoding="utf-8")
    path = root / name
    path.write_text(
        json.dumps(
            {
                "schema": "factory.mission.candidate.v1",
                "mission_id": mission["id"],
                "candidate": {
                    "diff_sha256": diff,
                    "changed_paths": ["src/approval.py"],
                },
                "evidence": [
                    {
                        "path": evidence_name,
                        "sha256": sha256(evidence.read_bytes()).hexdigest(),
                        "kind": "counterexample",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def _failure(root: Path, mission: dict) -> Path:
    return _receipt(
        root, "failure.json", "factory.mission.validation-failure.v1", mission["id"]
    )


def test_proof_delta_requires_changed_candidate_and_new_evidence(
    tmp_path: Path,
) -> None:
    mission = _pipeline(tmp_path)
    before = _candidate(tmp_path, "before.json", mission, "a" * 64, "before.txt")
    after = _candidate(tmp_path, "after.json", mission, "b" * 64, "after.txt")
    receipt = tmp_path / ".factory" / "proof-deltas" / "approval.json"

    result = create_proof_delta(
        tmp_path,
        Path(mission["path"]),
        before,
        after,
        _failure(tmp_path, mission),
        mission["completion_contract"]["criteria"][0]["id"],
        receipt,
    )

    assert result["marker"] == "PROOF_DELTA_ADVANCE"
    verified = verify_proof_delta(tmp_path, receipt)
    assert verified["valid"] is True
    assert verified["eligible"] is True
    assert verified["new_evidence"][0]["path"] == "after.txt"
    assert all(value is False for value in verified["authority"].values())


def test_proof_delta_halts_without_evidence_gain(tmp_path: Path) -> None:
    mission = _pipeline(tmp_path)
    before = _candidate(tmp_path, "before.json", mission, "a" * 64, "same.txt")
    after = _candidate(tmp_path, "after.json", mission, "b" * 64, "same.txt")
    receipt = tmp_path / ".factory" / "proof-deltas" / "halt.json"

    result = create_proof_delta(
        tmp_path,
        Path(mission["path"]),
        before,
        after,
        _failure(tmp_path, mission),
        mission["completion_contract"]["criteria"][0]["id"],
        receipt,
    )

    assert result["marker"] == "PROOF_DELTA_NO_EVIDENCE_GAIN"
    assert verify_proof_delta(tmp_path, receipt)["eligible"] is False
    assert proof_delta_status(tmp_path)["marker"] == "PROOF_DELTA_NO_EVIDENCE_GAIN"


def test_mission_graph_blocks_legacy_or_no_gain_retry(tmp_path: Path) -> None:
    mission = _pipeline(tmp_path)
    apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "approve",
        "mission-owner",
        "owner",
        "approve",
        _approve(tmp_path, mission),
    )
    before = _candidate(tmp_path, "before.json", mission, "a" * 64, "same.txt")
    apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "candidate_ready",
        "worker",
        "worker",
        "candidate",
        before,
    )
    failure = _failure(tmp_path, mission)
    criterion_id = mission["completion_contract"]["criteria"][0]["id"]
    apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "validation_failed",
        "verifier",
        "validator",
        "failure",
        failure,
        {"criterion_id": criterion_id},
    )
    legacy = _receipt(
        tmp_path, "legacy-retry.json", "factory.mission.retry.v1", mission["id"]
    )
    with pytest.raises(MissionGraphError, match="MISSION_GRAPH_PROOF_DELTA_REQUIRED"):
        apply_mission_event(
            Path(mission["path"]),
            tmp_path,
            "retry",
            "mission-owner",
            "owner",
            "legacy",
            legacy,
            {"fresh_context": True},
        )

    after = _candidate(tmp_path, "after.json", mission, "b" * 64, "same.txt")
    delta = tmp_path / ".factory" / "proof-deltas" / "halt.json"
    create_proof_delta(
        tmp_path, Path(mission["path"]), before, after, failure, criterion_id, delta
    )
    with pytest.raises(MissionGraphError, match="MISSION_GRAPH_NO_EVIDENCE_GAIN"):
        apply_mission_event(
            Path(mission["path"]),
            tmp_path,
            "retry",
            "mission-owner",
            "owner",
            "halt",
            delta,
            {"fresh_context": True},
        )


def test_proof_delta_rejects_tampered_receipt(tmp_path: Path) -> None:
    mission = _pipeline(tmp_path)
    before = _candidate(tmp_path, "before.json", mission, "a" * 64, "before.txt")
    after = _candidate(tmp_path, "after.json", mission, "b" * 64, "after.txt")
    receipt = tmp_path / ".factory" / "proof-deltas" / "tampered.json"
    create_proof_delta(
        tmp_path,
        Path(mission["path"]),
        before,
        after,
        _failure(tmp_path, mission),
        mission["completion_contract"]["criteria"][0]["id"],
        receipt,
    )
    value = json.loads(receipt.read_text(encoding="utf-8"))
    value["criterion_id"] = "wrong"
    receipt.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ProofDeltaError, match="PROOF_DELTA_INTEGRITY_INVALID"):
        verify_proof_delta(tmp_path, receipt)


# Consolidated tests from tests/test_e2e_proof.py

AGENT = {
    "schema": "factory.agent-identity.v1",
    "subject": "worker-alpha",
    "provider": "local",
    "model": "model-a",
}
REVISION = "a" * 40


def _sha(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()


def _write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def _oracle(root: Path) -> Path:
    intent = root / "briefs" / "intent.md"
    intent.parent.mkdir(parents=True, exist_ok=True)
    intent.write_text("Restore must never create a duplicate charge.", encoding="utf-8")
    handoff = capture_intent_handoff(
        root, intent, AGENT, "restore", Path(".factory/oracles/handoffs/restore.json")
    )
    rules = {
        "requirements": [
            {
                "id": "restore",
                "statement": "Restore succeeds for an entitled account.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "forbidden_behaviors": [
            {
                "id": "double-charge",
                "statement": "Restore never creates a new charge.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "gates": [
            {
                "id": "restore-rate",
                "statement": "Restore evidence meets the approved floor.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
                "comparison": "gte",
                "value": 95,
            }
        ],
        "exceptions": [
            {
                "id": "none",
                "statement": "No exception is approved.",
                "origin": "human_confirmed",
                "effect": "advisory",
                "source_id": "original-intent",
                "critical": False,
            }
        ],
        "negative_cases": [
            {
                "id": "expired",
                "statement": "Expired access must not restore paid access.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "invariants": [
            {
                "id": "revision",
                "statement": "Evidence binds to the reviewed revision.",
                "origin": "trusted_source",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "tests": [
            {
                "id": "restore-flow",
                "statement": "The restore test fails if expired access is accepted.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
                "path": "tests/test_restore.py",
            }
        ],
    }
    payload = {
        "schema": "factory.oracle-contract-input.v1",
        "id": "restore-audit",
        "version": 1,
        "approved_by": "Release Owner",
        "approval_rationale": "The owner reviewed the exact restoration safety boundary.",
        "scope_paths": ["."],
        "handoff": handoff["path"],
        "sources": [],
        **rules,
    }
    source = _write(root / "oracle-input.json", payload)
    return (
        root
        / seal_oracle_contract(
            root, source, Path(".factory/oracles/contracts/restore.json")
        )["path"]
    )


def _evidence(root: Path) -> Path:
    core = {
        "schema": "factory.test-evidence.v1",
        "marker": "TEST_EVIDENCE_READY",
        "candidate": {"source_commit": REVISION},
        "result": "declared local evidence",
    }
    return _write(root / "evidence.json", {**core, "receipt_sha256": _sha(core)})


def _input(root: Path, oracle: Path, evidence: Path) -> Path:
    payload = {
        "schema": "factory.proof-continuity-contract-input.v1",
        "id": "restore-senior-audit",
        "subject": {
            "repository": "zrk222/example",
            "revision": REVISION,
            "scope": "services/billing",
        },
        "oracle_contract": oracle.relative_to(root).as_posix(),
        "evidence": [
            {
                "id": "restore-evidence",
                "kind": "test",
                "path": evidence.relative_to(root).as_posix(),
                "schema": "factory.test-evidence.v1",
                "marker": "TEST_EVIDENCE_READY",
                "sha_field": "receipt_sha256",
            }
        ],
        "obligations": [
            {
                "id": "restore-proof",
                "source_id": "original-intent",
                "requirement_id": "restore",
                "forbidden_behavior_id": "double-charge",
                "gate_id": "restore-rate",
                "test_id": "restore-flow",
                "evidence_id": "restore-evidence",
            }
        ],
        "approved_by": "Release Owner",
        "approval_rationale": "A senior review bound the release evidence to the approved source chain.",
        "autonomy": "supervised",
    }
    return _write(root / "continuity-input.json", payload)


def test_proof_continuity_seals_a_repository_level_chain_and_projects_graph_mcp(
    tmp_path: Path,
) -> None:
    oracle = _oracle(tmp_path)
    evidence = _evidence(tmp_path)
    receipt = seal_proof_continuity(
        tmp_path,
        _input(tmp_path, oracle, evidence),
        Path(".factory/proof-continuity/contracts/restore.json"),
    )

    assert receipt["marker"] == "PROOF_CONTINUITY_SEALED"
    assert receipt["subject"]["repository"] == "zrk222/example"
    assert receipt["autonomy"]["automatic_release"] is False
    assert receipt["obligations"][0]["test_id"] == "restore-flow"
    graph = graph_ops_snapshot(tmp_path)
    assert graph["facts"]["proof_continuity_contract_count"] == 1
    assert graph["facts"]["proof_continuity_active_contract_count"] == 1
    assert any(node["kind"] == "proof_continuity_audit" for node in graph["nodes"])
    mcp = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "factory.proof_continuity_status", "arguments": {}},
        },
        tmp_path,
    )
    status = json.loads(mcp["result"]["content"][0]["text"])
    assert status["marker"] == "MCP_PROOF_CONTINUITY_READ_ONLY"
    assert status["status"]["contract_count"] == 1


def test_proof_continuity_reopens_on_later_contradiction_and_demands_supervision(
    tmp_path: Path,
) -> None:
    oracle = _oracle(tmp_path)
    evidence = _evidence(tmp_path)
    contract = seal_proof_continuity(
        tmp_path,
        _input(tmp_path, oracle, evidence),
        Path(".factory/proof-continuity/contracts/restore.json"),
    )
    later = tmp_path / "runtime-observation.log"
    later.write_text("duplicate charge observed", encoding="utf-8")
    observed = _write(
        tmp_path / "observation.json",
        {
            "schema": "factory.proof-continuity-observation-input.v1",
            "id": "duplicate-charge",
            "contract_sha256": contract["receipt_sha256"],
            "obligation_id": "restore-proof",
            "outcome": "contradicted",
            "kind": "runtime",
            "evidence_path": "runtime-observation.log",
            "evidence_sha256": hashlib.sha256(later.read_bytes()).hexdigest(),
            "observed_at": "2026-09-03T12:00:00Z",
            "reviewed_by": "Release Owner",
            "consequence": "Charge boundary needs a named remediation review.",
        },
    )
    receipt = record_proof_continuity_observation(
        tmp_path,
        Path(contract["path"]),
        observed,
        Path(".factory/proof-continuity/observations/duplicate-charge.json"),
    )

    assert receipt["marker"] == "E_PROOF_CONTINUITY_REOPENED"
    assert receipt["verdict"] == "BLOCKED"
    assert receipt["incident"] == {
        "open": True,
        "failure_class": "proof_continuity_contradiction",
        "required_next_action": "named_human_review",
        "autonomy_mode": "supervised",
    }
    projection = proof_continuity_projection(tmp_path)
    assert projection["active_contract_count"] == 0
    assert projection["reopened_count"] == 1
    assert graph_ops_snapshot(tmp_path)["facts"]["proof_continuity_reopened_count"] == 1


def test_proof_continuity_rejects_agent_provenance_gaps_stale_evidence_and_unknown_obligations(
    tmp_path: Path,
) -> None:
    oracle = _oracle(tmp_path)
    evidence = _evidence(tmp_path)
    contract_input = _input(tmp_path, oracle, evidence)
    value = json.loads(contract_input.read_text(encoding="utf-8"))
    value["obligations"][0]["gate_id"] = "missing"
    _write(contract_input, value)
    with pytest.raises(ProofContinuityError) as missing:
        seal_proof_continuity(
            tmp_path,
            contract_input,
            Path(".factory/proof-continuity/contracts/rejected.json"),
        )
    assert missing.value.code == "PROOF_CONTINUITY_CHAIN_INVALID"
    contract_input = _input(tmp_path, oracle, evidence)
    value = json.loads(contract_input.read_text(encoding="utf-8"))
    value["subject"]["revision"] = "b" * 40
    _write(contract_input, value)
    with pytest.raises(ProofContinuityError) as stale:
        seal_proof_continuity(
            tmp_path,
            contract_input,
            Path(".factory/proof-continuity/contracts/revision-mismatch.json"),
        )
    assert stale.value.code == "PROOF_CONTINUITY_EVIDENCE_REVISION_MISMATCH"


def test_proof_continuity_cli_keeps_observation_and_status_local(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    oracle = _oracle(tmp_path)
    evidence = _evidence(tmp_path)
    source = _input(tmp_path, oracle, evidence)
    assert (
        main(
            [
                "proof-continuity",
                "seal",
                "--root",
                str(tmp_path),
                "--input",
                str(source),
                "--out",
                ".factory/proof-continuity/contracts/cli.json",
                "--json",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["marker"] == "PROOF_CONTINUITY_SEALED"
    assert main(["proof-continuity", "status", "--root", str(tmp_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["marker"] == "PROOF_CONTINUITY_READ_ONLY"


@pytest.mark.parametrize("invalid", ['{"k":0,"k":1}', '{"k":1e999}', "[]" * 9000])
def test_interchange_main_refuses_ambiguous_or_unbounded_cards(
    tmp_path, invalid, capsys
):
    from scripts.verify_release_preflight import interchange_main

    card = tmp_path / "card.json"
    card.write_text(invalid, encoding="utf-8")
    assert (
        interchange_main("proof-card", [str(card), "--expected-sha256", _sha({})]) == 1
    )
    output = capsys.readouterr()
    assert output.err and not output.out and invalid not in output.err


def test_first_proof_card_is_portable_without_installing_factory(tmp_path):
    import subprocess
    import sys
    import shutil

    root = Path(__file__).resolve().parents[1]
    tool = shutil.copy(root / "scripts/verify_release_preflight.py", tmp_path)
    card = json.loads(
        (root / "docs/assets/first-proof-demo-proof-card.json").read_bytes()
    )
    path = tmp_path / "card.json"

    def verify(value, pin):
        path.write_text(json.dumps(value), encoding="utf8")
        return subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                tool,
                "proof-card",
                str(path),
                "--expected-sha256",
                pin,
            ],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )

    pin = card.pop("card_sha256")
    assert _sha(card) == pin
    sealed = dict(card, card_sha256=pin)
    result = verify(sealed, pin)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == dict(
        verdict="CARD_DIGEST_MATCH",
        authority="none",
        card_sha256=pin,
        outcome="HOLLOW_TEST_DETECTED",
    )
    assert verify(sealed, "0" * 64).returncode == 1
    for edited in [
        dict(card, positive_check_passed=False),
        dict(card, authority=dict(card["authority"], merge=True)),
        dict(card, privacy=dict(card["privacy"], contains_paths=0)),
        dict(card, logs="do not echo"),
        dict(card, source_receipt_sha256=int("1" * 64)),
    ]:
        forged = _sha(edited)
        refused = verify(dict(edited, card_sha256=forged), forged)
        assert (
            refused.returncode == 1
            and not refused.stdout
            and "do not echo" not in refused.stderr
        )


def test_portable_history_preserves_receipts_and_fails_closed(tmp_path, capsys):
    from scripts import verify_release_preflight as verifier

    contract = seal_proof_continuity(
        tmp_path,
        _input(tmp_path, _oracle(tmp_path), _evidence(tmp_path)),
        Path("contract.json"),
    )
    evidence = tmp_path / "later.log"
    evidence.write_bytes(b"observed locally")
    paths = []
    for index, outcome in enumerate(("confirmed", "contradicted"), 1):
        observation_input = _write(
            tmp_path / f"input-{index}.json",
            {
                "schema": "factory.proof-continuity-observation-input.v1",
                "id": f"observation-{index}",
                "contract_sha256": contract["receipt_sha256"],
                "obligation_id": "restore-proof",
                "outcome": outcome,
                "kind": "runtime",
                "evidence_path": evidence.name,
                "evidence_sha256": hashlib.sha256(evidence.read_bytes()).hexdigest(),
                "observed_at": "2026-09-03T12:00:00Z",
                "reviewed_by": "Release Owner",
                "consequence": "Review local evidence.",
            },
        )
        output = Path(f"receipt-{index}.json")
        record_proof_continuity_observation(
            tmp_path, Path("contract.json"), observation_input, output
        )
        paths.append(str(tmp_path / output))

    history = tmp_path / "history.json"
    export = [
        "continuity-history",
        "export",
        str(tmp_path / "contract.json"),
        *paths,
        "--out",
        str(history),
    ]
    assert verifier.main(export) == 0
    pinned = json.loads(capsys.readouterr().out)["history_sha256"]
    verify = ["continuity-history", "verify", str(history), "--expected-sha256"]
    assert verifier.main([*verify, pinned]) == 0
    assert json.loads(capsys.readouterr().out)["observation_count"] == 2
    assert verifier.main(export) == 1

    original = history.read_bytes()
    history.write_bytes(original + b" ")
    assert verifier.main([*verify, pinned]) == 1
    assert "independently supplied" in capsys.readouterr().err
    payload = json.loads(original)
    first, second = payload["observations"]
    assert second["receipt"]["marker"] == "E_PROOF_CONTINUITY_REOPENED"

    malformed = {
        **second["receipt"],
        "marker": "PROOF_CONTINUITY_OBSERVATION_CONFIRMED",
    }
    malformed.pop("receipt_sha256")
    malformed["receipt_sha256"] = _sha(malformed)
    for observations, error in (
        ([], "requires 1 through 200"),
        ([first, {**second, "receipt": malformed}], "marker"),
        ([second, first], "order mismatch"),
        ([second], "observation gap"),
        ([first, {**second, "receipt": first["receipt"]}], "duplicate"),
        (
            [first, {**second, "receipt": {**second["receipt"], "verdict": "PASS"}}],
            "seal",
        ),
    ):
        _write(history, {**payload, "observations": observations})
        new_digest = hashlib.sha256(history.read_bytes()).hexdigest()
        assert verifier.main([*verify, new_digest]) == 1
        assert error in capsys.readouterr().err

    _write(history, {**payload, "observations": [first]})
    assert verifier.main([*verify, pinned]) == 1
    assert verifier.main([*verify, "not-a-digest"]) == 1
    assert "64-digit hexadecimal" in capsys.readouterr().err


# Consolidated tests from tests/test_e2e_proof.py


def _workspace(tmp_path):
    source = tmp_path / "src" / "app.py"
    source.parent.mkdir(parents=True)
    source.write_text("print('verified')\n", encoding="utf-8")
    output = tmp_path / "dist" / "result.json"
    output.parent.mkdir()
    output.write_text('{"passed":true}\n', encoding="utf-8")
    gate = {
        "name": "python-tests",
        "command": ["python", "-m", "pytest", "-q"],
        "inputs": ["src/app.py"],
        "outputs": ["dist/result.json"],
        "relevant_paths": ["src"],
        "safe_to_skip": True,
        "read_only": True,
        "toolchain": {"python": "3.11.9", "pytest": "9.0.2"},
        "environment": {"os": "windows", "arch": "x64"},
    }
    return source, output, gate


def _manifest_proof_reuse(gate):
    return {"schema": "factory.proof-request.v1", "gates": [gate]}


@pytest.mark.parametrize("row", [None, "artifact", 42, [], True])
@pytest.mark.parametrize("field", ["inputs", "outputs"])
def test_malformed_artifact_rows_reject_without_crashing(tmp_path, row, field):
    from pathlib import Path

    _, _, gate = _workspace(tmp_path)
    saved = record_proof(tmp_path, gate, elapsed_ms=100)
    path = Path(saved["receipt"])
    payload = json.loads(path.read_text())
    payload[field] = [row]
    path.write_text(json.dumps(payload))
    result = verify_proof_receipt(tmp_path, path)
    assert result["valid"] is False
    assert any("artifact row must be an object" in error for error in result["errors"])


def test_proof_key_is_stable_and_changes_with_input(tmp_path):
    source, _, gate = _workspace(tmp_path)
    facts = proof_facts(tmp_path, gate)
    assert facts["command_sha256"] and "command" not in facts
    assert gate["command"] != facts.get("command")
    first = proof_key(tmp_path, gate)
    assert first == proof_key(tmp_path, gate)
    source.write_text("print('changed')\n", encoding="utf-8")
    assert proof_key(tmp_path, gate) != first


def test_deleted_proof_input_goes_stale_when_reintroduced(tmp_path):
    from factoryline.graph_ops import graph_ops_impact

    _, _, gate = _workspace(tmp_path)
    deleted = "src/aaa-legacy.py"
    gate["absent_inputs"] = [deleted]
    receipt = record_proof(tmp_path, gate, elapsed_ms=100)
    assert {"path": deleted, "absent": True} in receipt["inputs"]
    impact = graph_ops_impact(tmp_path, [deleted, "unrelated.py"])
    assert impact["unmatched_changed_paths"] == ["unrelated.py"]
    assert len(impact["verified_current_proofs"]) == 1
    assert challenge_proof_receipt(tmp_path, receipt["receipt"])["passed"]
    assert not (tmp_path / deleted).exists()

    (tmp_path / deleted).write_text("restored", encoding="utf-8")
    assert not verify_proof_receipt(tmp_path, receipt["receipt"])["valid"]
    impact = graph_ops_impact(tmp_path, [deleted])
    assert not impact["verified_current_proofs"]
    assert len(impact["rerun_proofs"]) == 1
    with pytest.raises(ProofReuseError, match="expected input to be absent"):
        record_proof(tmp_path, gate, elapsed_ms=100)


@pytest.mark.parametrize("paths", [["../outside.py"], ["missing.py", "./missing.py"]])
def test_absent_proof_inputs_reject_escaping_or_duplicate_declarations(tmp_path, paths):
    _, _, gate = _workspace(tmp_path)
    gate["absent_inputs"] = paths
    with pytest.raises(ProofReuseError):
        record_proof(tmp_path, gate, elapsed_ms=100)


def test_absent_proof_artifact_cannot_bind_an_alias_or_outside_path(tmp_path):
    from factoryline.graph_forensics import absent_proof_artifact

    for path in ("../outside.py", "./legacy.py", str(tmp_path / "legacy.py")):
        assert absent_proof_artifact(tmp_path, path, "receipt.json") is None
    node = absent_proof_artifact(tmp_path, "legacy.py", "receipt.json")
    assert node["facts"] == {"path": "legacy.py", "role": "input", "absent": True}
    assert node["status"] == "expected_absent"


def test_unmatched_impact_paths_preserves_only_paths_without_input_edges():
    from factoryline.graph_forensics import unmatched_impact_paths

    matched = [
        {"input_artifacts": [{"changed_paths": ["old.py", "src"]}]},
        {
            "input_artifacts": [
                {"changed_paths": ["old.py"]},
                {"changed_paths": ["new.py"]},
            ]
        },
    ]
    changed = ["new.py", "unbound.py", "old.py", "nested/old.py", "src"]
    assert unmatched_impact_paths(changed, matched) == ["unbound.py", "nested/old.py"]


def test_exact_green_receipt_is_reused(tmp_path):
    _, _, gate = _workspace(tmp_path)
    receipt = record_proof(tmp_path, gate, elapsed_ms=60_000, tokens=1200)
    verification = verify_proof_receipt(tmp_path, receipt["receipt"])
    assert verification["valid"] is True
    plan = plan_proofs(
        tmp_path, _manifest_proof_reuse(gate), changed_paths=["src/app.py"]
    )
    assert plan["counts"] == {"RUN": 0, "REUSE": 1, "SKIP": 0, "BLOCK": 0}
    assert plan["items"][0]["disposition"] == "REUSE"
    assert "PROOF_RECEIPT_REUSED" in plan["items"][0]["markers"]


def test_changed_output_declaration_does_not_reuse_receipt(tmp_path):
    _, _, gate = _workspace(tmp_path)
    record_proof(tmp_path, gate, elapsed_ms=1000)
    alternate = tmp_path / "dist" / "alternate.json"
    alternate.write_text('{"passed":true}\n', encoding="utf-8")
    changed = {**gate, "outputs": ["dist/alternate.json"]}

    plan = plan_proofs(tmp_path, _manifest_proof_reuse(changed))

    assert plan["items"][0]["disposition"] == "RUN"
    assert plan["items"][0]["reason"] == "receipt verification failed"


def test_output_declaration_order_and_duplicates_do_not_change_reuse(tmp_path):
    _, _, gate = _workspace(tmp_path)
    record_proof(tmp_path, gate, elapsed_ms=1000)
    changed = {**gate, "outputs": ["dist/result.json", "./dist/result.json"]}

    plan = plan_proofs(tmp_path, _manifest_proof_reuse(changed))

    assert plan["items"][0]["disposition"] == "REUSE"


@pytest.mark.parametrize("outputs", [None, []])
def test_incomplete_output_declaration_fails_closed(tmp_path, outputs):
    _, _, gate = _workspace(tmp_path)
    record_proof(tmp_path, gate, elapsed_ms=1000)
    changed = {**gate}
    if outputs is None:
        changed.pop("outputs")
    else:
        changed["outputs"] = outputs

    plan = plan_proofs(tmp_path, _manifest_proof_reuse(changed))

    assert plan["items"][0]["disposition"] == "BLOCK"
    assert plan["items"][0]["reason"] == "PROOF_INPUT_INVALID"


def test_missing_requested_output_fails_closed(tmp_path):
    _, output, gate = _workspace(tmp_path)
    record_proof(tmp_path, gate, elapsed_ms=1000)
    output.unlink()

    plan = plan_proofs(tmp_path, _manifest_proof_reuse(gate))

    assert plan["items"][0]["disposition"] == "RUN"
    assert plan["items"][0]["reason"] == "receipt verification failed"


def test_first_run_with_not_yet_created_output_routes_to_run(tmp_path):
    _, output, gate = _workspace(tmp_path)
    output.unlink()

    plan = plan_proofs(tmp_path, _manifest_proof_reuse(gate))

    assert plan["items"][0]["disposition"] == "RUN"
    assert plan["items"][0]["reason"] == "no exact verified green receipt"


def test_malformed_output_declaration_fails_closed(tmp_path):
    _, _, gate = _workspace(tmp_path)
    record_proof(tmp_path, gate, elapsed_ms=1000)
    changed = {**gate, "outputs": [42]}

    plan = plan_proofs(tmp_path, _manifest_proof_reuse(changed))

    assert plan["items"][0]["disposition"] == "BLOCK"
    assert plan["items"][0]["reason"] == "PROOF_INPUT_INVALID"


def test_symlinked_requested_output_fails_closed_when_supported(tmp_path):
    source, output, gate = _workspace(tmp_path)
    record_proof(tmp_path, gate, elapsed_ms=1000)
    linked_output = tmp_path / "dist" / "linked.json"
    try:
        linked_output.symlink_to(source)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symlinks unavailable: {error}")
    changed = {**gate, "outputs": ["dist/linked.json"]}

    plan = plan_proofs(tmp_path, _manifest_proof_reuse(changed))

    assert plan["items"][0]["disposition"] == "BLOCK"
    assert plan["items"][0]["reason"] == "PROOF_REUSE_BLOCKED"


def test_receipt_binds_regular_file_identity(tmp_path):
    _, _, gate = _workspace(tmp_path)
    receipt = record_proof(tmp_path, gate, elapsed_ms=1000)
    payload = json.loads(
        (tmp_path / ".factory" / "proofs" / f"{receipt['proof_key']}.json").read_text(
            encoding="utf-8"
        )
    )
    for field in ("inputs", "outputs"):
        assert payload[field][0]["identity"]["inode"] >= 0
        assert payload[field][0]["identity"]["size"] > 0


def test_replaced_file_blocks_receipt_reuse(tmp_path):
    source, _, gate = _workspace(tmp_path)
    receipt = record_proof(tmp_path, gate, elapsed_ms=1000)
    replacement = source.with_name("replacement.py")
    replacement.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    source.unlink()
    replacement.replace(source)
    verification = verify_proof_receipt(tmp_path, receipt["receipt"])
    assert verification["valid"] is False
    assert verification["marker"] == "PROOF_REUSE_BLOCKED"
    assert verification["blocked"] is True
    assert any("file identity changed" in error for error in verification["errors"])


def test_truncated_file_blocks_receipt_reuse(tmp_path):
    source, _, gate = _workspace(tmp_path)
    receipt = record_proof(tmp_path, gate, elapsed_ms=1000)
    source.write_bytes(b"x")
    verification = verify_proof_receipt(tmp_path, receipt["receipt"])
    assert verification["valid"] is False
    assert verification["marker"] == "PROOF_REUSE_BLOCKED"
    assert any("PROOF_REUSE_BLOCKED" in error for error in verification["errors"])


def test_symlinked_file_blocks_receipt_reuse_when_supported(tmp_path):
    source, output, gate = _workspace(tmp_path)
    receipt = record_proof(tmp_path, gate, elapsed_ms=1000)
    source.unlink()
    try:
        source.symlink_to(output)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symlinks unavailable: {error}")
    verification = verify_proof_receipt(tmp_path, receipt["receipt"])
    assert verification["valid"] is False
    assert verification["marker"] == "PROOF_REUSE_BLOCKED"
    assert any("symlink" in error for error in verification["errors"])


def test_mutated_input_forces_run_and_challenge_rejects_it(tmp_path):
    source, _, gate = _workspace(tmp_path)
    receipt = record_proof(tmp_path, gate, elapsed_ms=1000)
    challenge = challenge_proof_receipt(tmp_path, receipt["receipt"])
    assert challenge["passed"] is True
    assert challenge["disposition_after_mutation"] == "RUN"
    source.write_text("print('mutated')\n", encoding="utf-8")
    plan = plan_proofs(
        tmp_path, _manifest_proof_reuse(gate), changed_paths=["src/app.py"]
    )
    assert plan["items"][0]["disposition"] == "RUN"


def test_side_effect_gate_is_blocked_and_cannot_be_recorded(tmp_path):
    _, _, gate = _workspace(tmp_path)
    gate["read_only"] = False
    gate["name"] = "publish-release"
    plan = plan_proofs(
        tmp_path, _manifest_proof_reuse(gate), changed_paths=["src/app.py"]
    )
    assert plan["items"][0]["disposition"] == "BLOCK"
    assert "PROOF_SIDE_EFFECT_REUSE_REFUSED" in plan["items"][0]["markers"]
    with pytest.raises(ProofReuseError) as error:
        record_proof(tmp_path, gate, elapsed_ms=1)
    assert error.value.code == "PROOF_SIDE_EFFECT_REUSE_REFUSED"


@pytest.mark.parametrize(
    ("changed", "prefix", "expected"),
    [
        (".github/workflows/ci.yml", ".github", "RUN"),
        (".env", "env", "SKIP"),
        ("./.env", ".env", "RUN"),
        ("APP\\UI\\screen.tsx", "./app/ui", "RUN"),
        ("apps", "apps/mobile/package.json", "RUN"),
        ("apps-old/main.js", "apps", "SKIP"),
        ("src/app.py", "tests", "RUN"),
        ("dist/result.json", "tests", "RUN"),
        ("src/removed.py", "tests", "RUN"),
    ],
)
def test_relevance_accounts_for_declared_paths(tmp_path, changed, prefix, expected):
    _, _, gate = _workspace(tmp_path)
    gate.update(relevant_paths=[prefix], absent_inputs=["src/removed.py"])
    report = evaluate_proofs(
        tmp_path, _manifest_proof_reuse(gate), changed_paths=[changed]
    )
    assert report["items"][0]["disposition"] == expected


@pytest.mark.parametrize("paths", [["docs", ""], [None, "src"], ["../other"], ["*.py"]])
def test_ambiguous_relevance_cannot_skip(tmp_path, paths):
    _, _, gate = _workspace(tmp_path)
    gate["relevant_paths"] = paths
    plan = evaluate_proofs(
        tmp_path, _manifest_proof_reuse(gate), changed_paths=["lib/a.py"]
    )
    assert plan["items"][0]["disposition"] == "RUN"


def test_dependency_run_crosses_skip_and_invalidates_real_receipt(tmp_path):
    _, _, gate = _workspace(tmp_path)
    gate["safe_to_skip"] = False
    saved = record_proof(tmp_path, gate, elapsed_ms=10)
    plan = dict(
        schema=proof_reuse.SCHEDULE_SCHEMA,
        plan_id="release",
        assurance_level="supervised_local",
        changed_paths=["shared/schema.json"],
        dependency_closure={
            "schema": ["shared"],
            "mobile": ["ios"],
            "package": ["dist"],
            "other": ["web"],
        },
        gates=[
            dict(id="package", depends_on=["mobile"], side_effects=False, proof=gate),
            dict(
                id="mobile",
                depends_on=["schema"],
                side_effects=False,
                proof=dict(gate, safe_to_skip=True),
            ),
            dict(id="schema", depends_on=[], side_effects=False, proof=None),
            dict(id="other", depends_on=[], side_effects=False, proof=gate),
        ],
    )
    report = proof_reuse.plan_incremental(tmp_path, plan)
    items = {row["id"]: row for row in report["items"]}
    assert items["other"]["proof"]["receipt_sha256"] == saved["receipt_sha256"]
    assert items["other"]["disposition"] == "REUSE"
    for name in ("mobile", "package"):
        assert items[name]["reason"] == "SCHEDULER_DEPENDENCY_RUN"
        assert items[name]["disposition"] == "RUN" and items[name]["proof"] is None
    assert report["counts"] == {"RUN": 3, "REUSE": 1, "SKIP": 0, "BLOCK": 0}
    plan["gates"][2]["side_effects"] = True
    del plan["dependency_closure"]["schema"]
    blocked = proof_reuse.plan_incremental(tmp_path, plan)
    assert blocked["counts"]["BLOCK"] == 3
    assert blocked["findings"]["schema"]["reason"] == "PROOF_SIDE_EFFECT_REUSE_REFUSED"


def test_reconcile_schedule_propagates_pre_pr_refinements_without_crossing_branches():
    def item(name, state, parents=()):
        return dict(
            id=name,
            disposition=state,
            reason="fixture",
            depends_on=list(parents),
            proof={"proof_key": "a" * 64} if state == "REUSE" else None,
        )

    plan = {
        "items": [
            item("changed", "RUN"),
            item("stable", "REUSE"),
            item("blocked", "BLOCK"),
            item("skipped", "SKIP", ["changed"]),
            item("consumer", "REUSE", ["skipped", "stable"]),
            item("release", "REUSE", ["consumer", "blocked"]),
        ]
    }
    proof_reuse.reconcile_schedule(plan, "DEPENDENCY_RECHECK")
    assert plan["counts"] == {"RUN": 3, "BLOCK": 2, "SKIP": 0, "REUSE": 1}
    assert plan["findings"]["consumer"]["reason"] == "DEPENDENCY_RECHECK"
    assert plan["findings"]["release"]["reason"] == "SCHEDULER_DEPENDENCY_BLOCKED"
    assert [row["id"] for row in plan["items"] if row["proof"]] == ["stable"]
    before = json.dumps(plan, sort_keys=True)
    proof_reuse.reconcile_schedule(plan, "DEPENDENCY_RECHECK")
    assert json.dumps(plan, sort_keys=True) == before


def test_side_effect_missing_closure_cannot_be_scheduled(tmp_path):
    plan = proof_reuse.plan_incremental(
        tmp_path,
        dict(
            schema=proof_reuse.SCHEDULE_SCHEMA,
            plan_id="release",
            assurance_level="supervised_local",
            changed_paths=["app.py"],
            dependency_closure={},
            gates=[dict(id="deploy", depends_on=[], side_effects=True, proof=None)],
        ),
    )
    assert plan["counts"]["BLOCK"] == 1 and plan["counts"]["RUN"] == 0


def test_reviewed_unaffected_gate_skips_but_ambiguous_relevance_runs(tmp_path):
    _, _, gate = _workspace(tmp_path)
    skipped = plan_proofs(
        tmp_path, _manifest_proof_reuse(gate), changed_paths=["docs/readme.md"]
    )
    assert skipped["items"][0]["disposition"] == "SKIP"
    assert "PROOF_IRRELEVANT_CHANGE" in skipped["items"][0]["markers"]
    gate["safe_to_skip"] = False
    ambiguous = plan_proofs(
        tmp_path, _manifest_proof_reuse(gate), changed_paths=["docs/readme.md"]
    )
    assert ambiguous["items"][0]["disposition"] == "RUN"
    assert "PROOF_RELEVANCE_FAIL_CLOSED" in ambiguous["items"][0]["markers"]


def test_missing_or_escaping_input_blocks(tmp_path):
    _, _, gate = _workspace(tmp_path)
    gate["inputs"] = ["missing.py"]
    plan = plan_proofs(tmp_path, _manifest_proof_reuse(gate))
    assert plan["items"][0]["disposition"] == "BLOCK"
    gate["inputs"] = ["../outside.py"]
    plan = plan_proofs(tmp_path, _manifest_proof_reuse(gate))
    assert plan["items"][0]["disposition"] == "BLOCK"


def test_auto_savings_records_exact_pair_and_preserves_unknown_tokens(tmp_path):
    _, _, gate = _workspace(tmp_path)
    record_proof(tmp_path, gate, elapsed_ms=600_000)
    plan = plan_proofs(
        tmp_path,
        _manifest_proof_reuse(gate),
        changed_paths=["src/app.py"],
        auto_savings=True,
    )
    item = plan["items"][0]
    assert item["disposition"] == "REUSE"
    assert item["savings"]["time_saved_ms"] == 600_000 - item["routing_elapsed_ms"]
    assert item["savings"]["tokens_saved"] is None
    assert item["savings"]["measurement_basis"] == "historical_baseline_estimate"
    assert item["savings"]["paired_benchmark"] is False
    assert "PROOF_AUTO_SAVINGS_EXACT" in item["markers"]
    assert "PROOF_TOKEN_SAVINGS_UNKNOWN" in item["markers"]
    pairs = list((tmp_path / ".factory" / "savings").glob("*.json"))
    assert len(pairs) == 1
    assert (
        json.loads(pairs[0].read_text(encoding="utf-8"))["schema"]
        == "factory.savings-pair.v1"
    )


def test_compact_plan_omits_raw_commands_and_absolute_paths(tmp_path):
    _, _, gate = _workspace(tmp_path)
    plan = plan_proofs(
        tmp_path, _manifest_proof_reuse(gate), changed_paths=["src/app.py"]
    )
    persisted = json.loads(
        (
            tmp_path / ".factory" / "proof-plans" / f"{plan['plan_sha256']}.json"
        ).read_text(encoding="utf-8")
    )
    encoded = json.dumps(persisted)
    assert "pytest" not in encoded
    assert str(tmp_path) not in encoded
    assert "print('verified')" not in encoded
    assert persisted["schema"] == "factory.proof-plan.v1"


def test_evaluation_batches_shared_input_and_plan_wrapper_writes_once(
    tmp_path, monkeypatch
):
    _, _, first = _workspace(tmp_path)
    second = {**first, "name": "python-lint", "command": ["python", "-m", "ruff"]}
    stable_reads = 0
    writes = 0
    original_read = __import__(
        "factoryline.proof_reuse", fromlist=["_stable_file_read"]
    )._stable_file_read
    original_write = __import__(
        "factoryline.proof_reuse", fromlist=["_atomic_json"]
    )._atomic_json

    def count_read(*args, **kwargs):
        nonlocal stable_reads
        stable_reads += 1
        return original_read(*args, **kwargs)

    def count_write(*args, **kwargs):
        nonlocal writes
        writes += 1
        return original_write(*args, **kwargs)

    monkeypatch.setattr("factoryline.proof_reuse._stable_file_read", count_read)
    monkeypatch.setattr("factoryline.proof_reuse._atomic_json", count_write)
    request = {"schema": "factory.proof-request.v1", "gates": [first, second]}
    evaluated = evaluate_proofs(tmp_path, request)
    assert [item["disposition"] for item in evaluated["items"]] == ["RUN", "RUN"]
    assert stable_reads == 1
    assert writes == 0
    assert not (tmp_path / ".factory" / "proof-plans").exists()

    destination = tmp_path / "final-plan.json"
    persisted = plan_proofs(tmp_path, request, out=destination)
    assert persisted["plan"] == str(destination.resolve())
    assert destination.is_file()
    assert writes == 1


def test_proof_evaluation_phase_preserves_behavior_and_records_failures(tmp_path):
    from factoryline.ops_telemetry import _phase_telemetry

    _, _, gate = _workspace(tmp_path)
    record_proof(tmp_path, gate, elapsed_ms=1000)
    request = _manifest_proof_reuse(gate)
    expected = evaluate_proofs(tmp_path, request)
    with _phase_telemetry(0) as telemetry:
        observed = evaluate_proofs(tmp_path, request)
    fields = ("gate", "proof_key", "receipt_sha256", "disposition", "reason", "markers")
    assert observed["counts"] == expected["counts"]
    assert [
        tuple(item.get(field) for field in fields) for item in observed["items"]
    ] == [tuple(item.get(field) for field in fields) for item in expected["items"]]
    phase = telemetry.snapshot()["phases"][0]
    assert phase["phase"] == "proof_evaluation"
    assert phase["completed"] == 1
    assert str(tmp_path) not in json.dumps(telemetry.snapshot())

    with _phase_telemetry(0) as telemetry:
        with pytest.raises(ProofReuseError) as error:
            evaluate_proofs(tmp_path, {"schema": "invalid", "gates": "bad"})
    assert error.value.code == "PROOF_MANIFEST_INVALID"
    assert telemetry.snapshot()["status"] == "incomplete"
    assert telemetry.snapshot()["phases"][0]["incomplete"] == 1


@pytest.mark.parametrize("drift", [False, True])
def test_pre_pr_reconsider_checks_shared_evidence_together(
    tmp_path, monkeypatch, drift
):
    from factoryline import incremental_scheduler as scheduler

    source, _, manifest = _shared_receipts(tmp_path)
    schedule = {
        "assurance_level": "isolated_worker",
        "changed_paths": ["src/app.py"],
        "gates": [dict(id=g["name"], proof=g) for g in manifest["gates"]],
    }
    plan = {
        "items": [
            dict(
                id=g["id"],
                disposition="RUN",
                reason="DEPENDENCY_CLOSURE_CHANGED",
                proof=None,
            )
            for g in schedule["gates"]
        ]
    }
    route = proof_reuse._route_gate
    batches = []

    def observe(*args, **kwargs):
        item = route(*args, **kwargs)
        batches.append(kwargs.get("batch"))
        if drift and item["gate"] == "check-6":
            import os

            info = source.stat()
            source.write_bytes(b" " * info.st_size)
            os.utime(source, ns=(info.st_atime_ns, info.st_mtime_ns))
        return item

    monkeypatch.setattr(proof_reuse, "_route_gate", observe)
    scheduler._pre_pr_reconsider_exact_reuse(tmp_path, plan, schedule)
    assert [row["disposition"] for row in plan["items"]] == [
        "RUN" if drift else "REUSE"
    ] * 8
    assert all(bool(row["proof"]) != drift for row in plan["items"])
    assert len(batches) == 8 and batches[0] is not None and len(set(batches)) == 1


@pytest.mark.parametrize(
    "invalid", ["../other", "/root/file", "C:\\tmp\\file", "x\\..\\file", ""]
)
def test_proof_plan_rejects_unsafe_change_scope(tmp_path, invalid):
    _, _, gate = _workspace(tmp_path)
    with pytest.raises(ProofReuseError, match="changed path"):
        evaluate_proofs(tmp_path, _manifest_proof_reuse(gate), changed_paths=[invalid])


def test_shared_snapshot_does_not_bypass_per_receipt_freshness_check(
    tmp_path, monkeypatch
):
    source, _, first = _workspace(tmp_path)
    second = {**first, "name": "python-lint", "command": ["python", "-m", "ruff"]}
    record_proof(tmp_path, first, elapsed_ms=1000)
    record_proof(tmp_path, second, elapsed_ms=1000)
    module = __import__("factoryline.proof_reuse", fromlist=["_stable_file_read"])
    original_read = module._stable_file_read
    reads = 0

    def mutate_after_snapshot(path, *, label):
        nonlocal reads
        result = original_read(path, label=label)
        reads += 1
        if reads == 1:
            source.write_text(
                "print('changed after shared snapshot')\n", encoding="utf-8"
            )
        return result

    monkeypatch.setattr(module, "_stable_file_read", mutate_after_snapshot)
    result = evaluate_proofs(
        tmp_path, {"schema": "factory.proof-request.v1", "gates": [first, second]}
    )
    assert [item["disposition"] for item in result["items"]] == ["RUN", "RUN"]
    assert all(
        item["reason"] == "receipt verification failed" for item in result["items"]
    )


def _shared_receipts(root):
    source, output, gate = _workspace(root)
    gates = [dict(gate, name=f"check-{i}") for i in range(8)]
    for item in gates:
        record_proof(root, item, elapsed_ms=1000)
    return source, output, {"schema": "factory.proof-request.v1", "gates": gates}


def test_shared_receipts_read_each_artifact_at_both_boundaries(tmp_path, monkeypatch):
    source, output, manifest = _shared_receipts(tmp_path)
    reads = []
    original = proof_reuse._stable_file_read

    def track(path, *, label):
        reads.append(path)
        return original(path, label=label)

    monkeypatch.setattr(proof_reuse, "_stable_file_read", track)
    assert evaluate_proofs(tmp_path, manifest)["counts"]["REUSE"] == 8
    # One input key read plus one verification and one closing read per file.
    assert reads.count(source) == 3
    assert reads.count(output) == 2
    output.write_text("changed", encoding="utf-8")
    assert evaluate_proofs(tmp_path, manifest)["counts"]["RUN"] == 8


@pytest.mark.parametrize("index", [0, 1])
def test_shared_receipts_reject_late_same_stat_edits(tmp_path, monkeypatch, index):
    import os

    source, output, manifest = _shared_receipts(tmp_path)
    path = (source, output)[index]
    original = proof_reuse._route_gate

    def change_after_gate(*args, **kwargs):
        item = original(*args, **kwargs)
        if item["gate"] == "check-6":
            info = path.stat()
            path.write_bytes(b" " * info.st_size)
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        return item

    monkeypatch.setattr(proof_reuse, "_route_gate", change_after_gate)
    plan = evaluate_proofs(tmp_path, manifest)
    assert plan["counts"]["RUN"] == 8
    for item in plan["items"]:
        assert item["receipt_sha256"] is None
        assert "PROOF_RECEIPT_REUSED" not in item["markers"]
        assert "PROOF_EXECUTION_REQUIRED" in item["markers"]


def test_shared_receipts_reject_removal_after_first_gate(tmp_path, monkeypatch):
    _, output, manifest = _shared_receipts(tmp_path)
    original = proof_reuse._route_gate

    def remove_after_first(*args, **kwargs):
        item = original(*args, **kwargs)
        if item["gate"] == "check-0":
            output.unlink()
        return item

    monkeypatch.setattr(proof_reuse, "_route_gate", remove_after_first)
    plan = evaluate_proofs(tmp_path, manifest)
    assert plan["counts"]["REUSE"] == 0
    assert plan["items"][0]["disposition"] == "RUN"


def test_malformed_gate_does_not_suppress_valid_sibling(tmp_path):
    _, _, valid = _workspace(tmp_path)
    invalid = {**valid, "name": 42}
    result = evaluate_proofs(
        tmp_path, {"schema": "factory.proof-request.v1", "gates": [invalid, valid]}
    )
    assert [item["disposition"] for item in result["items"]] == ["BLOCK", "RUN"]
    assert result["items"][0]["reason"] == "PROOF_GATE_INVALID"


def test_batch_route_exception_does_not_suppress_valid_reuse(tmp_path, monkeypatch):
    _, _, valid = _workspace(tmp_path)
    record_proof(tmp_path, valid, elapsed_ms=1000)
    broken = {**valid, "name": "broken"}
    module = __import__("factoryline.proof_reuse", fromlist=["_route_gate"])
    original_route = module._route_gate

    def fail_one(root, gate, changed, auto_savings, **kwargs):
        if gate.get("name") == "broken":
            raise RuntimeError("isolated evaluator failure")
        return original_route(root, gate, changed, auto_savings, **kwargs)

    monkeypatch.setattr(module, "_route_gate", fail_one)
    result = evaluate_proofs(
        tmp_path, {"schema": "factory.proof-request.v1", "gates": [broken, valid]}
    )
    assert [item["disposition"] for item in result["items"]] == ["RUN", "REUSE"]
    assert result["items"][0]["reason"] == "PROOF_EXECUTION_REQUIRED"


def test_shared_input_cache_is_limited_to_one_evaluation(tmp_path):
    source, _, gate = _workspace(tmp_path)
    request = {"schema": "factory.proof-request.v1", "gates": [gate, gate]}
    first = evaluate_proofs(tmp_path, request)
    source.write_text("print('next invocation')\n", encoding="utf-8")
    second = evaluate_proofs(tmp_path, request)
    assert first["items"][0]["proof_key"] != second["items"][0]["proof_key"]


def test_proofs_cli_record_plan_verify_and_challenge(tmp_path, capsys):
    _, _, gate = _workspace(tmp_path)
    manifest_path = tmp_path / "proofs.json"
    manifest_path.write_text(json.dumps(_manifest_proof_reuse(gate)), encoding="utf-8")
    assert (
        main(
            [
                "proofs",
                "record",
                str(manifest_path),
                "--root",
                str(tmp_path),
                "--elapsed-ms",
                "5000",
                "--json",
            ]
        )
        == 0
    )
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["schema"] == "factory.proof-receipt.v1"
    assert (
        main(
            [
                "proofs",
                "plan",
                str(manifest_path),
                "--root",
                str(tmp_path),
                "--changed",
                "src/app.py",
                "--json",
            ]
        )
        == 0
    )
    plan = json.loads(capsys.readouterr().out)
    assert plan["items"][0]["disposition"] == "REUSE"
    assert (
        main(
            ["proofs", "verify", receipt["receipt"], "--root", str(tmp_path), "--json"]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert (
        main(
            [
                "proofs",
                "challenge",
                receipt["receipt"],
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["marker"] == "PROOF_MUTATION_REJECTED"


# --- Merged from test_proof_worklog.py; test definitions and fixtures retained ---


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _applied_repo(root: Path) -> str:
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "user.name", "Test")
    (root / "before.py").write_text("before = 1\n", encoding="utf-8")
    (root / "delete.py").write_text("delete = 1\n", encoding="utf-8")
    (root / "rename-old.py").write_text("rename = 1\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "baseline")
    return _git(root, "rev-parse", "HEAD")


def _sha_proof_reuse(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_applied_change_projection_binds_current_candidate_and_declared_baseline(
    tmp_path,
):
    from factoryline.proof_worklog import applied_change_projection

    baseline = _applied_repo(tmp_path)
    (tmp_path / "before.py").write_text("after = 2\n", encoding="utf-8")
    (tmp_path / "literal[1].py").write_text("added = 1\n", encoding="utf-8")
    (tmp_path / "rename-old.py").rename(tmp_path / "rename-new.py")
    (tmp_path / "unrelated.txt").write_text("other\n", encoding="utf-8")
    (tmp_path / "delete.py").unlink()
    _git(
        tmp_path, "add", "before.py", "literal[1].py", "rename-old.py", "rename-new.py"
    )
    _git(tmp_path, "commit", "-qm", "candidate")
    manifest = [
        {"path": "before.py", "sha256": _sha_proof_reuse(tmp_path / "before.py")},
        {
            "path": "literal[1].py",
            "sha256": _sha_proof_reuse(tmp_path / "literal[1].py"),
        },
        {
            "path": "rename-new.py",
            "sha256": _sha_proof_reuse(tmp_path / "rename-new.py"),
        },
    ]
    baseline_files = {
        "before.py": hashlib.sha256(b"before = 1\n").hexdigest(),
        "literal[1].py": None,
        "rename-old.py": hashlib.sha256(b"rename = 1\n").hexdigest(),
    }
    result = applied_change_projection(
        tmp_path,
        baseline,
        manifest,
        "Complete the checkout flow.",
        baseline_files=baseline_files,
    )

    assert result["state"] == "available"
    assert result["baseline_oid"] == baseline
    assert result["rationale"] == "Complete the checkout flow."
    changes = {row["path"]: row for row in result["changes"]}
    assert changes["before.py"]["disposition"] == "verified_candidate_bytes"
    assert changes["literal[1].py"]["kind"] == "added"
    assert changes["literal[1].py"]["disposition"] == "verified_candidate_bytes"
    assert changes["rename-new.py"]["kind"] == "renamed"
    assert changes["rename-new.py"]["old_path"] == "rename-old.py"
    assert changes["delete.py"]["disposition"] == "unverified"
    assert "unrelated.txt" in result["unrelated_dirty_paths"]


def test_applied_change_projection_keeps_same_file_dirty_and_unbound_delete_unverified(
    tmp_path,
):
    from factoryline.proof_worklog import applied_change_projection

    baseline = _applied_repo(tmp_path)
    (tmp_path / "before.py").write_text("staged = 1\n", encoding="utf-8")
    _git(tmp_path, "add", "before.py")
    (tmp_path / "before.py").write_text("tested = 2\n", encoding="utf-8")
    manifest = [
        {"path": "before.py", "sha256": _sha_proof_reuse(tmp_path / "before.py")}
    ]
    (tmp_path / "delete.py").unlink()
    result = applied_change_projection(
        tmp_path,
        baseline,
        manifest,
        "Do not infer authorship.",
        baseline_files={"before.py": hashlib.sha256(b"before = 1\n").hexdigest()},
    )
    changes = {row["path"]: row for row in result["changes"]}
    assert result["state"] == "available"
    assert changes["before.py"]["disposition"] == "unverified"
    assert changes["before.py"]["reason"] == "mixed_or_ambiguous_same_file_edits"
    assert changes["delete.py"]["disposition"] == "unverified"


def test_applied_change_projection_rejects_missing_baseline_symlink_and_exhaustion(
    tmp_path,
):
    from factoryline.proof_worklog import applied_change_projection

    assert (
        applied_change_projection(tmp_path, None, [], "private")["reason"]
        == "baseline_unbound"
    )
    baseline = _applied_repo(tmp_path)
    try:
        (tmp_path / "linked.py").symlink_to(tmp_path / "before.py")
    except OSError:
        pytest.skip("symlink creation is unavailable")
    symlink_result = applied_change_projection(
        tmp_path,
        baseline,
        [{"path": "linked.py", "sha256": _sha_proof_reuse(tmp_path / "before.py")}],
        "private",
        baseline_files={"linked.py": None},
    )
    assert symlink_result["state"] == "unavailable"
    assert (
        applied_change_projection(
            tmp_path,
            baseline,
            [{"path": f"file-{index}.py", "sha256": "a" * 64} for index in range(1001)],
            "private",
        )["reason"]
        == "candidate_manifest_unavailable"
    )


def test_applied_change_projection_rejects_head_change_during_final_freshness(
    tmp_path, monkeypatch
):
    from factoryline import proof_worklog

    baseline = _applied_repo(tmp_path)
    (tmp_path / "before.py").write_text("candidate = 2\n", encoding="utf-8")
    _git(tmp_path, "add", "before.py")
    _git(tmp_path, "commit", "-qm", "candidate")
    manifest = [
        {"path": "before.py", "sha256": _sha_proof_reuse(tmp_path / "before.py")}
    ]
    original = proof_worklog._AppliedChangeGit.verify_current

    def change_head(git, snapshot):
        (tmp_path / "head-change.txt").write_text("changed\n", encoding="utf-8")
        _git(tmp_path, "add", "head-change.txt")
        _git(tmp_path, "commit", "-qm", "head changed during projection")
        return original(git, snapshot)

    monkeypatch.setattr(proof_worklog._AppliedChangeGit, "verify_current", change_head)
    result = proof_worklog.applied_change_projection(
        tmp_path,
        baseline,
        manifest,
        "private",
        baseline_files={"before.py": hashlib.sha256(b"before = 1\n").hexdigest()},
    )
    assert result["state"] == "unavailable"


def test_applied_change_projection_stops_at_retained_data_limit(tmp_path):
    from factoryline.proof_worklog import applied_change_projection

    baseline = _applied_repo(tmp_path)
    large = tmp_path / "large.bin"
    large.write_bytes(b"x" * (8 * 1024 * 1024 + 1))
    _git(tmp_path, "add", "large.bin")
    _git(tmp_path, "commit", "-qm", "large baseline")
    baseline = _git(tmp_path, "rev-parse", "HEAD")
    large.write_bytes(b"y" * (8 * 1024 * 1024 + 1))
    result = applied_change_projection(
        tmp_path,
        baseline,
        [{"path": "large.bin", "sha256": _sha_proof_reuse(large)}],
        "large test",
        baseline_files={"large.bin": _sha_proof_reuse(large)},
    )
    assert result["state"] == "unavailable"


def test_applied_change_projection_rejects_unsuccessful_cleanup_receipt(
    tmp_path, monkeypatch
):
    from factoryline import assembly_process
    from factoryline.proof_worklog import applied_change_projection

    baseline = _applied_repo(tmp_path)
    monkeypatch.setattr(
        assembly_process,
        "run_cli_detailed",
        lambda *args, **kwargs: {
            "ok": False,
            "reason": "timeout",
            "cleanup_confirmed": True,
            "streams_closed": True,
            "exit_code": 0,
            "stdout": b"",
            "stderr": b"",
        },
    )
    result = applied_change_projection(
        tmp_path,
        baseline,
        [{"path": "before.py", "sha256": _sha_proof_reuse(tmp_path / "before.py")}],
        "must fail closed",
        baseline_files={"before.py": _sha_proof_reuse(tmp_path / "before.py")},
    )
    assert result["state"] == "unavailable"


@pytest.mark.parametrize("late_change", ["index", "untracked"])
def test_applied_change_projection_rechecks_index_and_untracked_facts(
    tmp_path, monkeypatch, late_change
):
    from factoryline import proof_worklog

    baseline = _applied_repo(tmp_path)
    (tmp_path / "before.py").write_text("candidate = 2\n", encoding="utf-8")
    manifest = [
        {"path": "before.py", "sha256": _sha_proof_reuse(tmp_path / "before.py")}
    ]
    original = proof_worklog._AppliedChangeGit.verify_current

    def add_late_fact(git, snapshot):
        if late_change == "index":
            (tmp_path / "delete.py").write_text("index-only = 3\n", encoding="utf-8")
            _git(tmp_path, "add", "delete.py")
        else:
            (tmp_path / "late.txt").write_text("untracked\n", encoding="utf-8")
        return original(git, snapshot)

    monkeypatch.setattr(
        proof_worklog._AppliedChangeGit, "verify_current", add_late_fact
    )
    result = proof_worklog.applied_change_projection(
        tmp_path,
        baseline,
        manifest,
        "recheck all disposition inputs",
        baseline_files={"before.py": _sha_proof_reuse(tmp_path / "before.py")},
    )
    assert result["state"] == "unavailable"


def test_applied_change_projection_rechecks_untracked_bytes_with_same_git_facts(
    tmp_path, monkeypatch
):
    from factoryline import proof_worklog

    baseline = _applied_repo(tmp_path)
    (tmp_path / "before.py").write_text("candidate = 2\n", encoding="utf-8")
    unrelated = tmp_path / "unrelated.txt"
    unrelated.write_text("initial\n", encoding="utf-8")
    manifest = [
        {"path": "before.py", "sha256": _sha_proof_reuse(tmp_path / "before.py")}
    ]
    original = proof_worklog._AppliedChangeGit.verify_current

    def change_untracked_bytes(git, snapshot):
        before = git.inventory(snapshot["baseline_oid"])[5]
        assert before == snapshot["facts"]
        unrelated.write_text(
            "different bytes, same untracked status\n", encoding="utf-8"
        )
        after = git.inventory(snapshot["baseline_oid"])[5]
        assert after == snapshot["facts"]
        return original(git, snapshot)

    monkeypatch.setattr(
        proof_worklog._AppliedChangeGit, "verify_current", change_untracked_bytes
    )
    result = proof_worklog.applied_change_projection(
        tmp_path,
        baseline,
        manifest,
        "byte facts must remain fresh",
        baseline_files={"before.py": hashlib.sha256(b"before = 1\n").hexdigest()},
    )
    assert result["state"] == "unavailable"


def test_applied_change_digest_honors_expired_deadline_for_empty_file(tmp_path):
    from factoryline import proof_worklog

    empty = tmp_path / "empty.bin"
    empty.touch()
    budget = {"deadline": proof_worklog.time.monotonic() - 1, "retained": 0}
    git = proof_worklog._AppliedChangeGit(tmp_path, budget)
    with pytest.raises(ValueError, match="resource_exhausted"):
        git.digest(empty)


def test_applied_change_missing_snapshot_file_checks_deadline_after_path_read(
    tmp_path, monkeypatch
):
    from factoryline import proof_worklog

    budget = {
        "deadline": proof_worklog.time.monotonic() + 30,
        "retained": 0,
    }
    git = proof_worklog._AppliedChangeGit(tmp_path, budget)
    resolve_path = proof_worklog._literal_workspace_file

    def expire_after_resolve(root, value, *, may_be_missing):
        target = resolve_path(root, value, may_be_missing=may_be_missing)
        budget["deadline"] = proof_worklog.time.monotonic() - 1
        return target

    monkeypatch.setattr(proof_worklog, "_literal_workspace_file", expire_after_resolve)
    with pytest.raises(ValueError, match="resource_exhausted"):
        git.file_fact("missing-after-snapshot.py")


def test_untracked_candidate_needs_explicit_planned_new_baseline_fact(tmp_path):
    from factoryline.proof_worklog import applied_change_projection

    baseline = _applied_repo(tmp_path)
    created = tmp_path / "planned.py"
    created.write_text("planned = True\n", encoding="utf-8")
    result = applied_change_projection(
        tmp_path,
        baseline,
        [{"path": "planned.py", "sha256": _sha_proof_reuse(created)}],
        "must be explicitly declared planned-new",
        baseline_files={},
    )
    change = next(row for row in result["changes"] if row["path"] == "planned.py")
    assert result["state"] == "available"
    assert change["disposition"] == "unverified"


def test_candidate_binding_discovery_shares_deadline_and_caps_directory_scan(
    tmp_path,
):
    from factoryline import proof_worklog

    expired = {
        "deadline": proof_worklog.time.monotonic() - 1,
        "retained": 0,
    }
    context = proof_worklog.bound_candidate_context(
        tmp_path,
        tmp_path / "mission.json",
        {},
        "a" * 64,
        _budget=expired,
    )
    assert context[0] is None
    for index in range(101):
        (tmp_path / f"candidate-binding-{index:03}.json").write_text(
            "{}", encoding="utf-8"
        )
    bounded = proof_worklog.bound_candidate_context(
        tmp_path,
        tmp_path / "mission.json",
        {},
        "a" * 64,
    )
    assert bounded[0] is None


def test_applied_change_projection_fails_closed_for_missing_nonancestor_stale_and_non_git(
    tmp_path,
):
    from factoryline.proof_worklog import applied_change_projection

    outside = tmp_path / "outside"
    outside.mkdir()
    assert (
        applied_change_projection(outside, "a" * 40, [], "private")["reason"]
        == "candidate_manifest_unavailable"
    )
    assert (
        applied_change_projection(tmp_path / "not-git", "a" * 40, [], "private")[
            "state"
        ]
        == "unavailable"
    )
    baseline = _applied_repo(tmp_path)
    manifest = [
        {"path": "before.py", "sha256": _sha_proof_reuse(tmp_path / "before.py")}
    ]
    assert (
        applied_change_projection(tmp_path, baseline, manifest, "r", baseline_files={})[
            "state"
        ]
        == "available"
    )
    assert (
        applied_change_projection(tmp_path, "f" * 40, manifest, "r", baseline_files={})[
            "state"
        ]
        == "unavailable"
    )
    (tmp_path / "before.py").write_text("stale\n", encoding="utf-8")
    stale = applied_change_projection(
        tmp_path,
        baseline,
        manifest,
        "r",
        baseline_files={"before.py": hashlib.sha256(b"before = 1\n").hexdigest()},
    )
    assert stale["state"] == "unavailable"


def test_applied_change_projection_rejects_existing_nonancestor_baseline(tmp_path):
    from factoryline.proof_worklog import applied_change_projection

    baseline = _applied_repo(tmp_path)
    _git(tmp_path, "checkout", "--orphan", "unrelated-history")
    _git(tmp_path, "rm", "-q", "-rf", "--", "before.py", "delete.py", "rename-old.py")
    (tmp_path / "other.py").write_text("other = 1\n", encoding="utf-8")
    _git(tmp_path, "add", "other.py")
    _git(tmp_path, "commit", "-qm", "unrelated history")
    result = applied_change_projection(
        tmp_path,
        baseline,
        [{"path": "other.py", "sha256": _sha_proof_reuse(tmp_path / "other.py")}],
        "unrelated baseline must not be accepted",
    )

    assert result["state"] == "unavailable"
    assert result["reason"] == "projection_unavailable_or_stale"


AGENT_proof_reuse = {
    "schema": "factory.agent-identity.v1",
    "subject": "worklog-owner",
    "provider": "declared",
    "model": "declared-model",
}


def _write_proof_reuse(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def _contract(root: Path) -> Path:
    intent = root / "briefs" / "intent.md"
    source = root / "src" / "checkout.py"
    intent.parent.mkdir(parents=True, exist_ok=True)
    source.parent.mkdir(parents=True, exist_ok=True)
    intent.write_text(
        "Checkout completes valid orders and never exposes private account data.\n",
        encoding="utf-8",
    )
    source.write_text(
        "def checkout(order):\n    return bool(order)\n", encoding="utf-8"
    )
    handoff = capture_intent_handoff(
        root,
        intent,
        AGENT_proof_reuse,
        "worklog-intake",
        Path(".factory/oracles/handoffs/worklog-intake.json"),
    )
    payload = {
        "schema": "factory.oracle-contract-input.v1",
        "id": "worklog-checkout",
        "version": 1,
        "approved_by": "Release Owner",
        "approval_rationale": "Original intent reviewed.",
        "scope_paths": ["src"],
        "handoff": handoff["path"],
        "sources": [],
        "requirements": [
            {
                "id": "complete",
                "statement": "Valid checkout completes.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "forbidden_behaviors": [
            {
                "id": "private",
                "statement": "Private account data is never exposed.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "gates": [
            {
                "id": "quality",
                "statement": "Quality reaches approved threshold.",
                "origin": "trusted_source",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
                "comparison": "gte",
                "value": 95,
            }
        ],
        "exceptions": [
            {
                "id": "offline",
                "statement": "Offline evidence remains advisory until review.",
                "origin": "human_confirmed",
                "effect": "advisory",
                "source_id": "original-intent",
                "critical": False,
            }
        ],
        "negative_cases": [
            {
                "id": "bad-order",
                "statement": "Invalid order does not complete.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "invariants": [
            {
                "id": "scope",
                "statement": "Only sealed scope changes.",
                "origin": "trusted_source",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "tests": [
            {
                "id": "checkout-test",
                "statement": "Rejected-order path is tested.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
                "path": "tests/test_checkout.py",
            }
        ],
    }
    return (
        root
        / seal_oracle_contract(
            root,
            _write_proof_reuse(root / "oracle-input.json", payload),
            Path(".factory/oracles/contracts/worklog-checkout.json"),
        )["path"]
    )


def test_worklog_is_bound_to_current_contract_and_never_claims_external_post(
    tmp_path: Path,
) -> None:
    contract = _contract(tmp_path)
    draft = create_proof_worklog(tmp_path, contract.relative_to(tmp_path))

    assert draft["marker"] == MARKER
    assert draft["review_required"] is True
    assert "has not been posted" in draft["markdown"]
    assert "Valid checkout completes." in draft["markdown"]
    assert "Private account data is never exposed." in draft["markdown"]
    assert all(value is False for value in draft["authority"].values())
    assert verify_proof_worklog(tmp_path, Path(draft["path"]))["ok"] is True
    projection = proof_worklog_projection(tmp_path)
    assert projection["draft_count"] == 1
    assert projection["invalid_count"] == 0
    snapshot = graph_ops_snapshot(tmp_path)
    assert snapshot["facts"]["proof_worklog_draft_count"] == 1
    assert any(node["kind"] == "proof_worklog" for node in snapshot["nodes"])


def test_worklog_fails_closed_when_contract_changes(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    draft = create_proof_worklog(tmp_path, contract.relative_to(tmp_path))
    value = json.loads(contract.read_text(encoding="utf-8"))
    value["contract_sha256"] = "0" * 64
    contract.write_text(json.dumps(value), encoding="utf-8")

    checked = verify_proof_worklog(tmp_path, Path(draft["path"]))
    assert checked["ok"] is False
    assert checked["reason"] == "oracle_binding_stale"


def _heal_workspace(tmp_path, *, status="healthy", classification="ok", read_only=True):
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "calc.py").write_text(
        "def add(a, b):\n    return a + b\n", encoding="utf-8"
    )
    (tmp_path / ".hsf-harness" / "gates").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".hsf-harness" / "gates" / "unit.json").write_text(
        '{"gate": "unit", "passed": true}', encoding="utf-8"
    )
    manifest = {
        "schema": "factory.proof-request.v1",
        "gates": [
            {
                "name": "harness:unit",
                "command": ["sh", "-c", "pytest -q"],
                "inputs": ["src/calc.py"],
                "outputs": [".hsf-harness/gates/unit.json"],
                "toolchain": {"hsf": "0.6.0"},
                "environment": {"PYTHONDONTWRITEBYTECODE": "1"},
                "read_only": read_only,
            }
        ],
    }
    (tmp_path / ".factory" / "proof-requests").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".factory" / "proof-requests" / "harness.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )
    receipt = {
        "schema": "hsf.harness-heal.v2",
        "harness": "calc",
        "status": status,
        "stop_reason": "healthy",
        "repair_attempts": 1,
        "remaining_failures": [] if status == "healthy" else ["unit"],
        "rounds": [
            {
                "round": "verify",
                "gates": [
                    {"gate": "unit", "passed": False, "classification": "verification"}
                ],
            },
            {
                "round": 1,
                "action": "keep",
                "guard_ok": True,
                "changed": ["src/calc.py"],
                "gates": [
                    {
                        "gate": "unit",
                        "passed": status == "healthy",
                        "classification": classification,
                        "duration_s": 0.25,
                        "output_tail": "SECRET-TAIL",
                    }
                ],
            },
        ],
        "attribution": {
            "stage": "harness_heal",
            "n_checked": 1,
            "n_passed": 1,
            "units": [],
        },
    }
    path = tmp_path / "harness" / "receipts" / "heal-1.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt), encoding="utf-8")
    return Path("harness/receipts/heal-1.json")


def test_healthy_heal_receipt_becomes_historical_evidence(tmp_path):
    from factoryline.proof_reuse import ingest_harness_heal

    heal = _heal_workspace(tmp_path)
    result = ingest_harness_heal(tmp_path, heal, feature="calc")
    assert result["ok"] is True and result["proofs"] == []
    written = json.loads((tmp_path / result["receipt"]).read_text(encoding="utf-8"))
    assert (
        written["module"] == "hsf"
        and written["stage"] == "harness-heal"
        and written["ok"] is True
    )
    assert "SECRET-TAIL" not in json.dumps(written)
    assert written["outputs"]["authority"] == "none"
    again = ingest_harness_heal(tmp_path, heal, feature="calc")
    assert again["already_ingested"] is True and again["receipt"] == result["receipt"]


@pytest.mark.parametrize(
    "status, classification, read_only",
    [
        ("unhealthy", "ok", True),
        ("healthy", "cached", True),
        ("healthy", "flake", True),
        ("healthy", "ok", False),
    ],
)
def test_historical_gate_outcomes_cannot_become_proofs(
    tmp_path, status, classification, read_only
):
    from factoryline.proof_reuse import ingest_harness_heal

    heal = _heal_workspace(
        tmp_path, status=status, classification=classification, read_only=read_only
    )
    result = ingest_harness_heal(tmp_path, heal, feature="calc")
    assert result["proofs"] == [] and result["ok"] is (status == "healthy")


@pytest.mark.parametrize("damage", ["schema", "oversized", "symlink", "outside"])
def test_bad_heal_receipts_are_refused(tmp_path, damage):
    import os

    from factoryline.proof_reuse import ingest_harness_heal

    heal = _heal_workspace(tmp_path)
    path = tmp_path / heal
    if damage == "schema":
        path.write_text(
            json.dumps({"schema": "hsf.other", "rounds": []}), encoding="utf-8"
        )
    elif damage == "oversized":
        path.write_text(" " * 1_100_000 + "{}", encoding="utf-8")
    elif damage == "symlink":
        real = tmp_path / "real"
        real.mkdir()
        os.replace(path, real / "heal-1.json")
        path.parent.rmdir()
        path.parent.symlink_to(real, target_is_directory=True)
    else:
        heal = Path("..") / "elsewhere.json"
    with pytest.raises(ProofReuseError) as error:
        ingest_harness_heal(tmp_path, heal, feature="calc")
    assert error.value.code in {"PROOF_HARNESS_RECEIPT_INVALID", "PROOF_PATH_ESCAPE"}


def test_ingest_harness_cli(tmp_path, capsys):
    heal = _heal_workspace(tmp_path)
    assert (
        main(
            [
                "proofs",
                "ingest-harness",
                str(heal),
                "--feature",
                "calc",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["proofs"] == []


def test_harness_requests_without_outputs_are_not_recorded(tmp_path):
    from factoryline.proof_reuse import ingest_harness_heal

    heal = _heal_workspace(tmp_path)
    manifest_path = tmp_path / ".factory" / "proof-requests" / "harness.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    del manifest["gates"][0]["outputs"]
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert ingest_harness_heal(tmp_path, heal, feature="calc")["proofs"] == []


def _heal(tmp_path, *, harness="demo", status="healthy"):
    path = tmp_path / "heal.json"
    path.write_text(
        json.dumps(
            {
                "schema": "hsf.harness-heal.v2",
                "harness": harness,
                "status": status,
                "rounds": [
                    {
                        "gates": [
                            {"gate": "lint", "passed": True, "classification": "ok"}
                        ]
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_historical_heal_cannot_mint_current_proof(tmp_path, monkeypatch):
    heal = _heal(tmp_path)
    manifest = tmp_path / ".factory/proof-requests/harness.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        json.dumps({"gates": [{"name": "harness:lint", "read_only": True}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        proof_reuse,
        "record_proof",
        lambda *args, **kwargs: pytest.fail("historical import minted proof"),
    )
    first = proof_reuse.ingest_harness_heal(tmp_path, heal, feature="demo-v2")
    replay = proof_reuse.ingest_harness_heal(tmp_path, heal, feature="demo-v2")
    assert first["ok"] and first["proofs"] == []
    assert replay["already_ingested"] and replay["receipt"] == first["receipt"]
    assert json.loads((tmp_path / first["receipt"]).read_text())["feature"] == "demo-v2"


def test_legacy_harness_proofs_require_new_observation(tmp_path, monkeypatch):
    (tmp_path / "input.txt").write_text("source", encoding="utf-8")
    (tmp_path / "output.txt").write_text("result", encoding="utf-8")
    gate = {
        "name": "harness:lint",
        "read_only": True,
        "command": ["lint"],
        "inputs": ["input.txt"],
        "outputs": ["output.txt"],
        "toolchain": {},
        "environment": {},
    }
    with monkeypatch.context() as legacy:
        legacy.setattr(
            proof_reuse,
            "_proof_key",
            lambda facts: proof_reuse._sha_bytes(proof_reuse._canonical(facts)),
        )
        stale = proof_reuse.record_proof(tmp_path, gate, elapsed_ms=1)
    fresh = proof_reuse.record_proof(tmp_path, gate, elapsed_ms=1)
    stale_verification = proof_reuse.verify_proof_receipt(
        tmp_path, Path(stale["receipt"])
    )
    assert "proof key mismatch" in stale_verification["errors"]
    assert proof_reuse.verify_proof_receipt(tmp_path, Path(fresh["receipt"]))["valid"]


def test_failed_heal_is_historical_and_failed_check_blocks(tmp_path):
    heal = _heal(tmp_path, status="unhealthy")
    result = proof_reuse.ingest_harness_heal(tmp_path, heal)
    assert result["ok"] is False
    Receipt(module="hsf", stage="harness-check", feature="demo", ok=False).write(
        tmp_path
    )
    rollup = rollup_receipts(tmp_path, "demo")
    assert rollup["earliest_failing_stage"] == "hsf:harness-check"
    assert rollup["historical_stages"][0]["status"] == "failed"
    Receipt(module="hsf", stage="harness-check", feature="demo", ok=True).write(
        tmp_path
    )
    assert rollup_receipts(tmp_path, "demo")["earliest_failing_stage"] is None


@pytest.mark.parametrize("feature", [None, "invalid/name", "invalid\\name", "glob*"])
def test_invalid_heal_feature_is_refused_before_write(tmp_path, feature):
    with pytest.raises(
        proof_reuse.ProofReuseError, match="feature must be a safe identifier"
    ):
        proof_reuse.ingest_harness_heal(
            tmp_path, _heal(tmp_path, harness="invalid/name"), feature=feature
        )
    assert not (tmp_path / "receipts").exists()


def test_linked_receipt_directory_is_refused(tmp_path):
    neighbor = tmp_path / "neighbor"
    neighbor.mkdir()
    try:
        (tmp_path / "receipts").symlink_to(neighbor, target_is_directory=True)
    except OSError as error:
        pytest.skip(f"creating a temporary symlink is unavailable: {error}")
    with pytest.raises(
        proof_reuse.ProofReuseError, match="receipt directory must be a local directory"
    ):
        proof_reuse.ingest_harness_heal(tmp_path, _heal(tmp_path))
    assert not list(neighbor.iterdir())


# Consolidated tests from tests/test_e2e_proof.py


def _write_saas_proof(path: Path, value: object) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _contract_saas_proof() -> dict:
    return {
        "schema": "factory.saas-proof.contract.v1",
        "app_id": "demo",
        "provider": {
            "name": "any-oidc",
            "protocol": "oidc",
            "flow": "authorization_code_pkce",
            "issuer": "https://issuer.example",
            "audience": "demo-api",
            "pkce_required": True,
            "claims": {"subject": "sub", "tenant": "org_id", "roles": "roles"},
        },
        "promises": [{"id": "pro", "sku": "pro-monthly", "entitlement": "pro"}],
    }


def _evidence_saas_proof() -> dict:
    types = [
        "auth_success",
        "authorization_bound",
        "checkout_completed",
        "webhook_verified",
        "entitlement_granted",
        "feature_access",
    ]
    events = []
    for sequence, event_type in enumerate(types, 1):
        events.append(
            {
                "id": f"e{sequence}",
                "provider_event_id": f"p{sequence}",
                "sequence": sequence,
                "type": event_type,
                "subject": "u1",
                "tenant": "t1",
                "role": "member",
                "sku": "pro-monthly",
                "entitlement": "pro",
                "verified": True,
                "issuer": "https://issuer.example"
                if event_type == "auth_success"
                else None,
                "audience": "demo-api" if event_type == "auth_success" else None,
                "token_active": True if event_type == "auth_success" else None,
            }
        )
    return {
        "schema": "factory.saas-proof.evidence.v1",
        "app_id": "demo",
        "build_id": "b1",
        "events": events,
    }


def test_provider_neutral_lifecycle_verifies_and_projects(tmp_path: Path):
    receipt = verify_saas_proof(
        tmp_path,
        _write_saas_proof(tmp_path / "contract.json", _contract_saas_proof()),
        _write_saas_proof(tmp_path / "evidence.json", _evidence_saas_proof()),
        Path(".factory/saas-proof/latest.json"),
    )
    assert receipt["verdict"] == "verified"
    assert receipt["provider"]["name"] == "any-oidc"
    assert not any(receipt["authority"].values())
    projection = saas_proof_projection(tmp_path)
    assert projection["current_count"] == 1
    assert projection["invalid_count"] == 0


def test_missing_observation_and_stale_entitlement_block(tmp_path: Path):
    evidence = _evidence_saas_proof()
    evidence["events"] = [
        item for item in evidence["events"] if item["type"] != "webhook_verified"
    ]
    evidence["events"].extend(
        [
            {
                "id": "e7",
                "sequence": 7,
                "type": "refund",
                "subject": "u1",
                "tenant": "t1",
                "sku": "pro-monthly",
                "entitlement": "pro",
                "verified": True,
            },
        ]
    )
    receipt = verify_saas_proof(
        tmp_path,
        _write_saas_proof(tmp_path / "contract.json", _contract_saas_proof()),
        _write_saas_proof(tmp_path / "evidence.json", evidence),
        Path(".factory/saas-proof/latest.json"),
    )
    assert receipt["verdict"] == "blocked"
    assert receipt["summary"]["unknown"] == 1
    assert {item["code"] for item in receipt["findings"]} >= {
        "SAAS_PROOF_STALE_ENTITLEMENT"
    }


def test_raw_tokens_and_non_pkce_contracts_fail_closed(tmp_path: Path):
    contract = _contract_saas_proof()
    contract["provider"]["pkce_required"] = False
    with pytest.raises(SaasProofError) as error:
        verify_saas_proof(
            tmp_path,
            _write_saas_proof(tmp_path / "contract.json", contract),
            _write_saas_proof(tmp_path / "evidence.json", _evidence_saas_proof()),
            Path("out.json"),
        )
    assert error.value.code == "SAAS_PROOF_PKCE_REQUIRED"
    evidence = _evidence_saas_proof()
    evidence["access_token"] = "secret"
    with pytest.raises(SaasProofError) as error:
        verify_saas_proof(
            tmp_path,
            _write_saas_proof(tmp_path / "contract2.json", _contract_saas_proof()),
            _write_saas_proof(tmp_path / "evidence2.json", evidence),
            Path("out.json"),
        )
    assert error.value.code == "SAAS_PROOF_SECRET_REJECTED"


def test_cross_tenant_journey_and_missing_build_binding_fail_closed(tmp_path: Path):
    evidence = _evidence_saas_proof()
    evidence["events"][-1]["tenant"] = "other-tenant"
    receipt = verify_saas_proof(
        tmp_path,
        _write_saas_proof(tmp_path / "contract.json", _contract_saas_proof()),
        _write_saas_proof(tmp_path / "evidence.json", evidence),
        Path("out.json"),
    )
    assert receipt["verdict"] == "blocked"
    assert "SAAS_PROOF_CROSS_IDENTITY_OR_TENANT_JOURNEY" in {
        item["code"] for item in receipt["findings"]
    }

    missing_build = _evidence_saas_proof()
    del missing_build["build_id"]
    with pytest.raises(SaasProofError) as error:
        verify_saas_proof(
            tmp_path,
            _write_saas_proof(tmp_path / "contract2.json", _contract_saas_proof()),
            _write_saas_proof(tmp_path / "evidence2.json", missing_build),
            Path("out2.json"),
        )
    assert error.value.code == "SAAS_PROOF_CONTRACT_INVALID"


def test_provider_issuer_must_be_absolute_https(tmp_path: Path):
    contract = _contract_saas_proof()
    contract["provider"]["issuer"] = "http://issuer.example"
    with pytest.raises(SaasProofError) as error:
        verify_saas_proof(
            tmp_path,
            _write_saas_proof(tmp_path / "contract.json", contract),
            _write_saas_proof(tmp_path / "evidence.json", _evidence_saas_proof()),
            Path("out.json"),
        )
    assert error.value.code == "SAAS_PROOF_ISSUER_INVALID"


# Consolidated tests from tests/test_e2e_proof.py


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _file_sha(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _ready_workspace(root: Path) -> tuple[Path, Path]:
    changed = root / "src" / "service.py"
    intent = root / "intent.md"
    output = root / "proof.txt"
    changed.parent.mkdir(parents=True, exist_ok=True)
    changed.write_text("answer = 42\n", encoding="utf-8")
    intent.write_text(
        "The service shall return the declared answer.\n", encoding="utf-8"
    )
    output.write_text("passed\n", encoding="utf-8")
    coverage = root / "coverage"
    smoke = root / "smoke"
    coverage.mkdir(exist_ok=True)
    smoke.mkdir(exist_ok=True)
    (coverage / "requirements.json").write_text(
        json.dumps({"requirements": [{"id": "REQ_SERVICE"}]}), encoding="utf-8"
    )
    (smoke / "service.json").write_text(
        json.dumps(
            {"checks": [{"covers": ["REQ_SERVICE"], "must_fail_on_stub": True}]}
        ),
        encoding="utf-8",
    )
    record_proof(
        root,
        {
            "name": "service-unit",
            "command": ["python", "-m", "pytest"],
            "read_only": True,
            "inputs": ["src/service.py"],
            "outputs": ["proof.txt"],
        },
        elapsed_ms=10,
        replace=True,
    )
    return changed, intent


def _session(root: Path, *, passed: bool, changed_path: str = "src/service.py") -> Path:
    directory = (
        root
        / ".factory"
        / "session-recorder"
        / ("passed-run" if passed else "failed-run")
    )
    directory.mkdir(parents=True, exist_ok=True)
    current = root / changed_path
    result = {
        "schema": "factory.session-recorder.result.v1",
        "candidate_inputs": {
            "schema": "factory.session-recorder.inputs.v1",
            "scopes": [changed_path],
            "before": {changed_path: _file_sha(current) if current.exists() else None},
            "after": {changed_path: _file_sha(current) if current.exists() else None},
        },
        "workspace_delta": [
            {
                "path": changed_path,
                "status": "modified",
                "after_sha256": _file_sha(current),
            }
        ],
    }
    result_path = directory / "result.json"
    result_path.write_bytes(_canonical(result) + b"\n")
    verification = {
        "schema": "factory.session-recorder.validation.v1",
        "passed": passed,
    }
    verification_path = directory / "verification.json"
    verification_path.write_bytes(_canonical(verification) + b"\n")
    core = {
        "schema": "factory.observed-session.v1",
        "marker": "OBSERVED_SESSION_RECORDED",
        "run_id": directory.name,
        "recorded_at": "2026-08-29T12:00:00Z",
        "previous_session_sha256": None,
        "result": {
            "path": result_path.relative_to(root).as_posix(),
            "sha256": _file_sha(result_path),
        },
        "verification": {
            "path": verification_path.relative_to(root).as_posix(),
            "sha256": _file_sha(verification_path),
        },
        "agent_event": {
            "path": ".factory/agent-licenses/events/fake.json",
            "sha256": "0" * 64,
        },
        "passed": passed,
        "failure_classes": [] if passed else ["wrong_output"],
        "authority": {},
        "scope_limits": [],
    }
    receipt = {**core, "session_sha256": sha256(_canonical(core)).hexdigest()}
    session_path = directory / "session.json"
    session_path.write_bytes(_canonical(receipt) + b"\n")
    return session_path


def test_core_unrelated_passing_session_does_not_cover_candidate(tmp_path):
    changed, intent = _ready_workspace(tmp_path)
    (tmp_path / "other.py").write_text("other = 1\n")
    session = _session(tmp_path, passed=True, changed_path="other.py")
    receipt = assess_continuous_proof(
        tmp_path, "unrelated", intent, ["src/service.py"], session_path=session
    )
    assert receipt["route"] == "human_required"
    assert receipt["final_approval"] is False


def test_core_legacy_unbound_session_remains_nonready(tmp_path):
    _, intent = _ready_workspace(tmp_path)
    session = _session(tmp_path, passed=True)
    result_path = session.parent / "result.json"
    result = json.loads(result_path.read_bytes())
    del result["candidate_inputs"]
    result_path.write_bytes(_canonical(result) + b"\n")
    value = json.loads(session.read_bytes())
    value["result"]["sha256"] = _file_sha(result_path)
    core = {key: item for key, item in value.items() if key != "session_sha256"}
    value["session_sha256"] = sha256(_canonical(core)).hexdigest()
    session.write_bytes(_canonical(value) + b"\n")
    receipt = assess_continuous_proof(
        tmp_path, "legacy", intent, ["src/service.py"], session_path=session
    )
    assert receipt["route"] == "human_required"
    assert receipt["final_approval"] is False


@pytest.mark.parametrize("child", ["result.json", "verification.json"])
def test_core_nested_session_drift_invalidates_outer_proof(tmp_path, child):
    changed, intent = _ready_workspace(tmp_path)
    session = _session(tmp_path, passed=True)
    receipt = assess_continuous_proof(
        tmp_path, "nested", intent, ["src/service.py"], session_path=session
    )
    assert receipt["route"] == "review_ready"
    (session.parent / child).unlink()
    checked = verify_continuous_proof(tmp_path, Path(receipt["artifacts"]["json"]))
    assert checked["ok"] is False
    assert checked["marker"] == "CONTINUOUS_PROOF_STALE"


@pytest.mark.parametrize("deleted", [False, True])
def test_real_readonly_recorder_binds_already_applied_candidate(tmp_path, deleted):
    import sys
    from test_evidence_supply_line import _admission
    from factoryline.run_admission import prepare_admission
    from factoryline.session_recorder import run_observed_session
    from factoryline.continuous_proof import (
        _session_evidence,
        _session_matches_candidate,
    )

    changed = tmp_path / "service.py"
    changed.write_text("answer = 43\n")
    if deleted:
        changed.unlink()
    manifest = tmp_path / "validators.json"
    condition = (
        "not Path('service.py').exists()"
        if deleted
        else "Path('service.py').read_text() == 'answer = 43\\n'"
    )
    manifest.write_text(
        json.dumps(
            {
                "schema": "factory.session-recorder.validators.v1",
                "verifier_subject": "independent-verifier",
                "validators": [
                    {
                        "id": "candidate-check",
                        "argv": [
                            sys.executable,
                            "-c",
                            "from pathlib import Path; assert " + condition,
                        ],
                        "timeout_seconds": 10,
                    }
                ],
            }
        )
    )
    _admission(tmp_path)
    request = tmp_path / "request.json"
    payload = json.loads(request.read_text())
    payload["id"] = "candidate-observation"
    payload["paths"] = ["service.py"]
    request.write_text(json.dumps(payload))
    passport = next((tmp_path / ".factory" / "loop-passports").rglob("*.json"))
    admission = Path(prepare_admission(tmp_path, passport, request)["path"])
    run = run_observed_session(
        tmp_path,
        admission,
        manifest,
        [sys.executable, "-c", "pass"],
        "candidate-observation",
    )
    session = _session_evidence(tmp_path, Path(run["path"]))
    assert session["state"] == "verified_passed"
    assert _session_matches_candidate(tmp_path, session, ["service.py"]) is True
    changed.write_text("unexpected = True\n")
    assert _session_matches_candidate(tmp_path, session, ["service.py"]) is False


def _assess(root: Path, **kwargs):
    changed, intent = _ready_workspace(root)
    return assess_continuous_proof(
        root,
        kwargs.pop("workflow_id", "change-one"),
        intent,
        [changed.relative_to(root).as_posix()],
        recorded_at=kwargs.pop(
            "recorded_at", datetime(2026, 8, 29, 12, 0, tzinfo=timezone.utc)
        ),
        **kwargs,
    )


def test_core_missing_session_routes_to_evidence_required_and_writes_views(
    tmp_path: Path,
) -> None:
    receipt = _assess(tmp_path)

    assert receipt["schema"] == "factory.continuous-proof.v1"
    assert receipt["route"] == "evidence_required"
    assert receipt["next_action"]["action"] == "record_observed_session"
    assert receipt["final_approval"] is False
    assert all(value is False for value in receipt["authority"].values())
    assert all(Path(path).is_file() for path in receipt["artifacts"].values())
    assert (
        verify_continuous_proof(tmp_path, Path(receipt["artifacts"]["json"]))["ok"]
        is True
    )


def test_core_passing_session_routes_to_human_review_ready(tmp_path: Path) -> None:
    changed, intent = _ready_workspace(tmp_path)
    session = _session(tmp_path, passed=True)

    receipt = assess_continuous_proof(
        tmp_path,
        "passing-change",
        intent,
        [changed.relative_to(tmp_path).as_posix()],
        session_path=session,
        recorded_at=datetime(2026, 8, 29, 12, 1, tzinfo=timezone.utc),
    )

    assert receipt["session"]["state"] == "verified_passed"
    assert receipt["route"] == "review_ready"
    assert "sudhi.app" not in Path(receipt["artifacts"]["markdown"]).read_text(
        encoding="utf-8"
    )
    assert receipt["next_action"]["action"] == "human_review_record"
    assert receipt["final_approval"] is False


def test_core_failed_session_routes_to_human_required(tmp_path: Path) -> None:
    changed, intent = _ready_workspace(tmp_path)
    session = _session(tmp_path, passed=False)

    receipt = assess_continuous_proof(
        tmp_path,
        "failed-change",
        intent,
        [changed.relative_to(tmp_path).as_posix()],
        session_path=session,
        recorded_at=datetime(2026, 8, 29, 12, 2, tzinfo=timezone.utc),
    )

    assert receipt["session"]["state"] == "verified_failed"
    assert receipt["route"] == "human_required"
    markdown = Path(receipt["artifacts"]["markdown"]).read_text(encoding="utf-8")
    assert markdown.count("https://sudhi.app/?ref=cf-receipt)") == 1
    assert receipt["session"]["failure_classes"] == ["wrong_output"]


def test_core_intent_and_changed_byte_drift_fail_closed(tmp_path: Path) -> None:
    receipt = _assess(tmp_path)
    receipt_path = Path(receipt["artifacts"]["json"])
    (tmp_path / "intent.md").write_text("changed intent\n", encoding="utf-8")

    stale = verify_continuous_proof(tmp_path, receipt_path)
    assert stale == {
        "schema": "factory.continuous-proof.v1",
        "marker": "CONTINUOUS_PROOF_STALE",
        "ok": False,
        "path": receipt_path.relative_to(tmp_path).as_posix(),
        "reason": "intent",
    }

    second = _assess(tmp_path, workflow_id="change-two")
    second_path = Path(second["artifacts"]["json"])
    (tmp_path / "src" / "service.py").write_text("answer = 0\n", encoding="utf-8")
    assert verify_continuous_proof(tmp_path, second_path)["reason"] == "changed_bytes"


def test_core_tampered_receipt_is_invalid(tmp_path: Path) -> None:
    receipt = _assess(tmp_path)
    path = Path(receipt["artifacts"]["json"])
    value = json.loads(path.read_text(encoding="utf-8"))
    value["route"] = "review_ready"
    path.write_text(json.dumps(value), encoding="utf-8")

    checked = verify_continuous_proof(tmp_path, path)
    assert checked["ok"] is False
    assert checked["marker"] == "CONTINUOUS_PROOF_INVALID"


def test_core_scoped_repair_requires_fresh_reverification(tmp_path: Path) -> None:
    changed, intent = _ready_workspace(tmp_path)
    scope = create_repair_scope(tmp_path, "service-fix", ["src/service.py"])
    scope_artifacts = write_repair_scope_artifacts(
        scope, tmp_path, tmp_path / ".factory" / "repair"
    )
    patch = tmp_path / ".factory" / "repair" / "candidate.patch"
    patch.write_text(
        "diff --git a/src/service.py b/src/service.py\n--- a/src/service.py\n+++ b/src/service.py\n@@ -1 +1 @@\n-answer = 42\n+answer = 43\n",
        encoding="utf-8",
    )

    receipt = assess_continuous_proof(
        tmp_path,
        "repair-change",
        intent,
        [changed.relative_to(tmp_path).as_posix()],
        repair_scope_path=Path(scope_artifacts["paths"]["json"]),
        repair_patch_path=patch,
        recorded_at=datetime(2026, 8, 29, 12, 3, tzinfo=timezone.utc),
    )

    assert receipt["repair"]["state"] == "candidate_scoped"
    assert receipt["route"] == "reverification_required"
    assert receipt["authority"]["patch_apply"] is False

    # A human applies the reviewed candidate outside FactoryLine, then a fresh
    # observed session binds the resulting bytes back to the prior receipt.
    changed.write_text("answer = 43\n", encoding="utf-8")
    (tmp_path / "proof.txt").write_text("passed again\n", encoding="utf-8")
    record_proof(
        tmp_path,
        {
            "name": "service-unit",
            "command": ["python", "-m", "pytest"],
            "read_only": True,
            "inputs": ["src/service.py"],
            "outputs": ["proof.txt"],
        },
        elapsed_ms=11,
        replace=True,
    )
    session = _session(tmp_path, passed=True)
    follow_up = assess_continuous_proof(
        tmp_path,
        "repair-change-follow-up",
        intent,
        [changed.relative_to(tmp_path).as_posix()],
        session_path=session,
        session_phase="post_repair",
        prior_receipt_path=Path(receipt["artifacts"]["json"]),
        recorded_at=datetime(2026, 8, 29, 12, 4, tzinfo=timezone.utc),
    )

    assert follow_up["repair"]["state"] == "candidate_scoped_prior"
    assert follow_up["repair_reverified"] is True
    assert follow_up["route"] == "review_ready"
    assert follow_up["prior"]["receipt_sha256"] == receipt["receipt_sha256"]
    assert follow_up["final_approval"] is False


def test_core_history_preserves_counts_and_claim_limits(tmp_path: Path) -> None:
    _assess(
        tmp_path,
        workflow_id="first",
        recorded_at=datetime(2026, 8, 29, 12, 0, tzinfo=timezone.utc),
    )
    changed, intent = _ready_workspace(tmp_path)
    session = _session(tmp_path, passed=True)
    assess_continuous_proof(
        tmp_path,
        "second",
        intent,
        [changed.relative_to(tmp_path).as_posix()],
        session_path=session,
        recorded_at=datetime(2026, 8, 29, 12, 1, tzinfo=timezone.utc),
    )

    history = continuous_proof_history(tmp_path)
    assert history["verified_record_count"] == 2
    assert history["route_counts"] == {"evidence_required": 1, "review_ready": 1}
    assert history["latest"]["workflow_id"] == "second"
    assert "not unique users" in history["claim_limits"][0]
    assert "savings" in history["claim_limits"][1]


def test_cli_assess_verify_and_history_are_machine_readable(
    tmp_path: Path, capsys
) -> None:
    changed, intent = _ready_workspace(tmp_path)
    assert (
        main(
            [
                "proof-ops",
                "assess",
                "--root",
                str(tmp_path),
                "--workflow-id",
                "cli-change",
                "--intent",
                str(intent),
                "--changed",
                changed.relative_to(tmp_path).as_posix(),
                "--json",
            ]
        )
        == 0
    )
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["route"] == "evidence_required"
    assert (
        main(
            [
                "proof-ops",
                "verify",
                receipt["artifacts"]["json"],
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert main(["proof-ops", "history", "--root", str(tmp_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["verified_record_count"] == 1


def test_graph_projects_continuous_proof_history_read_only(tmp_path: Path) -> None:
    _assess(tmp_path)

    snapshot = graph_ops_snapshot(tmp_path)

    assert snapshot["continuous_proof"]["count"] == 1
    assert snapshot["facts"]["continuous_proof_count"] == 1
    assert snapshot["facts"]["continuous_proof_latest_route"] == "evidence_required"
    assert "GRAPH_OPS_CONTINUOUS_PROOF_READ_ONLY" in snapshot["markers"]
    assert all(
        value is False for value in snapshot["continuous_proof"]["authority"].values()
    )


# --- Merged from test_proofsearch.py; test definitions and fixtures retained ---


def _sha_continuous_proof(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _lineages(root: Path) -> tuple[Path, Path]:
    base_steps = [
        {
            "sequence": 1,
            "superstep": 0,
            "node_id": "builder",
            "checkpoint_id": "cp-1",
            "reads": [],
            "writes": [],
            "evidence": [],
            "side_effects": [],
            "decision": {"route": "verify", "reason": "implementation ready"},
        }
    ]
    candidate_steps = [
        {**base_steps[0], "decision": {"route": "repair", "reason": "proof failed"}}
    ]
    left_steps, right_steps = root / "left-steps.json", root / "right-steps.json"
    left_steps.write_text(json.dumps(base_steps), encoding="utf-8")
    right_steps.write_text(json.dumps(candidate_steps), encoding="utf-8")
    left, right = root / "left.lineage.json", root / "right.lineage.json"
    seal_graph_lineage("baseline", "checkout", left_steps, left)
    seal_graph_lineage("candidate", "checkout", right_steps, right)
    return left, right


def _plan_continuous_proof(root: Path) -> Path:
    left, right = _lineages(root)
    destination = root / ".factory" / "proofsearch" / "plan.json"
    create_proofsearch_plan(
        root, left, right, ["src/service.py", "tests/test_service.py"], destination
    )
    return destination


def _candidate_continuous_proof(
    root: Path,
    candidate_id: str,
    *,
    risk: int,
    lines: int,
    killed: int = 2,
    total: int = 2,
    changed: list[str] | None = None,
    status: str = "passed",
    tokens: int | None = None,
) -> dict:
    patch = root / f"{candidate_id}.patch"
    patch.write_text(
        f"diff --git a/src/service.py b/src/service.py\n+{candidate_id}\n",
        encoding="utf-8",
    )
    receipt = root / f"{candidate_id}-proof.json"
    receipt.write_text(
        json.dumps({"candidate": candidate_id, "passed": status == "passed"}),
        encoding="utf-8",
    )
    return {
        "candidate_id": candidate_id,
        "patch": {
            "path": patch.relative_to(root).as_posix(),
            "sha256": _sha_continuous_proof(patch),
        },
        "changed_paths": changed or ["src/service.py"],
        "proofs": [
            {
                "name": "unit",
                "required": True,
                "status": status,
                "receipt": {
                    "path": receipt.relative_to(root).as_posix(),
                    "sha256": _sha_continuous_proof(receipt),
                },
                "elapsed_ms": 100 + risk,
                "tokens": tokens,
                "cost_usd": None,
            }
        ],
        "mutation": {"killed": killed, "total": total},
        "guardrails": {
            "weakens_tests": False,
            "suppresses_errors": False,
            "expands_scope": False,
        },
        "risk_score": risk,
        "changed_lines": lines,
    }


def _request(
    root: Path, plan: Path, candidates: list[dict], *, baseline: dict | None = None
) -> Path:
    payload = {
        "schema": "factory.proofsearch-request.v1",
        "plan": {
            "path": plan.relative_to(root).as_posix(),
            "sha256": _sha_continuous_proof(plan),
        },
        "candidates": candidates,
    }
    if baseline is not None:
        payload["paired_baseline"] = baseline
    path = root / "request.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_proofsearch_selects_smallest_low_risk_verified_candidate_and_explains_losers(
    tmp_path: Path,
):
    plan = _plan_continuous_proof(tmp_path)
    request = _request(
        tmp_path,
        plan,
        [
            _candidate_continuous_proof(tmp_path, "wide", risk=20, lines=80),
            _candidate_continuous_proof(tmp_path, "winner", risk=5, lines=12),
            _candidate_continuous_proof(tmp_path, "hollow", risk=1, lines=4, killed=1),
        ],
    )
    output = tmp_path / ".factory" / "proofsearch" / "evaluation.json"

    result = evaluate_proofsearch(tmp_path, request, output)

    assert result["marker"] == "PROOFSEARCH_WINNER_VERIFIED"
    assert result["winner"] == "winner"
    candidates = {item["candidate_id"]: item for item in result["candidates"]}
    assert candidates["hollow"]["reasons"] == ["HOLLOW_CANDIDATE_TESTS"]
    assert candidates["wide"]["reasons"] == ["PARETO_DOMINATED_BY_VERIFIED_WINNER"]
    assert result["apply"] is False
    assert all(value is False for value in result["authority"].values())
    assert result["savings"] == {
        "elapsed_ms": None,
        "tokens": None,
        "cost_usd": None,
        "productivity": None,
        "evidence": "unavailable",
    }
    assert verify_proofsearch_evaluation(tmp_path, output)["valid"] is True


def test_proofsearch_rejects_scope_escape_failed_proof_and_declared_unsafe_behavior(
    tmp_path: Path,
):
    plan = _plan_continuous_proof(tmp_path)
    escaped = _candidate_continuous_proof(
        tmp_path, "escaped", risk=1, lines=1, changed=["secrets.txt"], status="failed"
    )
    escaped["guardrails"]["weakens_tests"] = True
    escaped["guardrails"]["suppresses_errors"] = True
    request = _request(
        tmp_path,
        plan,
        [
            escaped,
            _candidate_continuous_proof(
                tmp_path, "hollow", risk=2, lines=2, killed=0, total=1
            ),
        ],
    )

    result = evaluate_proofsearch(tmp_path, request, tmp_path / "evaluation.json")

    assert result["marker"] == "PROOFSEARCH_NO_ELIGIBLE_CANDIDATE"
    assert result["winner"] is None
    reasons = next(
        item["reasons"]
        for item in result["candidates"]
        if item["candidate_id"] == "escaped"
    )
    assert reasons == [
        "CANDIDATE_SCOPE_ESCAPE",
        "ERROR_SUPPRESSION_DECLARED",
        "REQUIRED_PROOF_FAILED",
        "TEST_WEAKENING_DECLARED",
    ]


def test_proofsearch_reports_exact_paired_savings_but_never_infers_productivity(
    tmp_path: Path,
):
    plan = _plan_continuous_proof(tmp_path)
    request = _request(
        tmp_path,
        plan,
        [
            _candidate_continuous_proof(tmp_path, "a", risk=1, lines=2, tokens=40),
            _candidate_continuous_proof(tmp_path, "b", risk=2, lines=3, tokens=50),
        ],
        baseline={"elapsed_ms": 500, "tokens": 100, "cost_usd": 1.0},
    )

    result = evaluate_proofsearch(tmp_path, request, tmp_path / "evaluation.json")

    assert result["savings"] == {
        "elapsed_ms": 399,
        "tokens": 60,
        "cost_usd": None,
        "productivity": None,
        "evidence": "exact_paired_baseline",
    }


def test_proofsearch_fails_closed_for_tampered_evidence_and_candidate_bounds(
    tmp_path: Path,
):
    plan = _plan_continuous_proof(tmp_path)
    candidate = _candidate_continuous_proof(tmp_path, "a", risk=1, lines=2)
    other = _candidate_continuous_proof(tmp_path, "b", risk=2, lines=3)
    request = _request(tmp_path, plan, [candidate, other])
    (tmp_path / "a.patch").write_text("tampered", encoding="utf-8")

    with pytest.raises(ProofSearchError) as failure:
        evaluate_proofsearch(tmp_path, request, tmp_path / "evaluation.json")
    assert failure.value.code == "PROOFSEARCH_EVIDENCE_HASH_MISMATCH"

    too_many = [
        _candidate_continuous_proof(tmp_path, f"c{index}", risk=index, lines=index + 1)
        for index in range(13)
    ]
    bounded = _request(tmp_path, plan, too_many)
    with pytest.raises(ProofSearchError) as count_failure:
        evaluate_proofsearch(tmp_path, bounded, tmp_path / "evaluation.json")
    assert count_failure.value.code == "PROOFSEARCH_CANDIDATE_COUNT"


def test_proofsearch_rejects_a_declared_pass_that_the_receipt_does_not_support(
    tmp_path: Path,
):
    plan = _plan_continuous_proof(tmp_path)
    dishonest = _candidate_continuous_proof(tmp_path, "dishonest", risk=1, lines=2)
    receipt = tmp_path / "dishonest-proof.json"
    receipt.write_text(
        json.dumps({"candidate": "dishonest", "passed": False}), encoding="utf-8"
    )
    dishonest["proofs"][0]["receipt"]["sha256"] = _sha_continuous_proof(receipt)
    request = _request(
        tmp_path,
        plan,
        [dishonest, _candidate_continuous_proof(tmp_path, "honest", risk=2, lines=3)],
    )

    result = evaluate_proofsearch(tmp_path, request, tmp_path / "evaluation.json")

    candidates = {item["candidate_id"]: item for item in result["candidates"]}
    assert result["winner"] == "honest"
    assert candidates["dishonest"]["eligible"] is False
    assert candidates["dishonest"]["reasons"] == ["PROOF_RECEIPT_STATUS_MISMATCH"]


def test_proofsearch_cli_plan_evaluate_and_verify(tmp_path: Path, capsys):
    left, right = _lineages(tmp_path)
    plan = tmp_path / ".factory" / "proofsearch" / "plan.json"
    assert (
        main(
            [
                "proofsearch",
                "plan",
                "--root",
                str(tmp_path),
                "--baseline",
                str(left),
                "--candidate",
                str(right),
                "--changed",
                "src/service.py",
                "--out",
                str(plan),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["marker"] == "PROOFSEARCH_PLAN_SEALED"
    request = _request(
        tmp_path,
        plan,
        [
            _candidate_continuous_proof(tmp_path, "a", risk=1, lines=2),
            _candidate_continuous_proof(tmp_path, "b", risk=2, lines=3),
        ],
    )
    evaluation = tmp_path / ".factory" / "proofsearch" / "evaluation.json"
    assert (
        main(
            [
                "proofsearch",
                "evaluate",
                str(request),
                "--root",
                str(tmp_path),
                "--out",
                str(evaluation),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["winner"] == "a"
    assert (
        main(
            [
                "proofsearch",
                "verify",
                str(evaluation),
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    assert (
        json.loads(capsys.readouterr().out)["marker"]
        == "PROOFSEARCH_EVALUATION_VERIFIED"
    )


def test_recorder_detects_validator_source_mutation(tmp_path, monkeypatch):
    from factoryline import session_recorder as recorder

    source = tmp_path / "source.py"
    source.write_text("value = 1\n")
    manifest = tmp_path / "validators.json"
    manifest.write_text("{}")

    def run(argv, workspace, timeout):
        if argv == ["validator"]:
            source.write_text("value = 2\n")
        return {"status": "completed", "exit_code": 0}

    monkeypatch.setattr(recorder, "_run", run)
    result = recorder._execute_observed(
        tmp_path,
        ["agent"],
        {
            "timeout": 1,
            "scopes": ["source.py"],
            "validators": [{"id": "v", "argv": ["validator"], "timeout_seconds": 1}],
            "manifest": "validators.json",
            "manifest_sha256": recorder._file_sha(manifest),
        },
    )
    assert "hollow_validator" in result["failures"]
    assert result["changes"][0]["path"] == "source.py"
    assert result["candidate_inputs"]["before"] != result["candidate_inputs"]["after"]


def test_recorder_snapshot_prunes_dependency_trees(tmp_path, monkeypatch):
    from factoryline import session_recorder as recorder

    dependency = tmp_path / "node_modules" / "nested"
    dependency.mkdir(parents=True)
    (dependency / "ignored.py").write_text("ignored")
    (tmp_path / "source.py").write_text("value = 1\n")
    visited = []
    original = recorder.os.walk

    def walk(root):
        for row in original(root):
            visited.append(Path(row[0]))
            yield row

    monkeypatch.setattr(recorder.os, "walk", walk)
    assert set(recorder._snapshot(tmp_path)) == {"source.py"}
    assert all("node_modules" not in path.parts for path in visited)


def test_validator_restore_does_not_erase_observed_scope_escape(tmp_path, monkeypatch):
    from factoryline import session_recorder as recorder

    source = tmp_path / "outside.py"
    source.write_text("original")
    manifest = tmp_path / "validators.json"
    manifest.write_text("{}")

    def run(argv, workspace, timeout):
        if argv == ["mutate"]:
            source.write_text("modified")
        if argv == ["restore"]:
            source.write_text("original")
        return {"status": "completed", "exit_code": 0}

    monkeypatch.setattr(recorder, "_run", run)
    result = recorder._execute_observed(
        tmp_path,
        ["agent"],
        {
            "timeout": 1,
            "scopes": ["allowed.py"],
            "validators": [
                {"id": name, "argv": [name], "timeout_seconds": 1}
                for name in ["mutate", "restore"]
            ],
            "manifest": "validators.json",
            "manifest_sha256": recorder._file_sha(manifest),
        },
    )
    assert result["changes"] == []
    assert result["scope_escapes"] == ["outside.py"]
    assert result["candidate_drifted"] is True
    assert result["failures"]


def test_session_projection_binds_one_read_and_rechecks_bound_files(
    tmp_path, monkeypatch
):
    from factoryline import agent_contract, session_recorder, continuous_proof

    _ready_workspace(tmp_path)
    path = _session(tmp_path, passed=True)
    expected = _file_sha(path)
    document, absolute, relative = agent_contract.load_session_input(
        tmp_path, path, "session"
    )
    assert (absolute, relative) == agent_contract.session_relative(
        tmp_path, path, "session"
    )
    assert agent_contract.inside_session_scope("src/main.py", ["src"])
    assert not agent_contract.inside_session_scope("src2/main.py", ["src"])
    verified, projected, digest = agent_contract.session_evidence(tmp_path, path)
    assert verified["ok"] and projected == document and digest == expected
    read = Path.read_bytes
    reads = 0

    def change_after_read(source):
        nonlocal reads
        raw = read(source)
        if source == path.resolve():
            reads += 1
            source.write_bytes(b"{}")
        return raw

    monkeypatch.setattr(Path, "read_bytes", change_after_read)
    result = continuous_proof._session_evidence(tmp_path.resolve(), path)
    assert reads == 1
    assert result["state"] == "verified_passed"
    assert result["binding"]["sha256"] == expected
    assert (
        session_recorder.verify_session_receipt is agent_contract.verify_session_receipt
    )
    assert not session_recorder.verify_session_receipt(tmp_path, path)["ok"]
    _session(tmp_path, passed=True)
    path.with_name("result.json").write_bytes(b"{}")
    assert (
        session_recorder.verify_session_receipt(tmp_path, path)["marker"]
        == "OBSERVED_SESSION_STALE"
    )


def test_local_aggregate_deduplicates_and_redacts() -> None:
    rows = [
        ("a" * 64, "b" * 64, "SURVIVED"),
        ("a" * 64, "b" * 64, "SURVIVED"),
        ("c" * 64, "d" * 64, "CAUGHT"),
    ]
    result = build_learning_summary(
        rows, consent=True, operator_types={"a" * 64: "comparison"}
    )
    assert result["counts"] == {"caught": 1, "survived": 1}
    assert result["triagePriority"] == "comparison"
    assert "boundary" in result["recommendedAction"]
    serialized = json.dumps(result)
    for secret in ("a" * 64, "b" * 64, "c" * 64, "d" * 64):
        assert secret not in serialized
    assert all(value is False for value in result["authority"].values())


def test_local_aggregate_requires_opt_in_and_verified_inputs() -> None:
    item = ("a" * 64, "b" * 64, "CAUGHT")
    with pytest.raises(ValueError, match="consent"):
        build_learning_summary([item])
    for bad in (
        ("invalid", "b" * 64, "CAUGHT"),
        ("a" * 64, "b" * 64, "UNKNOWN"),
        ("a" * 64,),
    ):
        with pytest.raises(ValueError):
            build_learning_summary([bad], consent=True)
    with pytest.raises(ValueError, match="conflicting"):
        build_learning_summary([item, (*item[:2], "SURVIVED")], consent=True)
    with pytest.raises(ValueError, match="operator"):
        build_learning_summary(
            [item], consent=True, operator_types={"a" * 64: "secret"}
        )
    assert build_learning_summary([], consent=True)["triagePriority"] is None


def test_first_proof_selects_executed_semantic_helper(tmp_path):
    from factoryline.adoption import _first_proof_choose_site

    (tmp_path / "checkout.py").write_text(
        "def free_shipping(subtotal):\n    return subtotal >= 50\n\n"
        "def total(subtotal):\n    return subtotal + (0 if free_shipping(subtotal) else 5)\n\n"
        "def unrelated(x):\n    return x >= 0\n"
    )
    candidate = {"module_file": "checkout.py", "function": "total"}
    chosen = _first_proof_choose_site({"original": tmp_path}, candidate, {2, 5})
    assert chosen[:2] == ("subtotal >= 50", "subtotal < 50")
    assert chosen[3:] == ("free_shipping", 2)
    assert (
        _first_proof_choose_site({"original": tmp_path}, candidate, {5, 8})[1]
        == "return None"
    )
    assert _first_proof_choose_site({"original": tmp_path}, candidate, {2, 8}) is None


def test_first_proof_return_only_cannot_emit_caught_receipt(tmp_path, monkeypatch):
    from factoryline import adoption

    (tmp_path / "checkout.py").write_text("def total(subtotal):\n    return subtotal\n")
    candidate = {
        "module_file": "checkout.py",
        "function": "total",
        "nodeid": "test_total.py::test_total",
    }
    monkeypatch.setattr(adoption, "_first_proof_trace", lambda *args: (None, {2}))
    row, proof = adoption._first_proof_try(
        tmp_path, tmp_path, {"original": tmp_path}, 0, candidate
    )
    assert row["outcome"] == "no_executed_semantic_mutation"
    assert proof is None
    assert "receipt_sha256" not in row


def test_first_proof_semantic_return_preserves_scalar_type_and_skips_effects():
    import ast

    for before, after in [(0, 1), (12, 0), (1.5, 0.0), (False, True), (True, False)]:
        mutated = _semantic_return(ast.Constant(value=before))
        assert isinstance(mutated, ast.Constant)
        assert type(mutated.value) is type(before) and mutated.value == after
    for expr in ("None", "'text'", "a + 0", "a + call()", "a - obj.value"):
        assert _semantic_return(ast.parse(expr, mode="eval").body) is None


@pytest.mark.parametrize("term", ["a + b", "a - b", "a + 5"])
def test_first_proof_changes_arithmetic_without_breaking_return_type(tmp_path, term):
    from factoryline.adoption import _first_proof_choose_site
    from factoryline.repair_loop import _repair_mutant

    path = tmp_path / "total.py"
    source = f"def total(a, b):\n    return {term}\n"
    path.write_text(source)
    candidate = {"module_file": path.name, "function": "total"}
    chosen = _first_proof_choose_site({"original": tmp_path}, candidate, {2})
    assert chosen == (
        f"return {term}",
        "return a",
        "def total(a, b):\n    return a\n",
        "total",
        2,
    )
    for broken in ("return a", "return None"):
        mutation = dict(line=2, original=chosen[0], broken=broken)
        assert _repair_mutant(path, "total", mutation).decode() == source.replace(
            chosen[0], broken
        )
    assert path.read_text() == source


def test_first_proof_copy_parallelizes_large_batches(tmp_path, monkeypatch):
    import threading
    from factoryline import e2e_proof

    root = tmp_path / "source"
    root.mkdir()
    for i in range(32):
        (root / f"{i}.txt").write_text(str(i))
    original = e2e_proof.shutil.copy2
    entered = threading.Event()
    lock = threading.Lock()
    threads = set()

    def observed(src, dst):
        with lock:
            threads.add(threading.get_ident())
            if len(threads) >= 2:
                entered.set()
        entered.wait(0.2)
        return original(src, dst)

    monkeypatch.setattr(e2e_proof.shutil, "copy2", observed)
    e2e_proof._first_proof_copy(root, tmp_path / "dest")
    assert len(threads) >= 2


def test_first_proof_copy_preserves_limits_and_copy_errors(tmp_path, monkeypatch):
    from factoryline import e2e_proof

    root = tmp_path / "source"
    root.mkdir()
    for i in range(32):
        (root / f"{i}.txt").write_bytes(b"1234")
    with pytest.raises(e2e_proof.AdoptionError, match="repository is too large"):
        e2e_proof._first_proof_copy(root, tmp_path / "limited", max_bytes=127)

    def fail_copy(src, dst):
        raise OSError("copy failed")

    monkeypatch.setattr(e2e_proof.shutil, "copy2", fail_copy)
    with pytest.raises(OSError, match="copy failed"):
        e2e_proof._first_proof_copy(root, tmp_path / "failed")


def test_first_proof_parallel_copy_exact_limit_and_workspace_isolation(tmp_path):
    from factoryline.e2e_proof import _first_proof_copy

    root = tmp_path / "source"
    root.mkdir()
    for i in range(129):
        (root / f"{i}.py").write_bytes(b"a=1")
    out = tmp_path / "copy"
    _first_proof_copy(root, out, max_bytes=387)
    assert len(list(out.iterdir())) == 129
    assert all((out / f"{i}.py").read_bytes() == b"a=1" for i in range(129))
    (out / "128.py").write_bytes(b"a=2")
    assert (root / "128.py").read_bytes() == b"a=1"
