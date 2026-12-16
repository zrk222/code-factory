from __future__ import annotations

import json
import os
from pathlib import Path
import sys

import pytest

from factoryline.cli import main
from factoryline.e2e_proof import (
    E2EProofError,
    public_e2e_proof_receipt,
    validate_e2e_proof_manifest,
    validate_e2e_proof_receipt,
    verify_e2e_proof,
    write_e2e_proof_artifacts,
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
) -> None:
    manifest = _manifest(tmp_path)
    validated_manifest = validate_e2e_proof_manifest(tmp_path, manifest)
    receipt = verify_e2e_proof(tmp_path, manifest)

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


def test_maven_fixture_retries_only_transient_dependency_transfers():
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required to exercise the Maven fixture warmup")
    script = Path(__file__).with_name("qualify_native_first_proof.mjs").as_uri()
    source = """
import assert from 'node:assert/strict';
const { warmMaven } = await import(process.argv[1]);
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
"""
    result = subprocess.run(
        [node, "--input-type=module", "--eval", source, script],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr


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
    destination = tmp_path / "isolated"
    destination.mkdir()
    real_open = e2e_proof._maven_windows_open_relative
    changed = False

    def mutate_before_open(api, parent, name, directory, expected=None, volume=None):
        nonlocal changed
        if name == cache_file.name and not directory and not changed:
            changed = True
            cache_file.write_bytes(b"replaced")
        return real_open(api, parent, name, directory, expected, volume)

    monkeypatch.setattr(e2e_proof, "_maven_windows_open_relative", mutate_before_open)
    with pytest.raises(ValueError, match="changed during isolated copy"):
        e2e_proof._maven_windows_repository(source, destination)
    assert changed
    assert not tuple(destination.iterdir())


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
