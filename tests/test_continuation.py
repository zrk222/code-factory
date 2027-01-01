import json
import hashlib
from pathlib import Path
import pytest
from factoryline.assembly import ModuleStatus
from factoryline.continuation import (
    ContinuationError,
    continue_assembly,
    resolve_feature,
    resolve_ssat,
)
from factoryline.run_metrics import public_metrics
import sys
from factoryline.fix_workflow import (
    FixWorkflowError,
    run_fix_workflow,
    run_repair_branch_comparison,
)
from factoryline.live_feedback import LiveFeedbackError, run_live_feedback
from factoryline.senior_assurance import _source_digest


def _release_contract_fixture(
    root, feature, required_stages, *, path=None, sources=(), candidate=None
):
    from factoryline.oracle_firewall import capture_intent_handoff, seal_oracle_contract
    from factoryline.release_contract import _sha

    agent = {
        "schema": "factory.agent-identity.v1",
        "subject": "release-owner",
        "provider": "local",
        "model": "test-reviewer",
    }
    brief = root / "brief.md"
    brief.write_text("Keep each required release gate traceable.", encoding="utf-8")
    handoff = capture_intent_handoff(
        root,
        brief,
        agent,
        "release",
        Path(f".factory/oracles/handoffs/{feature}.json"),
    )

    def rule(identifier, statement, **extra):
        return {
            "id": identifier,
            "statement": statement,
            "origin": "human_confirmed",
            "effect": "blocking",
            "source_id": "original-intent",
            "critical": True,
            **extra,
        }

    oracle_input = {
        "schema": "factory.oracle-contract-input.v1",
        "id": f"release-{feature}",
        "version": 1,
        "approved_by": "Release Owner",
        "approval_rationale": "A human reviewed the release boundary.",
        "scope_paths": ["."],
        "handoff": handoff["path"],
        "sources": list(sources),
        "requirements": [rule("intent", "Preserve the approved intent.")],
        "forbidden_behaviors": [rule("weaken", "Do not weaken a required gate.")],
        "gates": [
            rule(
                "proof",
                "A proof receipt is required.",
                comparison="present",
                value=True,
            )
        ],
        "exceptions": [
            {
                "id": "note",
                "statement": "A future policy note remains advisory.",
                "origin": "human_confirmed",
                "effect": "advisory",
                "source_id": "original-intent",
                "critical": False,
            }
        ],
        "negative_cases": [rule("negative", "A missing receipt cannot pass.")],
        "invariants": [rule("bound", "Evidence stays bound to this feature.")],
        "tests": [
            rule(
                "test",
                "The required proof test must run.",
                path="tests/test_release.py",
            )
        ],
    }
    source = root / "oracle-input.json"
    source.write_text(json.dumps(oracle_input), encoding="utf-8")
    oracle_path = Path(
        seal_oracle_contract(
            root, source, Path(f".factory/oracles/contracts/{feature}.json")
        )["path"]
    )
    oracle = json.loads((root / oracle_path).read_text(encoding="utf-8"))
    core = {
        "schema": "factory.release-contract.v1",
        "feature": feature,
        "oracle_contract": oracle_path.as_posix(),
        "oracle_contract_sha256": oracle["contract_sha256"],
        "required_stages": required_stages,
        "approved_by": "Release Owner",
    }
    if candidate is not None:
        core["candidate"] = candidate
    contract = {**core, "policy_digest": _sha(core)}
    destination = path or root / "custom" / f"{feature}.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(contract), encoding="utf-8")
    return destination, contract


@pytest.fixture
def package_intent(tmp_path):
    import subprocess

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
    (tmp_path / "app.py").write_text("print(1)\n", encoding="utf-8")
    git("add", "app.py")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=cf@example.invalid",
        "commit",
        "-qm",
        "app",
    )
    candidate = {"source_commit": git("rev-parse", "HEAD"), "source_version": "1.2.3"}
    package = tmp_path / "boardroom.aab"
    package.write_bytes(b"verified candidate artifact")
    manifest = tmp_path / "package.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "factory.release-package.v1",
                "candidate": candidate,
                "package": {
                    "path": package.name,
                    "sha256": hashlib.sha256(package.read_bytes()).hexdigest(),
                },
            }
        ),
        encoding="utf-8",
    )
    contract, _ = _release_contract_fixture(
        tmp_path,
        "feature",
        ["specline:strict"],
        candidate=candidate,
        sources=[
            {
                "id": "release-package",
                "origin": "human_confirmed",
                "path": manifest.name,
            }
        ],
    )
    directory = tmp_path / ".factory/continuation/feature"
    return contract, package, directory


def test_persisted_package_waits_and_resumes_exact_verified_intent(
    tmp_path, monkeypatch, capsys, package_intent
):
    from factoryline.cli import main
    from factoryline.continuation import persist_release_intent, persisted_intent_view

    contract, package, directory = package_intent
    run_id = "b" * 32
    phase = ["waiting_for_human", "completed"]
    artifact_bytes = package.read_bytes()
    package.unlink()

    def assembly(root, feature, *, release_contract_path):
        assert release_contract_path == contract
        competing = persist_release_intent(root, feature)
        assert competing["status"] == "BLOCKED" and "busy" in competing["detail"]
        status = phase.pop(0)
        if status == "completed":
            package.write_bytes(artifact_bytes)
        return {
            "status": status,
            "run_id": run_id,
            "paused_at": "architecture_approval",
        }

    def strict_release(root, feature, **args):
        assert args == {
            "strict_release": True,
            "release_contract_path": contract,
            "sequence_run_id": run_id,
        }
        return {
            "release_ready": True,
            "release_contract": json.loads(contract.read_text(encoding="utf-8")),
            "sequence": {"ok": True, "stages": [{"receipt_sha256": "c" * 64}]},
        }

    monkeypatch.setattr("factoryline.continuation.continue_assembly", assembly)
    monkeypatch.setattr("factoryline.verification.verify_feature", strict_release)
    argv = [
        "continue",
        "feature",
        "--persist-intent",
        "--root",
        str(tmp_path),
        "--summary-json",
    ]
    assert (
        main([*argv, "--release-contract", str(contract), "--package", str(package)])
        == 3
    )
    waiting = json.loads(capsys.readouterr().out)
    assert waiting["status"] == "WAITING_FOR_HUMAN"
    assert waiting["checkpoint"] == "architecture_approval"
    assert waiting["resume_argv"] == [
        "factory",
        "continue",
        "feature",
        "--persist-intent",
    ]
    assert (
        persisted_intent_view(tmp_path, "feature")["checkpoint"]
        == "architecture_approval"
    )
    assert persisted_intent_view(tmp_path, "feature")["run_id"] == run_id
    from factoryline.live_activity import LiveActivity
    from factoryline.studio import _ActivityHandler

    active = LiveActivity(tmp_path, run_id, "feature", 1)
    active.start()
    active.finish("waiting_for_human", paused_at="architecture_approval")
    status = _ActivityHandler._package_status(None, tmp_path)
    assert status["checkpoint"] == "architecture_approval"
    assert status["status"] == "WAITING_FOR_HUMAN"
    assert "resume_argv" not in status and "package" not in status
    assert not (directory / "deliverable").exists()

    assert main(argv) == 0
    ready = json.loads(capsys.readouterr().out)
    delivered = tmp_path / ready["package"]
    assert ready["status"] == "LOCAL_PACKAGE_READY"
    assert delivered.read_bytes() == package.read_bytes()
    assert json.loads((directory / "package-receipt.json").read_text()) == ready
    view = persisted_intent_view(tmp_path, "feature")
    assert view["package_sha256"] == ready["package_sha256"]
    assert view["sequence_receipts_sha256"] == ready["sequence_receipts_sha256"]
    assert "package" not in view
    assert (
        main(
            [
                "continue",
                "feature",
                "--root",
                str(tmp_path),
                "--intent-status",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out) == view
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out) == ready

    delivered.write_bytes(b"different release")
    assert persisted_intent_view(tmp_path, "feature") is None
    assert main(argv) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "BLOCKED"
    assert delivered.read_bytes() == b"different release"


def test_persisted_package_blocks_incomplete_release_and_changed_inputs(
    tmp_path, monkeypatch, package_intent
):
    from factoryline.continuation import persist_release_intent, persisted_intent_view

    contract, package, directory = package_intent
    calls = []

    def assembly(*args, **kwargs):
        calls.append(1)
        return {"status": "completed", "run_id": "b" * 32}

    monkeypatch.setattr("factoryline.continuation.continue_assembly", assembly)
    result = persist_release_intent(tmp_path, "feature", contract, package)
    assert result["status"] == "BLOCKED"
    assert "strict release" in result["detail"]
    assert "SEQUENCE_PLAN_MISSING" in result["detail"]
    assert not (directory / "completed-run.json").exists()
    assert (directory / "intent.json").is_file()
    assert not (directory / "deliverable").exists()

    copied_contract = contract.with_name("copied.json")
    copied_contract.write_bytes(contract.read_bytes())
    assert (
        persist_release_intent(tmp_path, "feature", copied_contract)["status"]
        == "BLOCKED"
    )
    alias = package.with_name("other.aab")
    alias.write_bytes(package.read_bytes())
    assert (
        persist_release_intent(tmp_path, "feature", package=alias)["status"]
        == "BLOCKED"
    )
    alias.unlink()
    try:
        alias.symlink_to(package)
    except OSError:
        pass
    else:
        result = persist_release_intent(tmp_path, "feature", package=alias)
        assert result["status"] == "BLOCKED" and "symbolic links" in result["detail"]
    package.write_bytes(b"different release")
    assert persist_release_intent(tmp_path, "feature")["status"] == "BLOCKED"
    assert persisted_intent_view(tmp_path, "feature") is None
    package.unlink()
    assert persist_release_intent(tmp_path, "feature")["status"] == "BLOCKED"
    assert calls == [1]


def test_persisted_package_rejects_missing_oracle_before_assembly(
    tmp_path, monkeypatch, package_intent
):
    from factoryline.continuation import persist_release_intent

    contract, package, directory = package_intent
    declared = json.loads(contract.read_text(encoding="utf-8"))
    (tmp_path / declared["oracle_contract"]).unlink()
    monkeypatch.setattr(
        "factoryline.continuation.continue_assembly",
        lambda *args, **kwargs: pytest.fail(
            "missing Oracle must block before Assembly"
        ),
    )
    assert (
        persist_release_intent(tmp_path, "feature", contract, package)["status"]
        == "BLOCKED"
    )
    assert not (directory / "intent.json").exists()


@pytest.mark.parametrize("staged", [True, False])
def test_persisted_package_refuses_dirty_candidate(tmp_path, package_intent, staged):
    import subprocess
    from factoryline.continuation import persist_release_intent

    contract, package, directory = package_intent
    (tmp_path / "app.py").write_text("print(2)\n", encoding="utf-8")
    if staged:
        subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    result = persist_release_intent(tmp_path, "feature", contract, package)
    assert result["status"] == "BLOCKED" and "tracked" in result["detail"]
    assert not (directory / "intent.json").exists()


def test_persisted_package_retries_delivery_from_completed_run(
    tmp_path, monkeypatch, package_intent
):
    from factoryline.continuation import persist_release_intent, persisted_intent_view

    contract, package, directory = package_intent
    artifact = package.read_bytes()
    package.unlink()
    run_id = "b" * 32
    monkeypatch.setattr(
        "factoryline.continuation.continue_assembly",
        lambda *args, **kwargs: {"status": "completed", "run_id": run_id},
    )
    monkeypatch.setattr(
        "factoryline.continuation._strict_package_evidence", lambda *args: "c" * 64
    )
    result = persist_release_intent(tmp_path, "feature", contract, package)
    assert result["status"] == "BLOCKED" and result["run_id"] == run_id
    assert (directory / "completed-run.json").exists()
    assert not (directory / "deliverable").exists()
    package.write_bytes(artifact)
    with monkeypatch.context() as drift:
        drift.setattr(
            "factoryline.continuation._strict_package_evidence", lambda *args: "d" * 64
        )
        changed = persist_release_intent(tmp_path, "feature")
        assert (
            changed["status"] == "BLOCKED" and "sequence changed" in changed["detail"]
        )
        assert not (directory / "deliverable").exists()
    monkeypatch.setattr(
        "factoryline.continuation.continue_assembly",
        lambda *args, **kwargs: pytest.fail("retry must reuse completed Assembly run"),
    )
    result = persist_release_intent(tmp_path, "feature")
    assert result["status"] == "LOCAL_PACKAGE_READY" and result["run_id"] == run_id
    checkpoint = directory / "completed-run.json"
    original = checkpoint.read_bytes()
    checkpoint.unlink()
    assert persisted_intent_view(tmp_path, "feature") is None
    assert persist_release_intent(tmp_path, "feature")["status"] == "BLOCKED"
    checkpoint.write_bytes(original)
    assert persist_release_intent(tmp_path, "feature") == result


def _pause_custom_contract(tmp_path, monkeypatch):
    from factoryline.assembly import assemble

    feature = "feature"
    contract_path, _ = _release_contract_fixture(tmp_path, feature, ["specline:strict"])
    modules = [
        ModuleStatus(name, name, True, "test")
        for name in ("specline", "forgeline", "hsf", "prestige")
    ]
    monkeypatch.setattr("factoryline.assembly.detect", lambda: modules)
    calls = []

    def run_cli(*args, **kwargs):
        calls.append(args)
        return True, ""

    monkeypatch.setattr("factoryline.assembly.run_cli", run_cli)
    (tmp_path / "specs").mkdir(exist_ok=True)
    (tmp_path / "context").mkdir(
        exist_ok=True
    )  # an initialised SpecLine project: bootstrap runs only `new`
    (tmp_path / "context" / "PROGRESS.md").write_text("# Progress\n", encoding="utf-8")
    report = assemble(
        tmp_path, feature, release_contract_path=Path("custom/feature.json")
    )
    assert report["paused_at"] == "author_spec"
    return contract_path, calls


def test_feature_inference_requires_exactly_one_candidate(tmp_path):
    with pytest.raises(ContinuationError) as error:
        resolve_feature(tmp_path, None)
    assert error.value.code == "FEATURE_SELECTION_REQUIRED"
    (tmp_path / "specs").mkdir(exist_ok=True)
    (tmp_path / "specs" / "only.md").write_text("# only", encoding="utf-8")
    assert resolve_feature(tmp_path, None) == ("only", True)
    (tmp_path / "specs" / "other.md").write_text("# other", encoding="utf-8")
    with pytest.raises(ContinuationError) as error:
        resolve_feature(tmp_path, None)
    assert error.value.candidates == ["only", "other"]


def test_assembly_and_resume_share_nested_and_legacy_contract_resolution(tmp_path):
    from factoryline.contract import _ssat_contract

    nested = tmp_path / "specs" / "ssat" / "feature.ssat.yaml"
    nested.parent.mkdir(parents=True)
    legacy = tmp_path / "feature.ssat.yaml"
    canonical = tmp_path / "specs" / legacy.name
    for candidate in (legacy, nested, canonical):
        candidate.write_text("schema: x", encoding="utf-8")
        assert resolve_ssat(tmp_path, "feature") == candidate
        assert _ssat_contract(tmp_path, "feature") == candidate
    assert resolve_ssat(tmp_path, "feat") is None


def test_ssat_resolution_prefers_specs_and_never_fuzzy_matches(tmp_path):
    (tmp_path / "specs").mkdir()
    expected = tmp_path / "specs" / "feature.ssat.yaml"
    expected.write_text("schema: x", encoding="utf-8")
    (tmp_path / "feature-old.ssat.yaml").write_text("schema: wrong", encoding="utf-8")
    assert resolve_ssat(tmp_path, "feature") == expected
    assert resolve_ssat(tmp_path, "missing") is None


def test_continue_writes_unknown_usage_receipt_and_safe_aggregate(
    tmp_path, monkeypatch
):
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "feature.md").write_text("# feature", encoding="utf-8")
    monkeypatch.setattr(
        "factoryline.continuation.assemble",
        lambda root, feature, dry_run=False: {
            "feature": feature,
            "root": str(root),
            "run_id": "run-1",
            "stages": [{"module": "specline", "stage": "strict", "status": "ok"}],
            "paused_at": "architecture_approval",
            "rollup": {},
            "dry_run": dry_run,
        },
    )
    result = continue_assembly(tmp_path, "feature")
    assert result["status"] == "waiting_for_human"
    assert result["next_action"]["command"] == "forge gate architected feature"
    receipt = json.loads(
        (tmp_path / ".factory" / "runs" / "run-1.json").read_text(encoding="utf-8")
    )
    assert receipt["usage"]["quality"] == "unknown"
    assert receipt["usage"]["tokens_in"] is None
    aggregate = public_metrics(tmp_path)
    assert aggregate["marker"] == "PUBLIC_METRICS_AGGREGATE_SAFE"
    assert aggregate["usage"]["quality"] == "unknown"
    assert aggregate["savings"]["tokens_saved"] is None
    encoded = json.dumps(aggregate)
    assert "feature" not in encoded
    assert str(tmp_path) not in encoded


def test_dry_run_does_not_write_receipt(tmp_path, monkeypatch):
    from factoryline.continuation import assembly_outcome

    monkeypatch.setattr(
        "factoryline.continuation.assemble",
        lambda root, feature, dry_run=False: {
            "feature": feature,
            "root": str(root),
            "run_id": "dry",
            "stages": [],
            "rollup": {},
            "dry_run": dry_run,
        },
    )
    result = continue_assembly(tmp_path, "feature", dry_run=True)
    assert (
        result["status"]
        == assembly_outcome({"dry_run": True}, "feature")["status"]
        == "planned"
    )
    assert not (tmp_path / ".factory" / "runs").exists()


def test_metrics_cli_writes_and_prints_one_public_metrics_snapshot(
    tmp_path, monkeypatch, capsys
):
    from factoryline import run_metrics
    from factoryline.cli import main

    reads = []
    load = run_metrics.load_run_receipts

    def count_reads(root):
        reads.append(root)
        return load(root)

    monkeypatch.setattr(run_metrics, "load_run_receipts", count_reads)
    output = tmp_path / "metrics.json"
    assert (
        main(["metrics", "--root", str(tmp_path), "--out", str(output), "--json"]) == 0
    )
    assert reads == [tmp_path]
    assert json.loads(capsys.readouterr().out) == json.loads(output.read_bytes())
    assert run_metrics.public_metrics_snapshot(tmp_path)["runs"] == 0


@pytest.mark.parametrize(
    ("stop", "dry_run", "status", "exit_code"),
    [
        ({}, False, "completed", 0),
        ({}, True, "planned", 0),
        ({"paused_at": "architecture_approval"}, False, "waiting_for_human", 3),
        ({"halted_at": "specline:strict"}, False, "halted", 1),
    ],
)
def test_print_continuation_report_and_continuation_summary_preserve_status(
    tmp_path, monkeypatch, capsys, stop, dry_run, status, exit_code
):
    from factoryline.cli import main

    stage = {
        "module": "specline",
        "stage": "strict",
        "status": "would-run" if dry_run else "failed" if exit_code == 1 else "ok",
        "evidence_complete": False,
        "intent_receipt": "receipts/intent.json",
    }
    monkeypatch.setattr(
        "factoryline.continuation.assemble",
        lambda root, feature, dry_run: {
            "feature": feature,
            "root": str(root),
            "run_id": "summary-fixture",
            "stages": [{**stage, "detail": "internal diagnostic"}],
            "dry_run": dry_run,
            **stop,
        },
    )
    argv = ["continue", "sample", "--root", str(tmp_path), "--summary-json"]
    if dry_run:
        argv.append("--dry-run")
    assert main(argv) == exit_code
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "factory.assembly-continuation.summary.v1"
    assert result["status"] == status
    assert result["halted_at"] == stop.get("halted_at")
    assert result["paused_at"] == stop.get("paused_at")
    assert result["stages"] == [stage]
    run_receipt = tmp_path / ".factory" / "runs" / "summary-fixture.json"
    assert result["receipt"] == (None if dry_run else str(run_receipt))
    assert run_receipt.exists() is not dry_run
    if stop:
        assert result["next_action"]["requires_human"] is True
    if status == "waiting_for_human":
        assert result["next_action"]["resume_argv"][:3] == [
            "factory",
            "continue",
            "sample",
        ]
        assert result["next_action"]["resume_argv"][-1] == "--summary-json"


def test_compact_continuation_returns_structured_invalid_input(tmp_path, capsys):
    from factoryline.cli import main

    assert (
        main(["continue", "../escape", "--root", str(tmp_path), "--summary-json"]) == 2
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err)["code"] == "FEATURE_INVALID"
    assert not (tmp_path / ".factory" / "runs").exists()


def test_continuation_renderers_keep_full_diagnostics_available(capsys):
    from types import SimpleNamespace
    from factoryline.continuation import continuation_summary, print_continuation_report

    report = {
        "feature": "sample",
        "run_id": "summary-fixture",
        "status": "halted",
        "halted_at": "specline:strict",
        "next_action": {"label": "Review the failed check"},
        "stages": [{"stage": "strict", "status": "failed", "diagnostic": "hint"}],
    }
    summary = continuation_summary(report)
    assert summary["stages"] == [{"stage": "strict", "status": "failed"}]
    print_continuation_report(SimpleNamespace(json=True, summary_json=False), report)
    assert json.loads(capsys.readouterr().out) == report
    print_continuation_report(SimpleNamespace(json=False, summary_json=False), report)
    assert "next    : Review the failed check" in capsys.readouterr().out
    assert report["stages"][0]["diagnostic"] == "hint"


def test_continuation_rejects_invalid_usage_before_assembly(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli import main

    def must_not_assemble(*_args, **_kwargs):
        pytest.fail("invalid usage must not start an assembly")

    usage = tmp_path / "usage.json"
    usage.write_text('{"quality": "exact"}', encoding="utf-8")
    monkeypatch.setattr("factoryline.continuation.assemble", must_not_assemble)
    assert (
        main(
            [
                "continue",
                "sample",
                "--root",
                str(tmp_path),
                "--usage-json",
                str(usage),
                "--summary-json",
            ]
        )
        == 2
    )
    assert json.loads(capsys.readouterr().err)["code"] == "CONTINUATION_INPUT_INVALID"
    assert not (tmp_path / ".factory" / "runs").exists()


def test_custom_release_contract_survives_pause_and_resume(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli import main

    feature = "feature"
    outside = tmp_path.parent / f"{tmp_path.name}-external"
    outside.mkdir()
    contract_path, contract = _release_contract_fixture(
        tmp_path,
        feature,
        ["specline:strict"],
        path=outside / "feature.json",
    )
    modules = [
        ModuleStatus(name, name, True, "test")
        for name in ("specline", "forgeline", "hsf", "prestige")
    ]
    monkeypatch.setattr("factoryline.assembly.detect", lambda: modules)
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda *args, **kwargs: {
            "ok": True,
            "stdout": b"",
            "stderr": b"",
            "exit_code": 0,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "output": "",
        },
    )
    monkeypatch.setattr(
        "factoryline.assembly.run_cli", lambda *args, **kwargs: (True, "")
    )

    assert (
        main(
            [
                "assemble",
                feature,
                "--root",
                str(tmp_path),
                "--release-contract",
                str(contract_path),
            ]
        )
        == 3
    )
    assemble_report = json.loads(capsys.readouterr().out)
    assert assemble_report["paused_at"] == "author_spec"
    assert assemble_report["status"] == "waiting_for_human"
    assert assemble_report["next_action"]["next_argv"][:3] == [
        "specline",
        "strict",
        feature,
    ]
    assert assemble_report["next_action"]["resume_argv"][:3] == [
        "factory",
        "continue",
        feature,
    ]
    assert assemble_report["release_contract_path"] == str(contract_path)

    (tmp_path / "specs").mkdir(exist_ok=True)
    (tmp_path / "specs" / f"{feature}.md").write_text("# Feature", encoding="utf-8")
    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [
            ModuleStatus(item.name, item.cli, item.name != "specline", item.role)
            for item in modules
        ],
    )
    assert main(["continue", feature, "--root", str(tmp_path), "--json"]) == 1
    continuation_report = json.loads(capsys.readouterr().out)
    assert continuation_report["halted_at"] == "specline:strict"
    assert continuation_report["next_action"]["next_argv"][:3] == [
        "specline",
        "strict",
        feature,
    ]
    checkpoints = list(
        (tmp_path / "receipts").glob(
            "factoryline-feature-continuation-release-checkpoint-*.json"
        )
    )
    assert len(checkpoints) == 2
    checkpoint = max(
        (json.loads(path.read_text(encoding="utf-8")) for path in checkpoints),
        key=lambda item: item["inputs"]["checkpoint"]["revision"],
    )
    assert checkpoint["inputs"]["checkpoint"]["state"] == "waiting_for_human"
    assert (
        checkpoint["inputs"]["checkpoint"]["policy_sha256"]
        == hashlib.sha256(contract_path.read_bytes()).hexdigest()
    )
    assert checkpoint["inputs"]["checkpoint"]["policy_path"] == {
        "kind": "absolute",
        "value": str(contract_path),
    }
    initial_receipt = next((tmp_path / "receipts").glob("specline-feature-new-*.json"))
    stage_receipt = json.loads(initial_receipt.read_text(encoding="utf-8"))
    assert (
        stage_receipt["inputs"]["release_contract_policy_digest"]
        == contract["policy_digest"]
    )
    assert str(contract_path) not in json.dumps(public_metrics(tmp_path))
    contract_path.unlink()
    outside.rmdir()


def test_resolve_continuation_release_contract_binds_policy_and_rejects_invalid(
    tmp_path,
):
    from factoryline.assembly import resolve_continuation_release_contract

    contract_path, contract = _release_contract_fixture(
        tmp_path, "feature", ["specline:strict"]
    )
    resolved_path, snapshot, digest = resolve_continuation_release_contract(
        tmp_path, "feature", Path("custom/feature.json")
    )
    assert resolved_path == contract_path
    assert snapshot["policy_digest"] == contract["policy_digest"]
    assert digest == hashlib.sha256(contract_path.read_bytes()).hexdigest()

    malformed_path = tmp_path / "custom" / "malformed.json"
    malformed_path.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError):
        resolve_continuation_release_contract(tmp_path, "other", malformed_path)


def test_assemble_cli_returns_report_and_structured_policy_error(tmp_path, monkeypatch):
    from factoryline.assembly import assemble_cli

    contract_path, _ = _release_contract_fixture(
        tmp_path, "feature", ["specline:strict"]
    )
    modules = [
        ModuleStatus(name, name, True, "test")
        for name in ("specline", "forgeline", "hsf", "prestige")
    ]
    monkeypatch.setattr("factoryline.assembly.detect", lambda: modules)
    report = assemble_cli(
        str(tmp_path),
        "feature",
        dry_run=True,
        release_contract_path=str(contract_path),
    )
    assert report["dry_run"] is True
    assert report["release_contract_path"] == str(contract_path)

    malformed = assemble_cli(
        tmp_path,
        "feature",
        dry_run=True,
        release_contract_path=tmp_path / "missing.json",
    )
    assert malformed["schema"] == "factory.release-contract.error.v1"
    assert malformed["code"] == "RELEASE_CONTRACT_INPUT_INVALID"


def test_continue_cli_normalizes_inputs_and_propagates_invalid_policy(
    tmp_path, monkeypatch
):
    from factoryline.continuation import continue_cli

    contract_path = tmp_path / "custom" / "policy.json"
    usage = {"tokens_in": 7}
    expected = {"status": "waiting_for_human"}
    observed = {}

    def capture(root, feature, **kwargs):
        observed.update(root=root, feature=feature, **kwargs)
        return expected

    monkeypatch.setattr("factoryline.continuation.continue_assembly", capture)
    result = continue_cli(str(tmp_path), "feature", True, usage, str(contract_path))
    assert result is expected
    assert observed == {
        "root": tmp_path,
        "feature": "feature",
        "dry_run": True,
        "usage": usage,
        "release_contract_path": contract_path,
    }

    monkeypatch.undo()
    malformed_path = tmp_path / "malformed.json"
    malformed_path.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError):
        continue_cli(tmp_path, "feature", True, None, malformed_path)


@pytest.mark.parametrize("change", ["missing", "stale"])
def test_resume_rejects_missing_or_changed_release_contract_before_stages(
    tmp_path, monkeypatch, change
):
    contract_path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    if change == "missing":
        contract_path.unlink()
    else:
        contract_path.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="resume release contract"):
        continue_assembly(tmp_path, "feature")
    assert len(calls) == 1


def test_continue_rejects_rebound_contract_path_before_stages(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli import main

    contract_path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    rebound_path = contract_path.with_name("rebound.json")
    rebound_path.write_bytes(contract_path.read_bytes())
    assert (
        main(
            [
                "continue",
                "feature",
                "--root",
                str(tmp_path),
                "--release-contract",
                str(contract_path),
                "--dry-run",
                "--json",
            ]
        )
        == 0
    )
    dry_run_report = json.loads(capsys.readouterr().out)
    assert dry_run_report["dry_run"] is True
    assert (
        main(
            [
                "continue",
                "feature",
                "--root",
                str(tmp_path),
                "--release-contract",
                str(rebound_path),
                "--json",
            ]
        )
        == 2
    )
    payload = json.loads(capsys.readouterr().err)
    assert payload["code"] == "CONTINUATION_INPUT_INVALID"
    assert "differs from the paused run" in payload["message"]
    assert str(tmp_path) not in payload["message"]
    assert len(calls) == 1


def test_assemble_rejects_missing_custom_contract_before_stages(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli import main

    calls = []
    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [ModuleStatus("specline", "specline", True, "test")],
    )
    monkeypatch.setattr(
        "factoryline.assembly.run_cli",
        lambda *args, **kwargs: calls.append(args) or (True, ""),
    )
    missing = tmp_path / "custom" / "missing.json"
    assert (
        main(
            [
                "assemble",
                "feature",
                "--root",
                str(tmp_path),
                "--release-contract",
                str(missing),
            ]
        )
        == 2
    )
    payload = json.loads(capsys.readouterr().err)
    assert payload["code"] == "RELEASE_CONTRACT_INPUT_INVALID"
    assert str(tmp_path) not in payload["message"]
    assert calls == []


def test_restart_binds_failed_stage_archive_and_current_candidate(
    tmp_path, monkeypatch
):
    from factoryline import assembly, release_candidate
    from factoryline.release_contract import _sha

    feature = "feature"
    path, old = _release_contract_fixture(tmp_path, feature, ["specline:strict"])
    archive = tmp_path / "prior.json"
    archive.write_bytes(path.read_bytes())
    _, digest = assembly._read_release_contract(tmp_path, feature, path)
    write = assembly._write_release_checkpoint
    write(
        tmp_path,
        feature,
        "failed",
        path,
        old,
        digest,
        {"checkpoint_parent_revision": 0, "halted_at": "specline:strict"},
        dry_run=False,
    )
    records = assembly._release_checkpoint_records(tmp_path, feature)
    core = {k: v for k, v in old.items() if k != "policy_digest"}
    core["candidate"] = {
        "source_commit": "a" * 40,
        "source_version": "1.0.0",
        "artifact_versions": {"python": "1.0.0"},
    }

    def update(**kwargs):
        updated = {**core, **kwargs}
        path.write_text(
            json.dumps({**updated, "policy_digest": _sha(updated)}), encoding="utf-8"
        )

    update()
    monkeypatch.setattr(
        release_candidate, "source_snapshot", lambda _: {"ok": True, "commit": "a" * 40}
    )

    def restart():
        return assembly._restart_policy(tmp_path, feature, path, archive, records)

    with pytest.raises(ValueError, match="has changed"):
        assembly.resolve_continuation_release_contract(tmp_path, feature, path)
    update(approved_by="Different Owner")
    with pytest.raises(ValueError, match="requirements"):
        restart()
    update()
    original = archive.read_bytes()
    archive.write_bytes(original + b" ")
    with pytest.raises(ValueError, match="archived policy"):
        restart()
    archive.write_bytes(original)
    _, new, new_hash, prior = restart()
    assert prior == "failed"
    write(
        tmp_path,
        feature,
        "next",
        path,
        new,
        new_hash,
        {
            "checkpoint_parent_revision": 1,
            "replaces_failed_run": prior,
            "paused_at": "author_spec",
        },
        dry_run=False,
    )
    records = sorted(
        assembly._release_checkpoint_records(tmp_path, feature),
        key=lambda r: r["revision"],
    )
    assert [r["run_id"] for r in records] == ["failed", "next"]
    assert records[0]["_failed_stage"] == "specline:strict"
    archive.write_bytes(path.read_bytes())
    with pytest.raises(ValueError, match="human pause"):
        restart()


def test_checkpoint_inventory_ambiguity_blocks_before_stages(tmp_path, monkeypatch):
    contract_path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    original = next(
        (tmp_path / "receipts").glob(
            "factoryline-feature-continuation-release-checkpoint-*.json"
        )
    )
    duplicate = original.with_name(original.stem + "-duplicate.json")
    duplicate.write_bytes(original.read_bytes())
    with pytest.raises(ValueError, match="ambiguous"):
        continue_assembly(tmp_path, "feature")
    assert len(calls) == 1


def test_changed_policy_before_lock_acquisition_is_revalidated(tmp_path, monkeypatch):
    import factoryline.assembly as assembly

    contract_path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    real_open = assembly.os.open
    changed = False

    def change_policy_before_lock(path, flags, mode=0o600, *, dir_fd=None):
        nonlocal changed
        if not changed and Path(path).name.startswith("assembly-"):
            assert mode == 0o600
            contract_path.write_text("{}", encoding="utf-8")
            changed = True
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(assembly.os, "open", change_policy_before_lock)
    with pytest.raises(ValueError, match="resume release contract"):
        continue_assembly(tmp_path, "feature")
    assert changed
    assert len(calls) == 1


def test_huge_checkpoint_revision_fails_without_unbounded_allocation(
    tmp_path, monkeypatch
):
    contract_path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    checkpoint_path = next(
        (tmp_path / "receipts").glob(
            "factoryline-feature-continuation-release-checkpoint-*.json"
        )
    )
    receipt = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    receipt["inputs"]["checkpoint"]["revision"] = 10**12
    checkpoint_path.write_text(json.dumps(receipt), encoding="utf-8")
    with pytest.raises(ValueError, match="history is incomplete"):
        continue_assembly(tmp_path, "feature")
    assert len(calls) == 1


def test_release_contract_dry_run_preserves_workspace_state(tmp_path, monkeypatch):
    from factoryline.assembly import assemble

    feature = "feature"
    contract_path, _ = _release_contract_fixture(tmp_path, feature, ["specline:strict"])
    before = {
        path.relative_to(tmp_path).as_posix(): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [
            ModuleStatus(name, name, True, "test")
            for name in ("specline", "forgeline", "hsf", "prestige")
        ],
    )
    report = assemble(
        tmp_path, feature, dry_run=True, release_contract_path=contract_path
    )
    after = {
        path.relative_to(tmp_path).as_posix(): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    assert report["dry_run"] is True
    assert after == before


def _digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _live(tmp_path, *, command=None):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
    return {
        "schema": "factory.live-feedback.v1",
        "live_id": "live-test",
        "contract_sha256": _digest("contract"),
        "changed_paths": ["src/app.py"],
        "checks": [
            {
                "id": "app-check",
                "paths": ["src/app.py"],
                "argv": command or [sys.executable, "check.py"],
                "expected_exit": 0,
                "timeout_seconds": 10,
                "max_output_bytes": 4096,
                "env": {"PYTHONIOENCODING": "utf-8"},
            },
            {
                "id": "unrelated-check",
                "paths": ["docs/guide.md"],
                "argv": [sys.executable, "check.py"],
                "expected_exit": 0,
                "timeout_seconds": 10,
                "max_output_bytes": 4096,
                "env": {},
            },
        ],
    }


def test_live_feedback_plans_only_affected_checks(tmp_path):
    (tmp_path / "check.py").write_text("print('ok')\n", encoding="utf-8")
    result = run_live_feedback(tmp_path, _live(tmp_path))
    assert result["mode"] == "plan"
    assert result["counts"] == {
        "PASS": 0,
        "FAIL": 0,
        "READY": 1,
        "SKIPPED": 1,
        "BLOCKED": 0,
    }
    assert result["checks"][0]["next_action"].startswith("Run the same manifest")


def test_live_feedback_executes_affected_check_in_replay_workspace(tmp_path):
    (tmp_path / "check.py").write_text("print('ok')\n", encoding="utf-8")
    result = run_live_feedback(tmp_path, _live(tmp_path), execute=True)
    assert result["counts"]["PASS"] == 1
    assert result["counts"]["SKIPPED"] == 1
    assert result["checks"][0]["receipt_sha256"]
    assert result["authority"] == "none"


def test_live_feedback_rejects_network_or_publication_commands(tmp_path):
    (tmp_path / "check.py").write_text("print('ok')\n", encoding="utf-8")
    with pytest.raises(LiveFeedbackError) as error:
        run_live_feedback(
            tmp_path, _live(tmp_path, command=["curl", "https://example.test"])
        )
    assert error.value.code == "E_LIVE_SIDE_EFFECT"


def _replay(root, name, exit_code, contract):
    source = root / name
    source.mkdir()
    (source / "run.py").write_text(
        f"import sys; sys.exit({exit_code})\n", encoding="utf-8"
    )
    source_sha, _ = _source_digest(source)
    return {
        "schema": "factory.replay-manifest.v1",
        "replay_id": name,
        "source_root": name,
        "source_sha256": source_sha,
        "dependencies_sha256": contract,
        "policy_sha256": contract,
        "input_files": [],
        "argv": [sys.executable, "run.py"],
        "expected_exit": exit_code,
        "timeout_seconds": 10,
        "max_output_bytes": 4096,
        "contract_sha256": contract,
    }


def test_fix_workflow_provides_one_repair_handoff(tmp_path):
    contract = _digest("contract")
    manifest = {
        "schema": "factory.repair-comparison.v1",
        "comparison_id": "fix-1",
        "contract_sha256": contract,
        "buggy": _replay(tmp_path, "buggy", 1, contract),
        "fixed": _replay(tmp_path, "fixed", 0, contract),
        "negative_controls": [_replay(tmp_path, "control", 1, contract)],
    }
    result = run_fix_workflow(tmp_path, manifest)
    assert result["schema"] == "factory.fix-workflow.v1"
    assert result["state"] == "PLAN_ONLY"
    assert result["reproduction"]["required"] is True
    assert "--execute" in result["next_action"]
    assert result["release_approval"] is False
    intervention = result["behavioral_intervention"]
    assert intervention["status"] == "NOT_EXECUTED"
    assert intervention["original"]["observed"] is False
    assert intervention["negative_control_counts"] == {
        "required": 1,
        "receipts_present": 0,
        "executed": 0,
        "observed": 0,
        "expected_failures_preserved": 0,
        "unexpected_outcomes": 0,
        "incomplete": 0,
        "unsupported": 0,
    }
    assert any(
        "Not detection-accuracy" in claim for claim in intervention["claim_boundary"]
    )


def _continuity_case(root, number=1):
    contract = _digest("continuity-contract")
    if number == 1:
        _replay(root, "original", 1, contract)
        _replay(root, "negative", 1, contract)
    fixed = _replay(root, f"candidate-{number}", 1, contract)
    source = root / fixed["source_root"] / "run.py"
    source.write_text(source.read_text() + f"# candidate {number}\n")
    fixed["source_sha256"] = _source_digest(source.parent)[0]
    fixed["expected_exit"] = 0

    # Reuse the identical original and negative-control manifests across rounds.
    def existing(name):
        value = dict(fixed, replay_id=name, source_root=name, expected_exit=1)
        value["source_sha256"] = _source_digest(root / name)[0]
        return value

    return {
        "schema": "factory.repair-comparison.v1",
        "comparison_id": f"round-{number}",
        "contract_sha256": contract,
        "buggy": existing("original"),
        "fixed": fixed,
        "negative_controls": [existing("negative")],
    }


def _continuity_attempt(root, manifest, prior, *, execute=True, max_rounds=3):
    path = root / f"attempt-{len(prior)}.json"
    receipt = run_fix_workflow(
        root,
        manifest,
        execute=execute,
        prior_attempts=prior,
        max_rounds=max_rounds,
        out=path,
    )
    reference = {
        "path": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    return receipt, [*prior, reference]


def test_fix_continuity_tracks_recurrence_and_stops_round_four(tmp_path, monkeypatch):
    history = []
    identities = None
    for number in range(1, 4):
        result, history = _continuity_attempt(
            tmp_path, _continuity_case(tmp_path, number), history
        )
        assert result["state"] == "FAIL"
        current = result["continuity"]
        assert current["executed_rounds_before"] == number - 1
        assert current["finding_ids"]
        if identities is not None:
            assert (
                current["finding_ids"] == current["recurring_finding_ids"] == identities
            )
        identities = current["finding_ids"]
    monkeypatch.setattr(
        "factoryline.senior_assurance.run_replay",
        lambda *a, **kw: pytest.fail("budget executed a replay"),
    )
    stopped = run_fix_workflow(
        tmp_path, _continuity_case(tmp_path, 4), execute=True, prior_attempts=history
    )
    assert stopped["state"] == "STEP_BACK"
    assert stopped["continuity"]["executed_this_round"] is False
    assert stopped["authority"] == "none" and stopped["release_approval"] is False


def test_fix_continuity_repeated_failed_candidate_does_not_execute(
    tmp_path, monkeypatch
):
    manifest = _continuity_case(tmp_path)
    previous, history = _continuity_attempt(tmp_path, manifest, [])
    monkeypatch.setattr(
        "factoryline.senior_assurance.run_replay",
        lambda *a, **kw: pytest.fail("unchanged candidate executed"),
    )
    stopped = run_fix_workflow(tmp_path, manifest, execute=True, prior_attempts=history)
    assert stopped["state"] == "NO_PROGRESS"
    assert stopped["findings"] == previous["findings"]
    assert (
        stopped["continuity"]["candidate_sha256"]
        == previous["continuity"]["candidate_sha256"]
    )


def test_fix_continuity_plan_does_not_consume_configurable_budget(tmp_path):
    manifest = _continuity_case(tmp_path)
    planned, history = _continuity_attempt(
        tmp_path, manifest, [], execute=False, max_rounds=1
    )
    assert planned["continuity"]["executed_this_round"] is False
    executed, _ = _continuity_attempt(tmp_path, manifest, history, max_rounds=1)
    assert executed["state"] == "FAIL"
    assert executed["continuity"]["executed_rounds_before"] == 0


@pytest.mark.parametrize(
    "corruption", ["hash", "duplicate", "reordered", "contract", "candidate", "escape"]
)
def test_fix_continuity_rejects_invalid_history_before_execution(
    tmp_path, monkeypatch, corruption
):
    manifest = _continuity_case(tmp_path)
    _, history = _continuity_attempt(tmp_path, manifest, [], execute=False)
    manifest2 = _continuity_case(tmp_path, 2)
    _, history = _continuity_attempt(tmp_path, manifest2, history, execute=False)
    if corruption == "hash":
        history[0]["sha256"] = "0" * 64
    elif corruption == "duplicate":
        history = [history[0], history[0]]
    elif corruption == "reordered":
        history.reverse()
    elif corruption == "escape":
        history[0]["path"] = "../outside.json"
    else:
        path = tmp_path / history[0]["path"]
        payload = json.loads(path.read_text())
        field = "binding_sha256" if corruption == "contract" else "candidate_sha256"
        payload["continuity"][field] = "0" * 64
        payload["receipt_sha256"] = _digest(
            {k: v for k, v in payload.items() if k != "receipt_sha256"}
        )
        path.write_text(json.dumps(payload))
        history[0]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    monkeypatch.setattr(
        "factoryline.senior_assurance.run_replay",
        lambda *a, **kw: pytest.fail("invalid history executed"),
    )
    with pytest.raises(FixWorkflowError, match="E_REPAIR_HISTORY"):
        run_fix_workflow(tmp_path, manifest2, execute=True, prior_attempts=history)


def test_fix_continuity_reads_at_most_one_byte_over_history_limit(
    tmp_path, monkeypatch
):
    from factoryline import fix_workflow

    path = tmp_path / "oversized-history.json"
    path.write_bytes(b"x" * (1_048_576 + 1))
    reference = {
        "path": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    original_open = Path.open
    requested_sizes = []

    class ReadProbe:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def read(self, size=-1):
            requested_sizes.append(size)
            return self.stream.read(size)

    def observed_open(candidate, *args, **kwargs):
        stream = original_open(candidate, *args, **kwargs)
        return ReadProbe(stream) if candidate == path else stream

    monkeypatch.setattr(Path, "open", observed_open)
    with pytest.raises(FixWorkflowError, match="history receipt is oversized"):
        fix_workflow._read_prior_attempt(tmp_path, reference)
    assert requested_sizes == [1_048_577]


def test_fix_workflow_summarizes_hash_bound_executed_intervention(tmp_path):
    contract = _digest("contract")
    manifest = {
        "schema": "factory.repair-comparison.v1",
        "comparison_id": "fix-executed",
        "contract_sha256": contract,
        "buggy": _replay(tmp_path, "buggy", 1, contract),
        "fixed": _replay(tmp_path, "fixed", 0, contract),
        "negative_controls": [_replay(tmp_path, "control", 1, contract)],
    }

    result = run_fix_workflow(tmp_path, manifest, execute=True)

    intervention = result["behavioral_intervention"]
    assert intervention["schema"] == "factory.behavioral-intervention-summary.v1"
    assert intervention["status"] == "OBSERVED"
    assert intervention["input_manifest_sha256"] == _digest(manifest)
    assert len(intervention["comparison_receipt_sha256"]) == 64
    assert intervention["what_broke"] == "REPRODUCED_EXPECTED_FAILURE"
    assert intervention["what_restored"] == "RESTORED_EXPECTED_SUCCESS"
    assert intervention["original"]["expected_outcome_observed"] is True
    assert intervention["original"]["observed_exit"] == 1
    assert intervention["repaired"]["expected_outcome_observed"] is True
    assert intervention["repaired"]["observed_exit"] == 0
    assert intervention["negative_control_counts"] == {
        "required": 1,
        "receipts_present": 1,
        "executed": 1,
        "observed": 1,
        "expected_failures_preserved": 1,
        "unexpected_outcomes": 0,
        "incomplete": 0,
        "unsupported": 0,
    }
    assert intervention["negative_controls"][0]["receipt_sha256"]
    assert intervention["negative_controls"][0]["observed_exit"] == 1
    assert result["authority"] == "none"
    assert result["release_approval"] is False


def _branch_manifest(tmp_path, *, branch_count=2, shared_contract=True):
    contract = _digest("same-contract")
    manifest = {
        "schema": "factory.repair-branch-comparison.v1",
        "comparison_id": "branch-batch",
        "contract_sha256": contract,
        "original": _replay(tmp_path, "branch-original", 1, contract),
        "negative_controls": [_replay(tmp_path, "branch-control", 1, contract)],
        "branches": [],
    }
    for index in range(branch_count):
        candidate_contract = (
            contract if shared_contract or index == 0 else _digest("other-contract")
        )
        manifest["branches"].append(
            {
                "branch_id": f"branch-{index + 1}",
                "candidate": _replay(
                    tmp_path,
                    f"branch-candidate-{index + 1}",
                    0,
                    candidate_contract,
                ),
            }
        )
    return manifest


def test_repair_branch_comparison_plan_is_explicit_and_keeps_common_bindings(tmp_path):
    result = run_fix_workflow(tmp_path, _branch_manifest(tmp_path))
    assert result["schema"] == "factory.repair-branch-comparison-receipt.v1"
    assert result["state"] == "PLAN_ONLY"
    assert result["branch_count"] == 2
    assert result["candidate_selection"] is None
    assert result["promotion"] == "NONE"
    assert len({row["shared_binding_sha256"] for row in result["branches"]}) == 1
    assert all(row["status"] == "PLAN_ONLY" for row in result["branches"])
    assert all(row["raw_comparison"]["executed"] is False for row in result["branches"])
    assert result["release_approval"] is False


def test_public_repair_branch_api_plans_common_baseline_without_execution(tmp_path):
    manifest = _branch_manifest(tmp_path)

    result = run_repair_branch_comparison(tmp_path, manifest)

    assert result["state"] == "PLAN_ONLY"
    assert result["contract_sha256"] == manifest["contract_sha256"]
    assert result["candidate_selection"] is None
    assert result["promotion"] == "NONE"
    assert result["release_approval"] is False
    assert all(branch["status"] == "PLAN_ONLY" for branch in result["branches"])
    assert all(
        branch["raw_comparison"]["executed"] is False for branch in result["branches"]
    )
    assert all(
        branch["raw_comparison"]["state"] == "PLAN_ONLY"
        for branch in result["branches"]
    )


def test_repair_branch_comparison_preserves_raw_isolated_outcomes(tmp_path):
    result = run_fix_workflow(tmp_path, _branch_manifest(tmp_path), execute=True)
    assert result["state"] == "COMPARED"
    assert result["candidate_selection"] is None
    assert len(result["branches"]) == 2
    for row in result["branches"]:
        raw = row["raw_comparison"]
        assert row["status"] == "OBSERVED"
        assert raw["executed"] is True
        assert raw["original"]["observed_exit"] == 1
        assert raw["repaired"]["observed_exit"] == 0
        assert raw["negative_controls"][0]["observed_exit"] == 1
        assert raw["original"]["isolation"] == "fresh_temporary_workspace_and_process"
        assert raw["repaired"]["isolation"] == "fresh_temporary_workspace_and_process"
    assert result["authority"] == "none"
    assert result["promotion"] == result["application"] == "NONE"


def test_repair_branch_contract_mismatch_preflights_before_any_execution(
    monkeypatch, tmp_path
):
    from factoryline import fix_workflow

    calls = []
    original = fix_workflow.compare_repair

    def observe(*args, **kwargs):
        calls.append(kwargs.get("execute", False))
        return original(*args, **kwargs)

    monkeypatch.setattr(fix_workflow, "compare_repair", observe)
    with pytest.raises(FixWorkflowError, match="E_REPAIR_CONTRACT"):
        run_fix_workflow(
            tmp_path,
            _branch_manifest(tmp_path, shared_contract=False),
            execute=True,
        )
    assert calls
    assert True not in calls


def test_repair_branch_execution_failure_is_incomplete_not_plan_only(
    monkeypatch, tmp_path
):
    from factoryline import fix_workflow
    from factoryline.senior_assurance import SeniorAssuranceError

    def compare(_root, manifest, *, execute=False):
        if execute:
            raise SeniorAssuranceError(
                "E_REPLAY_INTERRUPTED", "replay did not complete"
            )
        return {
            "comparison_id": manifest["comparison_id"],
            "contract_sha256": manifest["contract_sha256"],
            "state": "PLAN_ONLY",
            "executed": False,
        }

    monkeypatch.setattr(fix_workflow, "compare_repair", compare)
    result = run_fix_workflow(tmp_path, _branch_manifest(tmp_path), execute=True)
    assert result["state"] == "INCOMPLETE"
    assert all(row["status"] == "INCOMPLETE" for row in result["branches"])
    assert all(
        row["raw_comparison"]["state"] == "INCOMPLETE" for row in result["branches"]
    )
    assert all(row["raw_comparison"]["executed"] is False for row in result["branches"])


def test_repair_branch_runner_failure_cannot_be_hidden_by_comparison_state(
    monkeypatch, tmp_path
):
    from factoryline import fix_workflow

    def compare(_root, _manifest, *, execute=False):
        return {
            "state": "FAIL" if execute else "PLAN_ONLY",
            "executed": execute,
        }

    monkeypatch.setattr(fix_workflow, "compare_repair", compare)
    monkeypatch.setattr(
        fix_workflow,
        "_behavioral_intervention",
        lambda *_args, **_kwargs: {"status": "INCOMPLETE"},
    )
    result = run_fix_workflow(tmp_path, _branch_manifest(tmp_path), execute=True)

    assert result["state"] == "INCOMPLETE"
    assert result["branches"][0]["comparison_state"] == "FAIL"
    assert result["branches"][0]["status"] == "INCOMPLETE"


def test_repair_branch_comparison_rejects_more_than_eight_candidates(
    monkeypatch, tmp_path
):
    from factoryline import fix_workflow

    monkeypatch.setattr(
        fix_workflow,
        "compare_repair",
        lambda *_args, **_kwargs: pytest.fail("must reject before comparison"),
    )
    manifest = {
        "schema": "factory.repair-branch-comparison.v1",
        "comparison_id": "too-many",
        "contract_sha256": _digest("contract"),
        "original": {},
        "negative_controls": [],
        "branches": [{"branch_id": f"b{i}", "candidate": {}} for i in range(9)],
    }
    with pytest.raises(FixWorkflowError, match="E_BRANCH_LIMIT"):
        run_fix_workflow(tmp_path, manifest, execute=True)


def test_repair_branch_existing_cli_defaults_to_plan_only(tmp_path, capsys):
    from factoryline.cli import main

    manifest = _branch_manifest(tmp_path)
    manifest_path = tmp_path / "repair-branches.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    exit_code = main(
        ["senior", "fix", str(manifest_path), "--root", str(tmp_path), "--json"]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["state"] == "PLAN_ONLY"
    assert payload["mode"] == "plan"
    assert all(
        row["raw_comparison"]["executed"] is False for row in payload["branches"]
    )
    assert payload["candidate_selection"] is None


def test_repair_branch_existing_cli_executes_only_with_explicit_flag(tmp_path, capsys):
    from factoryline.cli import main

    manifest = _branch_manifest(tmp_path)
    manifest_path = tmp_path / "repair-branches.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    exit_code = main(
        [
            "senior",
            "fix",
            str(manifest_path),
            "--root",
            str(tmp_path),
            "--execute",
            "--json",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["state"] == "COMPARED"
    assert payload["mode"] == "execute"
    assert all(row["raw_comparison"]["executed"] is True for row in payload["branches"])
    assert payload["candidate_selection"] is None
    assert payload["promotion"] == payload["application"] == "NONE"


def test_repair_branch_existing_cli_returns_nonzero_for_incomplete_execution(
    monkeypatch, tmp_path, capsys
):
    from factoryline import fix_workflow
    from factoryline.cli import main
    from factoryline.senior_assurance import SeniorAssuranceError

    def compare(_root, manifest, *, execute=False):
        if execute:
            raise SeniorAssuranceError(
                "E_REPLAY_INTERRUPTED", "replay did not complete"
            )
        return {
            "comparison_id": manifest["comparison_id"],
            "contract_sha256": manifest["contract_sha256"],
            "state": "PLAN_ONLY",
            "executed": False,
        }

    monkeypatch.setattr(fix_workflow, "compare_repair", compare)
    manifest_path = tmp_path / "repair-branches.json"
    manifest_path.write_text(json.dumps(_branch_manifest(tmp_path)), encoding="utf-8")

    exit_code = main(
        [
            "senior",
            "fix",
            str(manifest_path),
            "--root",
            str(tmp_path),
            "--execute",
            "--json",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert payload["state"] == "INCOMPLETE"
    assert all(row["status"] == "INCOMPLETE" for row in payload["branches"])


def test_fix_workflow_marks_missing_replay_facts_unsupported(monkeypatch, tmp_path):
    from factoryline import fix_workflow

    monkeypatch.setattr(
        fix_workflow,
        "compare_repair",
        lambda *_args, **_kwargs: {
            "comparison_id": "incomplete-receipt",
            "contract_sha256": _digest("continuity-contract"),
            "receipt_sha256": _digest("comparison"),
            "executed": True,
            "state": "FAIL",
            "original": {"executed": True},
            "repaired": {"executed": True},
            "negative_controls": [{"executed": True}],
            "negative_controls_required": 1,
        },
    )
    result = fix_workflow.run_fix_workflow(
        tmp_path,
        _continuity_case(tmp_path),
        execute=True,
    )

    intervention = result["behavioral_intervention"]
    assert intervention["status"] == "UNSUPPORTED"
    assert intervention["original"]["status"] == "UNSUPPORTED"
    assert intervention["negative_control_counts"]["executed"] == 1
    assert intervention["negative_control_counts"]["unsupported"] == 1


@pytest.mark.parametrize("failure_reason", ["STDOUT_LIMIT_EXCEEDED", "STOP_REQUESTED"])
def test_fix_workflow_does_not_count_runner_stops_as_reproduced_failures(
    monkeypatch, tmp_path, failure_reason
):
    from factoryline import fix_workflow

    def receipt(expected, actual, state, reason=None):
        digest = _digest("receipt")
        return {
            "executed": True,
            "receipt_sha256": digest,
            "source_sha256": _digest("source"),
            "argv_sha256": _digest("argv"),
            "dependencies_sha256": _digest("dependencies"),
            "policy_sha256": _digest("policy"),
            "stdout_sha256": _digest("stdout"),
            "stderr_sha256": _digest("stderr"),
            "expected_exit": expected,
            "observed_exit": actual,
            "timed_out": False,
            "cleanup": True,
            "failure_reason": reason,
            "state": state,
        }

    monkeypatch.setattr(
        fix_workflow,
        "compare_repair",
        lambda *_args, **_kwargs: {
            "comparison_id": "runner-stopped",
            "contract_sha256": _digest("continuity-contract"),
            "receipt_sha256": _digest("comparison"),
            "executed": True,
            "state": "FAIL",
            "original": receipt(1, 1, "FAIL", failure_reason),
            "repaired": receipt(0, 0, "PASS"),
            "negative_controls": [receipt(1, 1, "PASS")],
            "negative_controls_required": 1,
        },
    )

    result = fix_workflow.run_fix_workflow(
        tmp_path,
        _continuity_case(tmp_path),
        execute=True,
    )

    intervention = result["behavioral_intervention"]
    assert intervention["status"] == "INCOMPLETE"
    assert intervention["original"]["status"] == "INCOMPLETE"
    assert intervention["original"]["observed"] is False
    assert intervention["original"]["expected_outcome_observed"] is False
    assert intervention["what_broke"] == "NOT_CONFIRMED"
    assert intervention["negative_control_counts"]["expected_failures_preserved"] == 1


@pytest.mark.parametrize(
    "cursor",
    [
        {},
        {"checkpoint_parent_revision": 0},
        {"checkpoint_parent_revision": 2},
        {"checkpoint_parent_revision": True},
        {"checkpoint_parent_revision": None},
    ],
)
def test_checkpoint_rejects_stale_parent_without_writing(tmp_path, monkeypatch, cursor):
    import factoryline.assembly as assembly

    path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    snapshot, digest = assembly._read_release_contract(tmp_path, "feature", path)
    directory = tmp_path / "receipts"
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    with pytest.raises(ValueError, match="checkpoint changed during assembly"):
        assembly._write_release_checkpoint(
            tmp_path,
            "feature",
            "stale",
            path,
            snapshot,
            digest,
            {"paused_at": "author_spec", **cursor},
            dry_run=False,
        )
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before
    assert len(calls) == 1


@pytest.mark.parametrize(
    "field", ["policy_digest", "oracle_contract_sha256", "required_stages"]
)
def test_checkpoint_rejects_paused_policy_rebinding(tmp_path, monkeypatch, field):
    import factoryline.assembly as assembly

    path, _ = _pause_custom_contract(tmp_path, monkeypatch)
    snapshot, digest = assembly._read_release_contract(tmp_path, "feature", path)
    changed = dict(snapshot)
    changed[field] = ["forgeline:ship"] if field == "required_stages" else "0" * 64
    before = assembly._release_checkpoint_records(tmp_path, "feature")
    with pytest.raises(ValueError, match="checkpoint policy has changed"):
        assembly._write_release_checkpoint(
            tmp_path,
            "feature",
            "rebound",
            path,
            changed,
            digest,
            {"paused_at": "author_spec", "checkpoint_parent_revision": 1},
            dry_run=False,
        )
    assert assembly._release_checkpoint_records(tmp_path, "feature") == before


def test_checkpoint_atomic_retry_and_legacy_history(tmp_path, monkeypatch):
    import factoryline.assembly as assembly
    import factoryline.contract as contract

    path, _ = _pause_custom_contract(tmp_path, monkeypatch)
    snapshot, digest = assembly._read_release_contract(tmp_path, "feature", path)
    directory = tmp_path / "receipts"
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    report = {"paused_at": "author_spec", "checkpoint_parent_revision": 1}
    replace = contract.os.replace

    def fail_replace(*args):
        raise OSError("injected checkpoint commit failure")

    monkeypatch.setattr(contract.os, "replace", fail_replace)
    with pytest.raises(OSError, match="injected checkpoint"):
        assembly._write_release_checkpoint(
            tmp_path, "feature", "retry", path, snapshot, digest, report, dry_run=False
        )
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before
    monkeypatch.setattr(contract.os, "replace", replace)
    assembly._write_release_checkpoint(
        tmp_path, "feature", "retry", path, snapshot, digest, report, dry_run=False
    )
    records = assembly._release_checkpoint_records(tmp_path, "feature")
    latest = max(records, key=lambda row: row["revision"])
    assert (latest["revision"], latest["parent_revision"]) == (2, 1)
    assembly._validate_release_checkpoint_history(
        [
            {key: value for key, value in row.items() if key != "parent_revision"}
            for row in records
        ]
    )
    with pytest.raises(ValueError, match="checkpoint changed during assembly"):
        assembly._write_release_checkpoint(
            tmp_path, "feature", "retry", path, snapshot, digest, report, dry_run=False
        )
    assert assembly._release_checkpoint_records(tmp_path, "feature") == records


@pytest.mark.parametrize("state", ["STEP_BACK", "NO_PROGRESS"])
def test_fix_cli_stopped_summary_does_not_claim_execution(tmp_path, monkeypatch, state):
    from types import SimpleNamespace
    from factoryline import cli_deep_audit, fix_workflow

    monkeypatch.setattr(fix_workflow, "load_fix_json", lambda path: {})
    monkeypatch.setattr(
        fix_workflow,
        "run_fix_workflow",
        lambda *a, **k: {
            "state": state,
            "mode": "stopped",
            "next_action": "Step back; no repair replay was executed.",
        },
    )
    args = SimpleNamespace(
        root=str(tmp_path),
        manifest="unused.json",
        execute=True,
        prior_attempt=[],
        max_rounds=3,
        out=None,
    )
    result, code = cli_deep_audit._senior_fix(args)
    assert code == 1
    assert "Reproduced the failure" not in result["action_summary"]
    assert "no" in result["action_summary"].lower()


@pytest.mark.parametrize("invalid", ["escape", "oversized"])
def test_fix_cli_stopped_rejects_history_before_unbounded_read(
    tmp_path, monkeypatch, capsys, invalid
):
    from factoryline.cli import main
    from factoryline import fix_workflow

    path = tmp_path / "history.json"
    reference = path.name
    if invalid == "escape":
        path = tmp_path.parent / (tmp_path.name + "-outside.json")
        reference = "../" + path.name
    path.write_bytes(b"x" * (1_048_577 if invalid == "oversized" else 2))
    original_read = Path.read_bytes

    def bounded_only(candidate):
        if candidate.resolve() == path.resolve():
            pytest.fail("history must not use unbounded read_bytes before validation")
        return original_read(candidate)

    monkeypatch.setattr(Path, "read_bytes", bounded_only)
    monkeypatch.setattr(
        fix_workflow,
        "run_fix_workflow",
        lambda *a, **k: pytest.fail("invalid history reached replay workflow"),
    )
    code = main(
        [
            "senior",
            "fix",
            "unused.json",
            "--root",
            str(tmp_path),
            "--prior-attempt",
            reference,
            "--execute",
            "--json",
        ]
    )
    result = json.loads(capsys.readouterr().err)
    assert code == 2
    assert result["authority"] == "none"


@pytest.mark.parametrize(
    "old_behavior",
    ["assertion", "already_passes", "import_error"],
)
def test_incident_regression_requires_exact_committed_proof(tmp_path, old_behavior):
    import subprocess
    from time import monotonic

    from factoryline import compat_sha
    from factoryline.live_feedback import (
        load_incident_regression,
        verify_incident_regression,
    )

    root = tmp_path / "repo"
    root.mkdir()

    def git(*args):
        return (
            subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE)
            .decode()
            .strip()
        )

    git("init")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    source = root / "sample.py"
    test = root / "test_sample.py"
    old_source = {
        "assertion": "def answer(): return 1\n",
        "already_passes": "def answer(): return 2  # older\n",
        "import_error": "import fixture_missing_dependency_for_incident\ndef answer(): return 1\n",
    }
    source.write_text(old_source[old_behavior], encoding="utf-8")
    test.write_text("def test_answer(): pass\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "deployment")
    deployment = git("rev-parse", "HEAD")
    source.write_text("def answer(): return 2\n", encoding="utf-8")
    test.write_text(
        "from sample import answer\n\ndef test_answer(): assert answer() == 2\n",
        encoding="utf-8",
    )
    git("add", ".")
    git("commit", "-m", "revision")
    head = git("rev-parse", "HEAD")
    incident_path = tmp_path / "incident.json"
    raw = json.dumps(
        {
            "schema": "factory.incident-regression.v1",
            "incident_id": "INC-123",
            "deployment_revision": deployment,
            "affected_file": "sample.py",
            "test_nodeid": "test_sample.py::test_answer",
            "changed_function": "answer",
            "acceptance": "Check the answer for a handled request.",
        }
    ).encode()
    incident_path.write_bytes(raw)
    pin = hashlib.sha256(raw).hexdigest()
    incident = load_incident_regression(incident_path, pin)
    with pytest.raises(ValueError, match="digest"):
        load_incident_regression(incident_path, "0" * 64)
    subject = {
        "function": "sample.py:answer",
        "test": "test_sample.py::test_answer",
        "interpreter": sys.executable,
    }
    core = {
        "schema": "factory.first-proof.v1",
        "marker": "TEST_CAUGHT_BREAK",
        "demo": False,
        "subject": subject,
        "proof_receipt_sha256": "a" * 64,
    }
    snapshot = {
        "base": deployment,
        "head": head,
        "paths": ["sample.py", "test_sample.py"],
    }

    def verify(activation, *, context=None, time_limit=None):
        return verify_incident_regression(
            root,
            incident,
            activation,
            snapshot=context or snapshot,
            deadline=monotonic() + 150 if time_limit is None else time_limit,
        )

    activation = {**core, "receipt_sha256": compat_sha(core)}
    generated = root / ".factory/adoption/first-proof"
    generated.mkdir(parents=True)
    (generated / "activation.json").write_text("{}", encoding="utf-8")
    if old_behavior != "assertion":
        with pytest.raises(
            ValueError, match="Previous deployment module did not fail by assertion"
        ):
            verify(activation)
        assert incident_path.read_bytes() == raw
        return
    result = verify(activation)
    assert result["negative_control"]["incident_record_sha256"] == pin
    assert (
        result["negative_control"]["first_proof_activation_sha256"]
        == activation["receipt_sha256"]
    )
    assert result["negative_control"]["deployment_revision"] == deployment
    assert result["negative_control"]["snapshot_revision"] == head
    assert result["negative_control"]["current"]["outcome"] == "passed"
    assert (
        result["negative_control"]["deployment_module"]["outcome"] == "assertion_failed"
    )
    assert (
        result["negative_control"]["current"]["module_sha256"]
        != result["negative_control"]["deployment_module"]["module_sha256"]
    )
    assert result["state"] == "VERIFIED"
    assert result["incident_id"] == "INC-123" and result["record_sha256"] == pin
    assert result["first_proof_activation_sha256"] == activation["receipt_sha256"]
    assert "acceptance" not in result and incident_path.read_bytes() == raw
    with pytest.raises(ValueError, match="exact incident"):
        verify({**activation, "observed_at": "changed"})
    other = {**core, "subject": {**subject, "test": "test_sample.py::unrelated"}}
    with pytest.raises(ValueError, match="exact incident"):
        verify({**other, "receipt_sha256": compat_sha(other)})
    with pytest.raises(ValueError, match="contents have not changed"):
        verify(activation, context={**snapshot, "base": head})
    with pytest.raises(ValueError, match="deadline"):
        verify(activation, time_limit=monotonic() - 1)
    source.write_text("uncommitted drift\n", encoding="utf-8")
    with pytest.raises(ValueError, match="snapshot changed"):
        verify(activation)


def test_persisted_package_uses_real_strict_sequence_receipts(
    tmp_path, monkeypatch, capsys, package_intent
):
    from test_assembly import STAGES, _bound_ship_fixture

    from factoryline import verification
    from factoryline.cli import main
    from factoryline.contract import Receipt
    from factoryline.release_contract import _sha

    contract, package, _ = package_intent
    feature = "feature"
    run_id = "a" * 32
    policy = json.loads(contract.read_text(encoding="utf-8"))
    policy.pop("policy_digest")
    policy["required_stages"] = STAGES
    policy["policy_digest"] = _sha(policy)
    contract.write_text(json.dumps(policy), encoding="utf-8")

    ticks = iter(f"2026-11-23T08:00:{tick:02d}+00:00" for tick in range(60))
    monkeypatch.setattr(verification, "_now", lambda: next(ticks))
    manifest = verification.declare_sequence(tmp_path, feature, run_id, STAGES)
    ship_outputs = _bound_ship_fixture(tmp_path, feature, monkeypatch)
    for position, stage_id in enumerate(STAGES, 1):
        verification.record_intent(tmp_path, feature, run_id, position)
        module, stage = stage_id.split(":")
        receipt_path = Receipt(
            module,
            stage,
            feature,
            True,
            inputs={
                **verification.sequence_binding(manifest, position),
                "oracle_contract_sha256": policy["oracle_contract_sha256"],
                "release_contract_policy_digest": policy["policy_digest"],
            },
            outputs=ship_outputs if stage_id == "forgeline:ship" else {},
            ts=verification._now(),
        ).write(tmp_path)
        verification.record_outcome(tmp_path, feature, run_id, position, receipt_path)

    completed_runs = iter([{"status": "completed", "run_id": run_id}])
    monkeypatch.setattr(
        "factoryline.continuation.continue_assembly",
        lambda *args, **kwargs: next(completed_runs),
    )
    argv = [
        "continue",
        feature,
        "--root",
        str(tmp_path),
        "--persist-intent",
        "--summary-json",
    ]
    assert (
        main([*argv, "--release-contract", str(contract), "--package", str(package)])
        == 0
    )
    ready = json.loads(capsys.readouterr().out)
    assert ready["status"] == "LOCAL_PACKAGE_READY"
    assert ready["run_id"] == run_id
    delivered = tmp_path / ready["package"]
    assert delivered.read_bytes() == package.read_bytes()

    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out) == ready
    assert delivered.read_bytes() == package.read_bytes()

    from factoryline.live_activity import LiveActivity
    from factoryline.studio import _ActivityHandler

    activity = LiveActivity(tmp_path, run_id, feature, len(STAGES))
    activity.start()
    assert _ActivityHandler._package_status(None, tmp_path) == {"status": "UNVERIFIED"}
    activity.finish("completed")
    status = _ActivityHandler._package_status(None, tmp_path)
    assert (
        status["status"] == "LOCAL_PACKAGE_READY"
        and status["receipt"] == ready["state_sha256"]
    )
    other = LiveActivity(tmp_path, "b" * 32, feature, len(STAGES))
    other.start()
    other.finish("completed")
    assert _ActivityHandler._package_status(None, tmp_path) == {"status": "UNVERIFIED"}

    receipt_path.write_text("{}", encoding="utf-8")
    assert main(argv) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "BLOCKED"
    assert delivered.read_bytes() == package.read_bytes()


def test_intent_status_and_stop_hook_never_launch_stages(tmp_path, monkeypatch, capsys):
    import io
    import sys
    from factoryline.cli import main
    from factoryline import continuation

    flags = ["continue", "feature", "--root", str(tmp_path)]

    def forbidden(*args, **kwargs):
        pytest.fail("status must not run or persist the assembly")

    monkeypatch.setattr(continuation, "continue_assembly", forbidden)
    monkeypatch.setattr(continuation, "persist_release_intent", forbidden)
    assert continuation.intent_status(tmp_path, "feature") == {"state": "not_started"}
    assert main([*flags, "--intent-status", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"state": "not_started"}
    assert main([*flags, "--intent-status", "--persist-intent"]) == 2
    capsys.readouterr()
    assert not (tmp_path / ".factory" / "continuation" / "feature").exists()
    directory = tmp_path / ".factory" / "continuation" / "feature"
    directory.mkdir(parents=True)
    assert continuation.intent_status(tmp_path, "feature") == {"state": "stale"}

    def decide(active, **custom):
        event = dict(hook_event_name="Stop", stop_hook_active=active, cwd=str(tmp_path))
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({**event, **custom})))
        assert main([*flags, "--stop-hook"]) == 0
        return json.loads(capsys.readouterr().out)

    assert decide(False)["decision"] == "block"
    assert decide(True) == {}
    for status in ("WAITING_FOR_HUMAN", "LOCAL_PACKAGE_READY", "BLOCKED"):
        monkeypatch.setattr(
            continuation, "persisted_intent_view", lambda *args: dict(status=status)
        )
        response = decide(False, last_assistant_message="Not a directive")
        assert ("decision" in response) == (status == "BLOCKED")
        assert "Not a directive" not in str(response)
    with pytest.raises(ValueError, match="roots must match"):
        continuation._stop_decision(
            {},
            dict(hook_event_name="Stop", cwd=str(tmp_path.parent)),
            tmp_path,
            "feature",
        )
    with pytest.raises(ValueError):
        continuation.intent_status(tmp_path, "../other")


def test_polymath_handoff_binds_the_current_receipt_and_never_relays_user_text(
    tmp_path, monkeypatch, capsys
):
    from argparse import Namespace
    from factoryline import continuation, live_activity

    report = dict(
        receipt_sha256="a" * 64,
        receipt_bound=True,
        review=dict(
            priority="reliability",
            repair="hsf",
            next_action="untrusted",
            lenses={
                name: dict(state="limited")
                for name in (
                    "correctness",
                    "security",
                    "performance",
                    "ux",
                    "reliability",
                )
            },
        ),
    )
    context = dict(state="match", receipt="a" * 64)
    monkeypatch.setattr(live_activity, "_review_context", lambda root, check: context)
    monkeypatch.setattr(
        live_activity, "_workspace_operations", lambda root: ([], report)
    )
    result = continuation._polymath_handoff(tmp_path, "sample")
    assert "HSF" in result and "untrusted" not in result
    report["receipt_sha256"] = "b" * 64
    assert not continuation._polymath_handoff(tmp_path, "sample")
    context["state"] = "changed"
    report["receipt_sha256"] = context["receipt"]
    assert not continuation._polymath_handoff(tmp_path, "sample")
    args = Namespace(
        persist_intent=False,
        dry_run=False,
        package=None,
        release_contract=None,
        usage_json=None,
        feature="sample",
        root=tmp_path,
        stop_hook=False,
    )
    assert continuation.intent_readback(args) == 0
    assert json.loads(capsys.readouterr().out) == {"state": "not_started"}


@pytest.mark.parametrize(
    ("evidence", "message"),
    [
        ("missing", "evidence is missing"),
        ("unbound", "evidence is unverified"),
        ("failed", "request an authorized retest"),
    ],
)
def test_stop_hook_separates_audit_checkpoints_from_local_retries(
    tmp_path, monkeypatch, evidence, message
):
    from factoryline import cli_first_lap, continuation, live_activity as live
    from factoryline import repo_coordination as git

    lane = dict(lane="red_team", state="BLOCK", notes="PRIVATE_REPORT")
    if evidence == "failed":
        lane.update(verdict="failed", receipt_sha256="b" * 64)
    snapshot = dict(
        base="a" * 40, head="b" * 40, change_sha256="c" * 64, paths=["app.py"]
    )
    report = cli_first_lap._seal_check(
        dict(
            schema="factory.check.v1",
            task="fix",
            scope="pr",
            verdict="BLOCK",
            elapsed_ms=5,
            budget_seconds=10,
            snapshot=snapshot,
            security_controls=dict(missing_required=["red_team"]),
            lanes=[] if evidence == "missing" else [lane],
        )
    )
    monkeypatch.setattr(git, "_check_snapshot", lambda *_: snapshot)
    monkeypatch.setattr(git, "_check_git", lambda *_: b"b" * 40 + b"\nmain\n")
    with live.app_scope(live.client_app("claude")):
        op = live.LiveOperation(
            live.live_directory(tmp_path, create=True), "factory", "check", "claude"
        )
        monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
        live.record_daily_check(tmp_path, report)
        op.record(status="finished", exit_code=2)
    reads = []
    original = live._workspace_operations

    def read(root):
        reads.append(root)
        return original(root)

    monkeypatch.setattr(live, "_workspace_operations", read)
    event = dict(hook_event_name="Stop", cwd=str(tmp_path), stop_hook_active=False)
    view = dict(status="BLOCKED")

    def decide():
        return continuation._stop_decision(view, event, tmp_path, "sample")

    response = decide()
    assert response["decision"] == "block" and message in response["reason"]
    assert report["receipt_sha256"] in response["reason"]
    assert "Do not start an audit" in response["reason"]
    assert "--persist-intent" not in str(response) and "PRIVATE_REPORT" not in str(
        response
    )
    assert reads == [tmp_path]
    snapshot["change_sha256"] = "d" * 64
    assert "RED-TEAM" not in decide()["reason"]
    event["stop_hook_active"] = True
    assert decide() == {}
    assert reads == [tmp_path, tmp_path]
