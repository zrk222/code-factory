"""Tests for the factoryline connector — Lego assembly + honest metering."""

from hashlib import sha256
import json
from pathlib import Path
import pytest
from factoryline.contract import ensure_layout, LAYOUT, Receipt, Meter, MODULES
from factoryline.assembly import detect, assemble, DEFAULT_CHAIN
from factoryline.meter import (
    live_snapshot,
    live_summary_table,
    summarize,
    summary_table,
    MeterLog,
    StageTiming,
)
from factoryline.attribution import Attribution, FailureClass, UnitResult
from factoryline.assembly import (
    rollup_attributions,
    rollup_receipts,
    _attribution_from_output,
)
from factoryline.attribution import (
    assert_no_attribution_in_artifact,
    assert_build_metadata_locations,
)
from factoryline.proof import (
    build_trace,
    export_attestations,
    public_evidence,
    public_evidence_text,
    replay_plan,
    risk_for_paths,
    verify_trace,
)
from factoryline.proof import build_passport, verify_passport
from factoryline.protocol import (
    CHALLENGE_SCHEMA,
    MINIMUM_VERSIONS,
    RECEIPT_SCHEMA,
    compatibility,
)
from factoryline import app_builder as gl


def test_runtime_version_matches_the_release():
    import factoryline

    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib

    project = tomllib.loads(
        (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )
    assert factoryline.__version__ == project["project"]["version"]


def test_shipped_license_files_carry_the_full_dual_license_texts():
    root = Path(__file__).resolve().parents[1]

    def text(name):
        return (root / name).read_text(encoding="utf-8")

    apache_terms = (
        "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION",
        "9. Accepting Warranty or Additional Liability.",
        "END OF TERMS AND CONDITIONS",
    )
    mit_grant = "Permission is hereby granted, free of charge"
    assert all(term in text("LICENSE-APACHE") for term in apache_terms)
    assert mit_grant in text("LICENSE-MIT")
    assert "MIT OR Apache-2.0" in text("LICENSE")
    assert text("NOTICE").startswith("Code Factory")
    for adapter in ("editors/vscode/LICENSE", "editors/intellij/LICENSE"):
        shipped = text(adapter)
        assert mit_grant in shipped
        assert all(term in shipped for term in apache_terms)


def test_cli_mvp_builds_one_contained_web_starter_with_a_proof_path(tmp_path, capsys):
    from factoryline.cli import main

    code = main(
        [
            "mvp",
            "Build an approval tracker for a small team.",
            "--root",
            str(tmp_path),
            "--json",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["schema"] == "factory.mvp.v1"
    assert payload["marker"] == "MVP_STARTER_CONTAINED"
    assert payload["target_kind"] == "web"
    assert Path(payload["out_dir"]) == tmp_path / "my-mvp"
    assert (tmp_path / "my-mvp" / "app_blueprint.json").is_file()
    assert (
        Path(payload["output_map"])
        == tmp_path / "my-mvp" / "docs" / "CODE_FACTORY_OUTPUT_MAP.md"
    )
    assert Path(payload["output_map"]).is_file()
    assert payload["next_proof_commands"]
    assert all(value is False for value in payload["authority"].values())


def test_cli_mvp_refuses_to_overwrite_an_existing_starter(tmp_path, capsys):
    from factoryline.cli import main

    assert main(["mvp", "Build a tracker.", "--root", str(tmp_path)]) == 0
    assert (
        main(["mvp", "Build a different tracker.", "--root", str(tmp_path), "--json"])
        == 1
    )
    payload = json.loads(capsys.readouterr().err)
    assert payload["marker"] == "MVP_STARTER_FAILED"
    assert payload["code"] == "OUTPUT_EXISTS"


def test_layout_created(tmp_path):
    ensure_layout(tmp_path)
    for sub in LAYOUT.values():
        assert (tmp_path / sub).is_dir()


def test_detect_returns_all_four_modules(monkeypatch):
    from factoryline import assembly

    versions = {MODULES[name]["pip"]: "1.0" for name in ("specline", "hsf")}
    binaries = {MODULES[name]["cli"]: "/bin/tool" for name in ("hsf", "prestige")}
    monkeypatch.setattr(assembly, "package_version", versions.get)
    monkeypatch.setattr(assembly, "companion_binary", binaries.get)
    assert {m.name: (m.installed, m.cli_reachable) for m in detect()} == {
        "specline": (True, False),
        "forgeline": (False, False),
        "hsf": (True, True),
        "prestige": (False, True),
    }


def test_compatibility_uses_cli_reported_version_when_distribution_is_external(
    monkeypatch,
):
    import factoryline.protocol as protocol

    monkeypatch.setattr(protocol, "package_version", lambda _package: None)
    monkeypatch.setattr(protocol.shutil, "which", lambda _cli: "C:/tools/specline.exe")
    check = compatibility(
        "specline",
        MODULES["specline"],
        "strict verify-validators challenge gate tasks evidence",
        reported_version=MINIMUM_VERSIONS["specline"],
    )

    assert not check.ok and not check.installed and check.cli_reachable
    assert check.version == MINIMUM_VERSIONS["specline"]


@pytest.mark.parametrize(
    ("module", "help_text", "missing"),
    [
        ("specline", "{strict,verify-validators,challenge,gate,evidence}", ("tasks",)),
        (
            "forgeline",
            "{architect,review,arch-gate,verify-tests-ts,smoke,ship,gate,fill,challenge,handoff}",
            ("verify-tests",),
        ),
    ],
)
def test_compatibility_rejects_missing_assembly_command(module, help_text, missing):
    result = compatibility(
        module, MODULES[module], help_text, reported_version=MINIMUM_VERSIONS[module]
    )
    assert result.commands_ok is False
    assert result.missing_commands == missing


def test_factory_verify_refuses_to_call_missing_receipts_shippable(tmp_path):
    from factoryline.verification import verify_feature

    result = verify_feature(tmp_path, "f")
    assert result["shippable"] is False
    assert result["next_action"] == f"factory assemble f --root {tmp_path}"


def test_receipt_writes_build_identity_without_loading_source_audits(
    tmp_path, monkeypatch
):
    import sys

    monkeypatch.setitem(sys.modules, "factoryline.provenance", None)
    path = Receipt("specline", "strict", "f", True).write(tmp_path)
    provenance = json.loads(path.read_text(encoding="utf-8"))["provenance"]
    assert provenance["schema"] == "factoryline.provenance.v1"
    assert len(provenance["build_hash"]) == 64


def test_receipt_rejects_truthy_string_result():
    import pytest

    with pytest.raises(ValueError, match="ok must be a boolean"):
        Receipt.from_dict(
            {"module": "specline", "stage": "strict", "feature": "f", "ok": "false"}
        )


def test_rollup_keeps_newer_failure_when_glob_order_is_adversarial(
    tmp_path, monkeypatch
):
    old = Receipt("specline", "strict", "f", True).write(tmp_path)
    new = Receipt("specline", "strict", "f", False).write(tmp_path)
    import os

    os.utime(old, ns=(1_000_000_000, 1_000_000_000))
    os.utime(new, ns=(2_000_000_000, 2_000_000_000))
    monkeypatch.setattr(Path, "glob", lambda _self, _pattern: iter([new, old]))
    result = rollup_receipts(tmp_path, "f")
    assert result["earliest_failing_stage"] == "specline:strict"


def test_rollup_normalizes_legacy_stage_spellings_before_supersession(tmp_path):
    old = Receipt("forgeline", "verify_tests", "f", True).write(tmp_path)
    new = Receipt("forgeline", "verify-tests", "f", False).write(tmp_path)
    import os

    os.utime(old, ns=(1_000_000_000, 1_000_000_000))
    os.utime(new, ns=(2_000_000_000, 2_000_000_000))

    result = rollup_receipts(tmp_path, "f")

    assert result["earliest_failing_stage"] == "forgeline:verify-tests"


def test_factory_verify_rejects_scaffold_and_architecture_without_required_gates(
    tmp_path,
):
    Receipt("specline", "strict", "f", True).write(tmp_path)
    Receipt("forgeline", "architect", "f", True).write(tmp_path)
    from factoryline.verification import verify_feature

    result = verify_feature(tmp_path, "f")
    assert result["shippable"] is False
    assert any(
        item["detail"] == "forgeline:verify-tests receipt is missing or non-passing"
        for item in result["blockers"]
    )


def test_factory_verify_accepts_only_a_complete_traceable_local_pipeline(tmp_path):
    for stage in ("strict", "verify-validators", "gate-spec", "tasks", "gate-plan"):
        Receipt("specline", stage, "f", True).write(tmp_path)
    for stage in ("architect", "review", "arch-gate", "verify-tests", "smoke"):
        Receipt("forgeline", stage, "f", True).write(tmp_path)
    Receipt(
        "forgeline",
        "ship",
        "f",
        True,
        outputs={"intent_trace": {"intent_traceable": True, "shipped": True}},
    ).write(tmp_path)
    from factoryline.verification import verify_feature

    assert verify_feature(tmp_path, "f")["shippable"] is True


def test_factory_verify_strict_release_requires_oracle_bound_release_contract(tmp_path):
    for stage in ("strict", "verify-validators", "gate-spec", "tasks", "gate-plan"):
        Receipt("specline", stage, "f", True).write(tmp_path)
    for stage in ("architect", "review", "arch-gate", "verify-tests", "smoke"):
        Receipt("forgeline", stage, "f", True).write(tmp_path)
    Receipt(
        "forgeline",
        "ship",
        "f",
        True,
        outputs={"intent_trace": {"intent_traceable": True, "shipped": True}},
    ).write(tmp_path)
    from factoryline.verification import verify_feature

    result = verify_feature(tmp_path, "f", strict_release=True)
    assert result["shippable"] is False
    assert result["release_ready"] is False
    assert result["release_contract"]["marker"] == "RELEASE_CONTRACT_INVALID"


@pytest.mark.parametrize(
    "stage_id",
    [
        "prestige:score",
        "prestige:states",
        "hsf:compile",
        "hsf:harness-check",
        "specline:evidence",
    ],
)
def test_factory_verify_strict_release_does_not_skip_a_declared_gate(
    tmp_path, stage_id
):
    for stage in ("strict", "verify-validators", "gate-spec", "tasks", "gate-plan"):
        Receipt("specline", stage, "f", True).write(tmp_path)
    for stage in ("architect", "review", "arch-gate", "verify-tests", "smoke"):
        Receipt("forgeline", stage, "f", True).write(tmp_path)
    Receipt(
        "forgeline",
        "ship",
        "f",
        True,
        outputs={"intent_trace": {"intent_traceable": True, "shipped": True}},
    ).write(tmp_path)
    contract = tmp_path / ".factory/release-contracts/f.json"
    contract.parent.mkdir(parents=True)
    contract.write_text(json.dumps({"required_stages": [stage_id]}), encoding="utf-8")
    from factoryline.verification import verify_feature

    result = verify_feature(tmp_path, "f", strict_release=True)

    assert any(
        item["detail"] == f"{stage_id} receipt is missing or non-passing"
        for item in result["blockers"]
    )


def test_factory_verify_strict_release_accepts_a_current_oracle_bound_contract(
    tmp_path,
    monkeypatch,
):
    from test_assembly import _bound_ship_fixture

    for stage in ("strict", "verify-validators", "gate-spec", "tasks", "gate-plan"):
        Receipt("specline", stage, "f", True).write(tmp_path)
    for stage in ("architect", "review", "arch-gate", "verify-tests", "smoke"):
        Receipt("forgeline", stage, "f", True).write(tmp_path)
    Receipt(
        "forgeline",
        "ship",
        "f",
        True,
        outputs=_bound_ship_fixture(tmp_path, "f", monkeypatch),
    ).write(tmp_path)
    from factoryline.oracle_firewall import capture_intent_handoff, seal_oracle_contract
    from factoryline.release_contract import _sha

    agent = {
        "schema": "factory.agent-identity.v1",
        "subject": "release-owner",
        "provider": "local",
        "model": "reviewer",
    }
    brief = tmp_path / "brief.md"
    brief.write_text("The release must keep evidence traceable.", encoding="utf-8")
    handoff = capture_intent_handoff(
        tmp_path, brief, agent, "release", Path(".factory/oracles/handoffs/f.json")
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
        "id": "release-f",
        "version": 1,
        "approved_by": "Release Owner",
        "approval_rationale": "A human reviewed the release boundary.",
        "scope_paths": ["."],
        "handoff": handoff["path"],
        "sources": [],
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
    source = tmp_path / "oracle-input.json"
    source.write_text(json.dumps(oracle_input), encoding="utf-8")
    oracle_path = Path(
        seal_oracle_contract(
            tmp_path, source, Path(".factory/oracles/contracts/f.json")
        )["path"]
    )
    oracle = json.loads((tmp_path / oracle_path).read_text(encoding="utf-8"))
    stages = [
        f"specline:{stage}"
        for stage in ("strict", "verify-validators", "gate-spec", "tasks", "gate-plan")
    ]
    stages += [
        f"forgeline:{stage}"
        for stage in (
            "architect",
            "review",
            "arch-gate",
            "verify-tests",
            "smoke",
            "ship",
        )
    ]
    core = {
        "schema": "factory.release-contract.v1",
        "feature": "f",
        "oracle_contract": oracle_path.as_posix(),
        "oracle_contract_sha256": oracle["contract_sha256"],
        "required_stages": stages,
        "approved_by": "Release Owner",
    }
    release = {**core, "policy_digest": _sha(core)}
    destination = tmp_path / ".factory/release-contracts/f.json"
    destination.parent.mkdir(parents=True)
    destination.write_text(json.dumps(release), encoding="utf-8")
    # Strict readiness requires every selected gate receipt to carry the exact
    # Oracle and release-policy digests; an otherwise green receipt set is not
    # sufficient evidence of contract-bound work.
    for receipt_path in (tmp_path / "receipts").glob("*.json"):
        payload = json.loads(receipt_path.read_text(encoding="utf-8"))
        payload["inputs"] = {
            "oracle_contract_sha256": oracle["contract_sha256"],
            "release_contract_policy_digest": release["policy_digest"],
        }
        receipt_path.write_text(json.dumps(payload), encoding="utf-8")
    from factoryline.verification import verify_feature

    result = verify_feature(tmp_path, "f", strict_release=True)

    assert result["shippable"] is True
    assert result["release_ready"] is True
    assert result["release_contract"]["marker"] == "RELEASE_CONTRACT_VALID"


def test_protocol_requires_design_md_compatible_prestige():
    assert MINIMUM_VERSIONS["prestige"] == "0.9.0"
    assert MINIMUM_VERSIONS["forgeline"] == "0.10.9"


def test_forgeline_doctor_canary_checks_tsx_and_rejects_nonpassing_json(
    tmp_path, monkeypatch
):
    import json
    from types import SimpleNamespace
    import factoryline.cli as cli

    module = SimpleNamespace(cli="forge")
    (tmp_path / "services").mkdir()
    monkeypatch.setattr(cli, "_cli_command", lambda _name: "forge")
    monkeypatch.setattr(cli, "_typescript_node_path", lambda *_args: None)
    invocation = []

    def bounded_run(_executable, args, *_positional, **_kwargs):
        invocation.append(args)
        return {
            "ok": True,
            "stdout": json.dumps(
                {"passed": False, "metrics": {"coverage_assessment": "measured"}}
            ).encode(),
            "stderr": b"",
            "exit_code": 0,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "output": "",
        }

    monkeypatch.setattr(cli, "_run_cli_bounded", bounded_run)

    failure = cli._run_feature_canary(
        module, tmp_path, {"version": "0.10.7"}, True, "tsx"
    )

    assert failure["reason"] == "tsx feature QA did not pass"
    assert invocation[0][0] == "qa"
    assert "<span>{id}</span>" in (tmp_path / "services" / "canary.tsx").read_text()
    assert (tmp_path / "services" / "canary.test.tsx").exists()


@pytest.mark.parametrize(
    "metrics,accepted",
    [
        pytest.param({"coverage_assessment": "measured"}, True, id="legacy-measured"),
        pytest.param(
            {
                "coverage_assessment": "measured",
                "behavioral_proof_status": "available",
            },
            True,
            id="measured-available",
        ),
        pytest.param(
            {
                "coverage_assessment": "measured",
                "behavioral_proof_status": "not_measured_static_only",
            },
            False,
            id="measured-static-only-conflict",
        ),
        pytest.param(
            {
                "coverage_assessment": "measured",
                "behavioral_proof_status": "unknown",
            },
            False,
            id="measured-unknown-status",
        ),
        pytest.param(
            {
                "coverage_assessment": "static_name_match",
                "behavioral_proof_status": "not_measured_static_only",
            },
            True,
            id="static-only",
        ),
        pytest.param(
            {
                "coverage_assessment": "static_name_match",
                "behavioral_proof_status": "available",
            },
            False,
            id="static-cannot-claim-behavior",
        ),
        pytest.param(
            {"coverage_assessment": "static_name_match"}, False, id="missing-status"
        ),
        pytest.param(None, False, id="null-metrics"),
        pytest.param("malformed", False, id="wrong-metrics-type"),
    ],
)
def test_forgeline_doctor_canary_accepts_only_explicit_static_metrics(
    tmp_path, monkeypatch, metrics, accepted
):
    import factoryline.cli as cli
    from types import SimpleNamespace

    (tmp_path / "services").mkdir()
    qa = {"passed": True, "metrics": metrics}
    monkeypatch.setattr(
        cli,
        "_run_cli_bounded",
        lambda *_args, **_kwargs: {
            "ok": True,
            "stdout": json.dumps(qa).encode(),
            "stderr": b"",
            "exit_code": 0,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "output": "",
        },
    )

    result = cli._run_feature_canary(
        SimpleNamespace(cli="forge"), tmp_path, {"version": "0.10.8"}, True, "tsx"
    )

    if accepted:
        assert result is None
    else:
        assert result["reason"] == "tsx symbols were not measured"


def test_forgeline_mjs_canary_receives_existing_typescript_compiler_path(
    tmp_path, monkeypatch
):
    import factoryline.cli as cli
    from types import SimpleNamespace

    (tmp_path / "services").mkdir()
    compiler_node_path = str(tmp_path / "workspace" / "node_modules")
    received = {}
    monkeypatch.delenv("NODE_PATH", raising=False)
    monkeypatch.setattr(cli, "_cli_command", lambda _name: "forge")
    monkeypatch.setattr(
        cli,
        "_typescript_node_path",
        lambda roots: compiler_node_path if roots == [tmp_path / "src"] else None,
    )

    def bounded_run(_cli, _args, _cwd, *, timeout, env):
        received.update(env=env, timeout=timeout)
        return {
            "ok": True,
            "stdout": json.dumps(
                {
                    "passed": True,
                    "metrics": {
                        "coverage_assessment": "static_name_match",
                        "behavioral_proof_status": "not_measured_static_only",
                    },
                }
            ).encode(),
            "stderr": b"",
            "exit_code": 0,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "output": "",
        }

    monkeypatch.setattr(cli, "_run_cli_bounded", bounded_run)

    failure = cli._run_feature_canary(
        SimpleNamespace(cli="forge"),
        tmp_path,
        {"version": "0.10.8"},
        True,
        "mjs",
        [tmp_path / "src"],
    )

    assert failure is None
    assert received["env"]["NODE_PATH"] == compiler_node_path


def test_forgeline_mjs_canary_fails_closed_without_compiler_metrics(
    tmp_path, monkeypatch
):
    import factoryline.cli as cli
    from types import SimpleNamespace

    (tmp_path / "services").mkdir()
    monkeypatch.delenv("NODE_PATH", raising=False)
    monkeypatch.setattr(cli, "_cli_command", lambda _name: "forge")
    monkeypatch.setattr(cli, "_typescript_node_path", lambda *_args: None)
    qa = {
        "passed": False,
        "metrics": {"function_inventory_complete": False},
        "findings": ["QA_METRICS_INCOMPLETE services/canary.mjs"],
    }
    monkeypatch.setattr(
        cli,
        "_run_cli_bounded",
        lambda *_args, **_kwargs: {
            "ok": False,
            "stdout": json.dumps(qa).encode(),
            "stderr": b"",
            "exit_code": 1,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "output": "QA_METRICS_INCOMPLETE services/canary.mjs",
        },
    )

    failure = cli._run_feature_canary(
        SimpleNamespace(cli="forge"), tmp_path, {"version": "0.10.8"}, True, "mjs"
    )

    assert failure["reason"] == "mjs feature canary failed"
    assert "QA_METRICS_INCOMPLETE" in failure["output"]


def test_forgeline_doctor_only_runs_typescript_canaries_for_project_sources(
    tmp_path, monkeypatch
):
    import factoryline.cli as cli
    from types import SimpleNamespace

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.tsx").write_text("export const App = () => <main />;\n")
    (tmp_path / "node_modules" / "dependency").mkdir(parents=True)
    (tmp_path / "node_modules" / "dependency" / "unused.tsx").write_text(
        "invalid fixture"
    )
    monkeypatch.chdir(tmp_path)
    calls = []
    monkeypatch.setattr(
        cli,
        "_run_feature_canary",
        lambda _module, _root, _payload, _provenance, suffix, roots, **kw: calls.append(
            (suffix, roots)
        ),
    )

    result = cli._forgeline_feature_canaries(
        SimpleNamespace(cli="forge"), {"version": "0.10.8"}, True
    )

    assert result["ok"] is True
    assert [suffix for suffix, _roots in calls] == ["py", "mjs", "tsx"]
    assert calls[-1][1] == [tmp_path / "src"]


def test_doctor_python_only_does_not_require_script_canary(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import factoryline.cli as cli

    (tmp_path / "app.py").write_text("value = 1\n")
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory" / "generated.tsx").write_text("ignored")
    monkeypatch.chdir(tmp_path)
    calls = []
    monkeypatch.setattr(
        cli, "_run_feature_canary", lambda *args, **kw: calls.append(args[4])
    )
    result = cli._forgeline_feature_canaries(SimpleNamespace(cli="forge"), {}, True)
    assert result["ok"] is True
    assert calls == ["py"]
    assert result["optional_not_tested"] == ["mjs", "ts", "tsx"]


@pytest.mark.parametrize("compiler", [None, "shared/node_modules"])
def test_forgeline_doctor_suggests_compiler_only_when_unavailable(
    tmp_path, monkeypatch, compiler
):
    from types import SimpleNamespace
    import factoryline.cli as cli

    (tmp_path / "app.tsx").write_text("export const value = 1;\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_typescript_node_path", lambda _roots: compiler)
    failure = {"ok": False, "reason": "mjs feature canary failed"}
    monkeypatch.setattr(
        cli,
        "_run_feature_canary",
        lambda *args, **kwargs: failure if args[4] == "mjs" else None,
    )

    result = cli._forgeline_feature_canaries(SimpleNamespace(cli="forge"), {}, True)

    assert result["ok"] is False
    assert result["reason"] == "mjs feature canary failed"
    if compiler is None:
        assert (
            "npm install --no-save --no-package-lock typescript@5.9.3"
            in result["remediation"]
        )
    else:
        assert "remediation" not in result


def test_doctor_python_canary_never_resolves_typescript(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import factoryline.cli as cli

    (tmp_path / "services").mkdir()

    def forbidden(*args):
        raise AssertionError("Python canary attempted TypeScript discovery")

    monkeypatch.setattr(cli, "_typescript_node_path", forbidden)

    def run(_command, args, _cwd, **kwargs):
        source = (tmp_path / "services" / "canary.py").read_text()
        test = (tmp_path / "services" / "canary.test.py").read_text()
        compile(source, "canary.py", "exec")
        compile(test, "canary.test.py", "exec")
        assert "assert recall('ok') == 'ok'" in test
        return {
            "ok": True,
            "stdout": json.dumps(
                {
                    "passed": True,
                    "metrics": {
                        "coverage_assessment": "static_name_match",
                        "behavioral_proof_status": "not_measured_static_only",
                    },
                }
            ).encode(),
            "stderr": b"",
        }

    monkeypatch.setattr(cli, "_run_cli_bounded", run)
    assert (
        cli._run_feature_canary(SimpleNamespace(cli="forge"), tmp_path, {}, True, "py")
        is None
    )


def test_doctor_javascript_project_preserves_required_canary_failure(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace
    import factoryline.cli as cli

    (tmp_path / "app.js").write_text("export const value = 1;\n")
    monkeypatch.chdir(tmp_path)
    calls = []

    def run(*args, **kwargs):
        calls.append(args[4])
        return {"ok": False, "reason": "compiler missing"} if args[4] == "mjs" else None

    monkeypatch.setattr(cli, "_run_feature_canary", run)
    result = cli._forgeline_feature_canaries(SimpleNamespace(cli="forge"), {}, True)
    assert result["ok"] is False
    assert result["reason"] == "compiler missing"
    assert calls == ["py", "mjs"]


@pytest.mark.parametrize("compiler", [None, "compiler-node-modules"])
def test_doctor_resolves_compiler_once_per_invocation(tmp_path, monkeypatch, compiler):
    from types import SimpleNamespace
    import factoryline.cli as cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "_project_typescript_inventory",
        lambda root, **kwargs: ({".ts", ".tsx"}, [root], True),
    )
    resolutions, calls = [], []

    def resolve(roots):
        resolutions.append(roots)
        return compiler

    def canary(*args, compiler_path):
        calls.append(args[4])
        if args[4] != "py":
            assert compiler_path() == compiler
            assert compiler_path() == compiler

    monkeypatch.setattr(cli, "_typescript_node_path", resolve)
    monkeypatch.setattr(cli, "_run_feature_canary", canary)
    module = SimpleNamespace(cli="forge")
    for _ in range(2):
        result = cli._forgeline_feature_canaries(module, {}, True)
        assert result["ok"]
        assert result["tested_capabilities"] == ["py", "mjs", "ts", "tsx"]
    assert calls == ["py", "mjs", "ts", "tsx"] * 2
    assert resolutions == [[tmp_path], [tmp_path]]


@pytest.mark.parametrize(
    "bounds",
    [{"max_entries": 0}, {"max_directories": 0}, {"max_depth": 0}, {"timeout": 0}],
)
def test_doctor_inventory_bounds_cannot_report_complete(tmp_path, bounds):
    from factoryline.cli_foundations import project_script_inventory

    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "app.js").write_text("value = 1")
    assert project_script_inventory(tmp_path, **bounds)[2] is False


def test_doctor_inventory_rejects_unreadable_and_linked_entries(tmp_path, monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace
    import factoryline.cli_foundations as foundations

    def denied(*args):
        raise PermissionError("unreadable source")

    monkeypatch.setattr(foundations.os, "scandir", denied)
    assert foundations.project_script_inventory(tmp_path)[2] is False
    linked = SimpleNamespace(
        name="external",
        path=tmp_path.parent / "external",
        is_symlink=lambda: True,
        stat=lambda **kwargs: SimpleNamespace(st_file_attributes=0),
    )
    monkeypatch.setattr(
        foundations.os, "scandir", lambda *args: nullcontext(iter([linked]))
    )
    assert foundations.project_script_inventory(tmp_path)[2] is False


def test_doctor_checks_native_typescript_extensions(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import factoryline.cli as cli

    for suffix in ("mts", "cts"):
        (tmp_path / f"app.{suffix}").write_text("export const value = 1")
    monkeypatch.chdir(tmp_path)
    calls = []

    def run_canary(*args, compiler_path):
        calls.append(args[4])

    monkeypatch.setattr(cli, "_run_feature_canary", run_canary)
    result = cli._forgeline_feature_canaries(SimpleNamespace(cli="forge"), {}, True)
    assert result["ok"] is True
    assert result["tested_capabilities"] == calls == ["py", "mjs", "mts", "cts"]


def test_doctor_inventory_keeps_scripts_in_large_monorepos(tmp_path):
    from factoryline.cli_foundations import project_script_inventory

    for index in range(129):
        directory = tmp_path / f"{index:03}"
        directory.mkdir()
        (directory / "app.ts").write_text("export const value = 1")
    (directory / "late.cts").write_text("export const value = 1")
    suffixes, roots, complete = project_script_inventory(tmp_path)
    assert complete is True
    assert suffixes == {".ts", ".cts"}
    assert len(roots) == 129


def test_doctor_inventory_inspects_in_tree_links_without_traversing_them(tmp_path):
    from factoryline.cli_foundations import project_script_inventory

    root = tmp_path / "checkout"
    home = root / "source"
    home.mkdir(parents=True)
    source = home / "entry.ts"
    source.write_text("export const value = 1")
    try:
        (root / "alias").symlink_to(home, target_is_directory=True)
        (home / "entry.mts").symlink_to(source)
    except OSError as exc:
        pytest.skip(f"Symlink creation is unavailable ({exc})")
    suffixes, roots, complete = project_script_inventory(root)
    assert complete is True
    assert suffixes == {".mts", ".ts"}
    assert roots == [home.resolve()]
    outside = tmp_path / "external.js"
    outside.write_text("export const value = 1")
    (root / "out.js").symlink_to(outside)
    assert project_script_inventory(root)[2] is False
    (root / "out.js").unlink()
    source.unlink()
    assert project_script_inventory(root)[2] is False


def test_doctor_inventory_final_operation_cannot_overrun_deadline(
    tmp_path, monkeypatch
):
    import factoryline.cli_foundations as foundations

    clock = iter([0.0, 0.0, 6.0])
    with monkeypatch.context() as scope:
        scope.setattr(foundations.time, "monotonic", lambda: next(clock))
        _suffixes, _roots, complete = foundations.project_script_inventory(
            tmp_path, timeout=5
        )
    assert complete is False


@pytest.mark.parametrize(
    "bounds, expected",
    [
        ({"max_entries": 0}, "entry limit"),
        ({"max_directories": 0}, "directory limit"),
        ({"max_depth": 0}, "depth limit"),
        ({"timeout": 0}, "deadline"),
    ],
)
def test_doctor_inventory_reports_failed_budget(tmp_path, bounds, expected):
    from factoryline.cli_foundations import project_script_inventory

    (tmp_path / "nested").mkdir()
    diagnostics = {}
    result = project_script_inventory(tmp_path, diagnostics=diagnostics, **bounds)
    assert result[2] is False
    assert expected in diagnostics["reason"]
    assert diagnostics["path"] in (".", "nested")


def test_doctor_inventory_reports_unreadable_directory(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import factoryline.cli as cli
    import factoryline.cli_foundations as foundations

    def denied(*args):
        raise PermissionError("unreadable source")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(foundations.os, "scandir", denied)
    result = cli._forgeline_feature_canaries(SimpleNamespace(cli="forge"), {}, True)
    assert result["ok"] is False
    assert "PermissionError" in result["reason"]
    assert result["inventory_path"] == "."


def test_forgeline_typescript_resolver_searches_nested_package_roots(
    tmp_path, monkeypatch
):
    import factoryline.cli as cli

    nested = tmp_path / "frontend" / "src"
    nested.mkdir(parents=True)
    roots = [tmp_path / f"root-{index:03d}" / ("x" * 245) for index in range(127)]
    roots.append(nested)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli.shutil, "which", lambda _name: "node")

    def run(_cli, args, _cwd, **_kwargs):
        roots_file = Path(args[-1])
        candidates = json.loads(roots_file.read_text(encoding="utf-8"))
        assert roots_file.stat().st_size > 32767
        assert len(candidates) >= 128
        assert max(map(len, args)) < 8192
        return {
            "ok": str(nested) in candidates,
            "stdout": str(
                tmp_path
                / "frontend"
                / "node_modules"
                / "typescript"
                / "lib"
                / "index.js"
            ).encode(),
            "stderr": b"",
            "exit_code": 0,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "output": "",
        }

    monkeypatch.setattr(
        cli,
        "_run_cli_bounded",
        run,
    )

    result = cli._typescript_node_path(roots)

    assert result == str(tmp_path / "frontend" / "node_modules")


def test_forgeline_canary_rejects_unconfirmed_cleanup(tmp_path, monkeypatch):
    import factoryline.cli as cli
    from types import SimpleNamespace

    (tmp_path / "services").mkdir()
    monkeypatch.setattr(cli, "_cli_command", lambda _name: "forge")
    monkeypatch.setattr(cli, "_typescript_node_path", lambda *_args: None)
    monkeypatch.setattr(
        cli,
        "_run_cli_bounded",
        lambda *_args, **_kwargs: {
            "ok": False,
            "stdout": b'{"passed":true}',
            "stderr": b"",
            "exit_code": 0,
            "cleanup_confirmed": False,
            "streams_closed": True,
            "output": "factory process cleanup could not be confirmed",
        },
    )

    result = cli._run_feature_canary(
        SimpleNamespace(cli="forge"), tmp_path, {"version": "0.10.8"}, True, "tsx"
    )

    assert result["reason"] == "tsx feature canary failed"


def test_forgeline_canary_rejects_timeout_even_with_pass_json(tmp_path, monkeypatch):
    import factoryline.cli as cli
    from types import SimpleNamespace

    (tmp_path / "services").mkdir()
    monkeypatch.setattr(cli, "_cli_command", lambda _name: "forge")
    monkeypatch.setattr(cli, "_typescript_node_path", lambda *_args: None)
    monkeypatch.setattr(
        cli,
        "_run_cli_bounded",
        lambda *_args, **_kwargs: {
            "ok": False,
            "stdout": b'{"passed":true}',
            "stderr": b"",
            "exit_code": None,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "reason": "stage timed out",
            "output": "factory stage timed out",
        },
    )

    result = cli._run_feature_canary(
        SimpleNamespace(cli="forge"), tmp_path, {"version": "0.10.8"}, True, "tsx"
    )

    assert result["reason"] == "tsx feature canary failed"
    assert "timed out" in result["output"]


def test_receipt_roundtrip(tmp_path):
    ensure_layout(tmp_path)
    r = Receipt(
        module="specline", stage="strict", feature="f", ok=True, meter=Meter(wall_ms=12)
    )
    p = r.write(tmp_path)
    data = json.loads(p.read_text())
    assert data["module"] == "specline" and data["ok"] is True
    assert data["meter"]["wall_ms"] == 12
    assert data["schema"] == RECEIPT_SCHEMA
    assert data["tenant_id"] == "local"
    assert data["run_id"]


def test_receipt_atomic_replace_failure_preserves_prior_payload(tmp_path, monkeypatch):
    import factoryline.contract as contract

    receipt = Receipt("specline", "strict", "atomic", True, run_id="same-attempt")
    path = receipt.write(tmp_path)
    original = path.read_bytes()

    def fail_replace(source, target):
        raise OSError("replace failed")

    monkeypatch.setattr(contract.os, "replace", fail_replace)
    receipt.ok = False
    with pytest.raises(OSError, match="replace failed"):
        receipt.write(tmp_path)
    assert path.read_bytes() == original
    assert list(path.parent.glob("tmp*")) == []


def test_trace_refuses_empty_receipt_set(tmp_path):
    ensure_layout(tmp_path)
    import pytest

    with pytest.raises(ValueError, match="no receipts"):
        build_trace(tmp_path, "empty")


def test_long_cli_output_keeps_structured_attribution():
    attr = Attribution(
        "strict_lint",
        1,
        0,
        [
            UnitResult(
                "R1",
                "strict_lint",
                False,
                "ambiguous",
                FailureClass.AMBIGUOUS_REQUIREMENT,
            )
        ],
    ).to_dict()
    output = json.dumps({"passed": False, "attribution": attr}) + ("x" * 5000)
    assert (
        _attribution_from_output(output)["dominant_failure_class"]
        == "ambiguous_requirement"
    )


def test_meter_refuses_percentage_with_no_runs(tmp_path):
    ensure_layout(tmp_path)
    summ = summarize(tmp_path)
    assert summ["stages_measured"] == 0
    assert "pct_tokens_saved" not in summ  # honesty guard: no fake %
    assert "no measured runs" in summ["status"]


def test_meter_labels_modeled_vs_measured(tmp_path):
    ensure_layout(tmp_path)
    log = MeterLog(tmp_path)
    log.record(StageTiming("specline", "new", 40, 0, 0, 0, True))
    log.record(StageTiming("hsf", "compile", 100, 0, 0, 0, True))
    summ = summarize(tmp_path, baseline_tokens_per_run=3500, runs_projected=1000)
    assert summ["stages_measured"] == 2
    assert summ["build_wall_ms"] == 140  # wall time is real
    assert summ["tokens_reported_by_modules"] is False  # honest: no tokens seen
    assert summ["token_reporting"]["status"] == "unknown"
    table = summary_table(summ)
    assert "(model)" in table  # savings labeled as modeled
    assert "Nothing here is fabricated" in table
    assert "→" not in table


def test_meter_marks_explicit_zero_token_usage_as_measured(tmp_path):
    ensure_layout(tmp_path)
    MeterLog(tmp_path).record(
        StageTiming("hsf", "compile", 20, 0, 0, 0, True, usage_reported=True)
    )
    summary = summarize(tmp_path)
    assert summary["tokens_reported_by_modules"] is True
    assert summary["build_tokens"] == 0
    assert summary["token_reporting"]["status"] == "complete"


def test_meter_labels_partial_module_reporting(tmp_path):
    log = MeterLog(tmp_path)
    log.record(StageTiming("specline", "new", 40, 1, 10, 2, True, usage_reported=True))
    log.record(StageTiming("hsf", "compile", 100, 0, 0, 0, True))
    summary = summarize(tmp_path)
    assert summary["build_tokens"] == 12
    assert summary["tokens_reported_by_modules"] is True
    assert summary["token_reporting"] == {
        "status": "partial",
        "reported_stages": 1,
        "unreported_stages": 1,
    }
    assert "12 (partial reporting)" in summary_table(summary)


def test_live_meter_snapshot_exposes_local_freshness(tmp_path):
    ensure_layout(tmp_path)
    MeterLog(tmp_path).record(
        StageTiming(
            "hsf",
            "compile",
            20,
            0,
            0,
            0,
            True,
            feature="live-meter",
            run_id="run-1",
        )
    )
    snapshot = live_snapshot(tmp_path)
    assert snapshot["schema"] == "factory.meter.live.v2"
    assert snapshot["summary"]["stages_measured"] == 1
    assert snapshot["last_measurement_at"]
    assert snapshot["activity"]["runs_observed"] == 1
    assert snapshot["activity"]["stage_success_rate"] == 1.0
    assert "runs observed" in live_summary_table(snapshot)


def test_studio_meter_projects_reuse_one_request_snapshot(tmp_path, monkeypatch):
    from factoryline.meter import overhead
    import factoryline.studio as studio

    ensure_layout(tmp_path)
    log = MeterLog(tmp_path)

    def record(module, stage, wall, tokens, ok, run, at):
        log.record(
            StageTiming(
                module,
                stage,
                wall,
                bool(tokens),
                tokens,
                tokens // 2,
                ok,
                feature="widget",
                run_id=run,
                recorded_at=at,
            )
        )

    for row in (
        ("spec", "requirements", 20, 10, True, "run-1", "2026-08-01T10:00:00Z"),
        ("verify", "tests", 30, 20, False, "run-1", "2026-08-01T10:01:00Z"),
        ("release", "verify", 40, 0, True, "run-2", "2026-08-02T10:00:00Z"),
    ):
        record(*row)
    reads = 0
    original = MeterLog.stages

    def counted(self):
        nonlocal reads
        reads += 1
        return original(self)

    monkeypatch.setattr(MeterLog, "stages", counted)
    expected = (
        live_snapshot(tmp_path),
        summarize(tmp_path),
        overhead(tmp_path),
        studio._receipt_comparison(tmp_path),
        studio._recent_run_stats(tmp_path),
    )
    assert reads == 5
    reads = 0
    dashboard = studio.studio_dashboard(tmp_path)
    assert reads == 1
    actual_meter, expected_meter = dashboard["meter"].copy(), expected[0].copy()
    actual_meter.pop("generated_at")
    expected_meter.pop("generated_at")
    assert actual_meter == expected_meter
    assert dashboard["receipt_comparison"] == expected[3]
    assert dashboard["recent_runs"] == expected[4]

    record("deploy", "approval", 50, 0, True, "run-3", "2026-08-03T10:00:00Z")
    next_dashboard = studio.studio_dashboard(tmp_path)
    assert reads == 2
    assert next_dashboard["meter"]["summary"]["stages_measured"] == 4
    assert next_dashboard["recent_runs"][0]["run_id"] == "run-3"
    graph = studio._StudioHandler._graph_ops_payload(object(), tmp_path)
    assert reads == 3
    assert graph["live_telemetry"]["recent_runs"][0]["run_id"] == "run-3"


def test_studio_meter_snapshot_handles_empty_malformed_and_failed_reads(
    tmp_path, monkeypatch
):
    import json
    from factoryline.studio import studio_dashboard

    ensure_layout(tmp_path)
    empty = live_snapshot(tmp_path)
    dashboard_empty = studio_dashboard(tmp_path)["meter"]
    dashboard_empty.pop("generated_at")
    empty.pop("generated_at")
    assert dashboard_empty == empty
    ledger = MeterLog(tmp_path).path
    ledger.write_text("{broken\n", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        studio_dashboard(tmp_path)
    with pytest.raises(json.JSONDecodeError):
        live_snapshot(tmp_path)

    reads = 0

    def fail(_self):
        nonlocal reads
        reads += 1
        raise OSError("meter ledger unavailable")

    monkeypatch.setattr(MeterLog, "stages", fail)
    with pytest.raises(OSError, match="meter ledger unavailable"):
        studio_dashboard(tmp_path)
    with pytest.raises(OSError, match="meter ledger unavailable"):
        live_snapshot(tmp_path)
    assert reads == 2


def test_meter_capture_records_a_real_local_command(tmp_path, capsys):
    from factoryline.cli import main
    import sys

    assert (
        main(
            [
                "meter",
                "--root",
                str(tmp_path),
                "--json",
                "--feature",
                "codex-observation",
                "--module",
                "codex",
                "--stage",
                "python-version",
                "--capture",
                "--",
                sys.executable,
                "--version",
            ]
        )
        == 0
    )
    snapshot = json.loads(capsys.readouterr().out.split("\n", 1)[1])
    latest = snapshot["activity"]["latest_stage"]
    assert latest["module"] == "codex"
    assert latest["feature"] == "codex-observation"
    assert latest["wall_ms"] >= 0
    assert latest["usage_reported"] is False


@pytest.mark.parametrize("status", ["FAIL", "INCOMPLETE", "BLOCKED"])
def test_trace_evaluation_cli_returns_nonzero_for_nonpass(
    tmp_path, capsys, monkeypatch, status
):
    from factoryline import analysis_evidence
    from factoryline.cli import main

    observed = {}

    def evaluate(root, request_path, expected_sha256):
        observed.update(
            root=root, request_path=request_path, expected_sha256=expected_sha256
        )
        return {"schema": "factory.span-evaluation.v1", "status": status}

    monkeypatch.setattr(
        analysis_evidence, "evaluate_spans_file", evaluate, raising=False
    )
    request = tmp_path / "request.json"
    digest = "a" * 64

    code = main(
        [
            "journey",
            "evaluate-trace",
            str(request),
            "--request-sha256",
            digest,
            "--root",
            str(tmp_path),
            "--json",
        ]
    )

    assert code == 1
    assert json.loads(capsys.readouterr().out)["status"] == status
    assert observed == {
        "root": tmp_path,
        "request_path": request,
        "expected_sha256": digest,
    }


def test_trace_evaluation_cli_emits_typed_bad_input_json(tmp_path, capsys, monkeypatch):
    from factoryline import analysis_evidence
    from factoryline.cli import main

    def reject(*_args):
        raise analysis_evidence.AnalysisEvidenceError(
            "TRACE_UNBOUND", "request binding is invalid"
        )

    monkeypatch.setattr(analysis_evidence, "evaluate_spans_file", reject, raising=False)

    code = main(
        [
            "journey",
            "evaluate-trace",
            "request.json",
            "--request-sha256",
            "a" * 64,
            "--root",
            str(tmp_path),
            "--json",
        ]
    )

    captured = capsys.readouterr()
    error = json.loads(captured.out)
    assert code == 2
    assert captured.err == ""
    assert error == {
        "schema": "factory.trace-evaluation.error.v1",
        "status": "BLOCKED",
        "code": "TRACE_UNBOUND",
        "message": "request binding is invalid",
        "marker": "TRACE_UNBOUND",
    }


def test_overhead_reports_measured_gate_times(tmp_path):
    from factoryline.meter import MeterLog, StageTiming, overhead

    log = MeterLog(tmp_path)
    log.record(StageTiming("forgeline", "verify-tests", 20, 0, 0, 0, True))
    log.record(StageTiming("forgeline", "verify-tests", 40, 0, 0, 0, False))
    payload = overhead(tmp_path)
    assert payload["gates"][0]["avg_wall_ms"] == 30.0
    assert payload["gates"][0]["failed_runs"] == 1


def test_override_is_append_only_owned_receipt(tmp_path):
    from factoryline.guardrails import record_override

    payload = record_override(
        tmp_path,
        "forgeline:verify-tests",
        reason="Vendor test harness unavailable",
        approved_by="platform-team",
        expires="2026-12-01",
    )
    assert Path(payload["path"]).exists()
    assert Path(payload["receipt_path"]).exists()
    assert payload["approved_by"] == "platform-team"
    assert payload["scope_limits"]


def test_ci_template_comments_without_masking_failed_verification():
    from factoryline.guardrails import ci_template

    workflow = ci_template("checkout")
    assert "continue-on-error: true" in workflow
    assert "if: always()" in workflow
    assert "if: steps.verify.outcome == 'failure'" in workflow
    assert "|| true" not in workflow


def test_dry_run_assemble_plans_all_stages(tmp_path):
    ensure_layout(tmp_path)
    report = assemble(tmp_path, "feat", dry_run=True)
    assert not (tmp_path / ".factory" / "run-sequences").exists()
    stages = [s for s in report["stages"] if s["status"] in ("would-run", "skipped")]
    assert len(stages) == len(DEFAULT_CHAIN)


def test_missing_module_is_skipped_not_fatal(tmp_path, monkeypatch):
    ensure_layout(tmp_path)
    # force one module to look uninstalled
    import factoryline.assembly as asm

    real_detect = asm.detect

    def fake_detect():
        mods = real_detect()
        for m in mods:
            if m.name == "hsf":
                m.installed = False
                m.cli_reachable = False
        return mods

    monkeypatch.setattr(asm, "detect", fake_detect)
    report = assemble(tmp_path, "feat", dry_run=True)
    hsf_stages = [s for s in report["stages"] if s["module"] == "hsf"]
    assert all(s["status"] == "skipped" for s in hsf_stages)


def test_attribution_validation_and_deterministic_tie():
    empty = Attribution("smoke", 0, 0, [])
    assert empty.rate == 0.0
    units = [
        UnitResult(
            "a", "smoke", False, "timeout after 1s", FailureClass.RUNTIME_TIMEOUT
        ),
        UnitResult("b", "smoke", False, "exit 1", FailureClass.RUNTIME_CRASH),
    ]
    attr = Attribution("smoke", 2, 0, units)
    assert attr.rate == 0.0
    assert attr.dominant_failure_class() is FailureClass.RUNTIME_CRASH
    assert attr.dominant_failure_class() is FailureClass.RUNTIME_CRASH


@pytest.mark.parametrize(
    "field,value",
    [
        ("n_checked", True),
        ("n_passed", 1.0),
        ("n_passed", True),
        ("stage", 42),
        ("units", None),
        ("units", {}),
        ("units", [{}]),
    ],
)
def test_attribution_rejects_malformed_metadata(field, value):
    payload = Attribution(
        "smoke", 1, 1, [UnitResult("boot", "smoke", True, "green")]
    ).to_dict()
    payload[field] = value
    with pytest.raises(ValueError):
        Attribution.from_dict(payload)


@pytest.mark.parametrize(
    "field,value",
    [
        ("passed", 1),
        ("passed", "false"),
        ("passed", None),
        ("unit", 42),
        ("stage", ""),
        ("evidence", None),
        ("failure_class", ""),
    ],
)
def test_attribution_rejects_malformed_unit_metadata(field, value):
    payload = Attribution(
        "smoke", 1, 1, [UnitResult("boot", "smoke", True, "green")]
    ).to_dict()
    payload["units"][0][field] = value
    with pytest.raises(ValueError):
        Attribution.from_dict(payload)


@pytest.mark.parametrize("raw", [{}, [], False])
def test_rollup_rejects_malformed_attribution(raw):
    with pytest.raises(ValueError):
        rollup_attributions(
            [{"module": "forgeline", "stage": "smoke", "attribution": raw}]
        )


def test_failed_unit_requires_class_and_evidence():
    import pytest

    with pytest.raises(ValueError):
        UnitResult("a", "smoke", False, "", None)


def test_receipt_without_attribution_is_backward_compatible(tmp_path):
    path = Receipt("hsf", "compile", "f", True).write(tmp_path)
    payload = json.loads(path.read_text())
    assert payload["attribution"] is None
    assert Receipt.from_dict(payload).ok is True


def test_rollup_recommends_earliest_failure_not_worst_rate():
    early = Attribution(
        "strict",
        10,
        9,
        [
            *[UnitResult(f"r{i}", "strict", True, "typed") for i in range(9)],
            UnitResult(
                "r9", "strict", False, "vague", FailureClass.AMBIGUOUS_REQUIREMENT
            ),
        ],
    ).to_dict()
    late = Attribution(
        "smoke",
        2,
        0,
        [
            UnitResult("a", "smoke", False, "exit 1", FailureClass.RUNTIME_CRASH),
            UnitResult("b", "smoke", False, "exit 1", FailureClass.RUNTIME_CRASH),
        ],
    ).to_dict()
    result = rollup_attributions(
        [
            {"module": "specline", "stage": "strict", "attribution": early},
            {"module": "forgeline", "stage": "smoke", "attribution": late},
        ]
    )
    assert result["earliest_failing_stage"] == "specline:strict"


def test_rollup_prioritizes_verify_tests_before_smoke_even_if_displayed_later():
    smoke = Attribution(
        "smoke",
        4,
        2,
        [
            UnitResult(
                "runtime",
                "smoke",
                False,
                "timeout after 300s",
                FailureClass.RUNTIME_TIMEOUT,
            ),
            UnitResult(
                "output", "smoke", False, "wrong output", FailureClass.WRONG_OUTPUT
            ),
            UnitResult("boot", "smoke", True, "started"),
            UnitResult("route", "smoke", True, "served"),
        ],
    ).to_dict()
    verify_tests = Attribution(
        "verify_tests",
        3,
        2,
        [
            UnitResult("real_behavior", "verify_tests", True, "failed on stub"),
            UnitResult("imports", "verify_tests", True, "exempt structural check"),
            UnitResult(
                "assert_true",
                "verify_tests",
                False,
                "check passed against generated empty SSAT scaffold",
                FailureClass.HOLLOW_TEST,
            ),
        ],
    ).to_dict()
    result = rollup_attributions(
        [
            {"module": "forgeline", "stage": "smoke", "attribution": smoke},
            {
                "module": "forgeline",
                "stage": "verify_tests",
                "attribution": verify_tests,
            },
        ]
    )
    assert result["earliest_failing_stage"] == "forgeline:verify_tests"
    assert result["recommended_edit_class"] == "structural"


def test_h0_boundary_rejects_learning_symbols(tmp_path):
    artifact = tmp_path / "artifact.py"
    artifact.write_text("def decide(x): return x\n")
    assert_no_attribution_in_artifact(artifact)
    artifact.write_text("attribution = {}\n")
    import pytest

    with pytest.raises(ValueError):
        assert_no_attribution_in_artifact(artifact)


def test_output_ingestion_and_receipt_rollup(tmp_path):
    attr = Attribution(
        "strict",
        1,
        0,
        [
            UnitResult(
                "R1", "strict", False, "vague", FailureClass.AMBIGUOUS_REQUIREMENT
            )
        ],
    ).to_dict()
    assert (
        _attribution_from_output("note\n" + json.dumps({"attribution": attr})) == attr
    )
    Receipt("specline", "strict", "f", False, attribution=attr).write(tmp_path)
    result = rollup_receipts(tmp_path, "f")
    assert result["earliest_failing_stage"] == "specline:strict"


def test_factory_refine_plateau_and_rejection_rates(tmp_path):
    from factoryline.attribution import refine

    state = {"rates": {"specline:strict": 0.5}, "tree": b"before"}
    result = refine(
        lambda: dict(state["rates"]),
        lambda rates: ("specline:strict", FailureClass.AMBIGUOUS_REQUIREMENT),
        lambda edit: state["tree"],
        lambda snapshot: state.__setitem__("tree", snapshot),
        tmp_path,
    )
    assert result == {"converged": False, "reason": "plateau", "iters": 2}
    entries = [
        json.loads(line)
        for line in (tmp_path / ".factory" / "rejection_ledger.jsonl")
        .read_text()
        .splitlines()
    ]
    assert entries[0]["before_rates"] == entries[0]["after_rates"]
    assert entries[0]["edit"]["edit_class"] == "structural"


def test_hollow_test_attribution_round_trips_and_selects_structural_edit():
    from factoryline.attribution import select_edit

    payload = Attribution(
        "forgeline:verify_tests",
        1,
        0,
        [
            UnitResult(
                "verify_tests:assert_true",
                "forgeline:verify_tests",
                False,
                "passed against an empty stub",
                FailureClass.HOLLOW_TEST,
            )
        ],
    ).to_dict()
    attr = Attribution.from_dict(payload)
    assert attr.dominant_failure_class() is FailureClass.HOLLOW_TEST
    assert (
        select_edit("forgeline:verify_tests", FailureClass.HOLLOW_TEST).edit_class
        == "structural"
    )


def test_hollow_validator_attribution_round_trips_and_selects_structural_edit():
    from factoryline.attribution import select_edit

    payload = Attribution(
        "validator_mutation",
        1,
        0,
        [
            UnitResult(
                "R4",
                "validator_mutation",
                False,
                "deletion mutant survived strict",
                FailureClass.HOLLOW_VALIDATOR,
            )
        ],
    ).to_dict()
    attr = Attribution.from_dict(payload)
    assert attr.dominant_failure_class() is FailureClass.HOLLOW_VALIDATOR
    assert (
        select_edit(
            "specline:verify-validators", FailureClass.HOLLOW_VALIDATOR
        ).edit_class
        == "structural"
    )


def test_rollup_prioritizes_verify_validators_before_spec_gate():
    hollow = Attribution(
        "validator_mutation",
        2,
        1,
        [
            UnitResult("R1", "validator_mutation", True, "mutant killed"),
            UnitResult(
                "R2",
                "validator_mutation",
                False,
                "mutant survived",
                FailureClass.HOLLOW_VALIDATOR,
            ),
        ],
    ).to_dict()
    smoke = Attribution(
        "smoke",
        1,
        0,
        [
            UnitResult(
                "runtime", "smoke", False, "timeout", FailureClass.RUNTIME_TIMEOUT
            ),
        ],
    ).to_dict()
    result = rollup_attributions(
        [
            {"module": "forgeline", "stage": "smoke", "attribution": smoke},
            {"module": "specline", "stage": "verify-validators", "attribution": hollow},
        ]
    )
    assert result["earliest_failing_stage"] == "specline:verify-validators"
    assert result["recommended_edit_class"] == "structural"


def test_build_metadata_never_lives_in_registry(tmp_path):
    registry = tmp_path / "registry"
    registry.mkdir()
    (registry / "artifact.py").write_text("def decide(): return True")
    assert_build_metadata_locations(tmp_path)
    (registry / "rejection_ledger.json").write_text("{}")
    import pytest

    with pytest.raises(ValueError):
        assert_build_metadata_locations(tmp_path)


def test_meter_identical_with_attribution_receipts(tmp_path):
    from factoryline.meter import summarize, MeterLog, StageTiming

    MeterLog(tmp_path).record(StageTiming("hsf", "compile", 10, 0, 0, 0, True))
    before = summarize(tmp_path)
    Receipt(
        "hsf",
        "compile",
        "f",
        True,
        attribution=Attribution(
            "compile", 1, 1, [UnitResult("compile", "compile", True, "green")]
        ).to_dict(),
    ).write(tmp_path)
    after = summarize(tmp_path)
    assert before["build_tokens"] == after["build_tokens"]
    assert before["build_model_calls"] == after["build_model_calls"]


def _write_proof_fixture(root: Path) -> dict:
    ensure_layout(root)
    artifact = root / "registry" / "f-output.py"
    artifact.write_text("def run():\n    return 'ok'\n")
    MeterLog(root).record(
        StageTiming("forgeline", "verify-tests", 12, 1, 100, 20, True)
    )
    Receipt(
        "forgeline",
        "verify-tests",
        "f",
        True,
        attribution=Attribution(
            "verify_tests",
            1,
            1,
            [UnitResult("behavior", "verify_tests", True, "failed on generated stub")],
        ).to_dict(),
    ).write(root)
    Receipt(
        "hsf",
        "compile",
        "f",
        True,
        outputs={"paths": ["registry/f-output.py"]},
        attribution=Attribution(
            "compile",
            1,
            1,
            [UnitResult("compile", "compile", True, "artifact built")],
        ).to_dict(),
    ).write(root)
    return build_trace(root, "f")


def test_proof_trace_hash_chain_verifies_receipts_and_artifacts(tmp_path):
    trace = _write_proof_fixture(tmp_path)
    trace_path = tmp_path / ".factory" / "traces" / "f.trace.json"
    result = verify_trace(trace_path, root=tmp_path)
    assert result["valid"] is True
    assert result["trace_sha256"] == trace["trace_sha256"]
    assert result["nodes_verified"] == 2


def test_factory_passport_emits_verified_mermaid_and_detects_tampering(tmp_path):
    trace = _write_proof_fixture(tmp_path)
    challenge = tmp_path / "specline.challenge.json"
    challenge.write_text(
        json.dumps(
            {
                "schema": CHALLENGE_SCHEMA,
                "brick": "specline",
                "feature": "f",
                "stage": "validator_mutation",
                "passed": True,
                "mutants_total": 3,
                "mutants_killed": 3,
            }
        )
    )
    passport = build_passport(
        tmp_path,
        "f",
        tmp_path / trace["trace_path"],
        [challenge],
    )
    assert passport["verified"] is True
    assert Path(passport["paths"]["mermaid"]).read_text().startswith("flowchart LR")
    assert verify_passport(Path(passport["paths"]["json"]))["valid"] is True
    challenge.write_text(challenge.read_text() + "\n")
    assert verify_passport(Path(passport["paths"]["json"]))["valid"] is False


def test_factory_passport_accepts_distinct_challenge_stages_from_one_brick(tmp_path):
    trace = _write_proof_fixture(tmp_path)
    receipts = []
    for stage in ("design_counterfactual", "design_tokens"):
        receipt = tmp_path / f"prestige-{stage}.json"
        receipt.write_text(
            json.dumps(
                {
                    "schema": CHALLENGE_SCHEMA,
                    "brick": "prestige",
                    "feature": "f",
                    "stage": stage,
                    "passed": True,
                    "mutants_total": 1,
                    "mutants_killed": 1,
                }
            )
        )
        receipts.append(receipt)
    passport = build_passport(tmp_path, "f", tmp_path / trace["trace_path"], receipts)
    assert passport["verified"] is True
    assert len(passport["challenges"]) == 2


def test_factoryline_challenge_kills_trace_integrity_mutants(tmp_path):
    from factoryline.proof import challenge_trace

    trace = _write_proof_fixture(tmp_path)
    payload = challenge_trace(tmp_path / trace["trace_path"], root=tmp_path)
    assert payload["passed"] is True
    assert payload["mutants_total"] == payload["mutants_killed"] == 3


def test_proof_trace_detects_receipt_tampering(tmp_path):
    trace = _write_proof_fixture(tmp_path)
    receipt_path = tmp_path / trace["nodes"][0]["receipt_path"]
    receipt_path.write_text(receipt_path.read_text() + "\n")
    result = verify_trace(
        tmp_path / ".factory" / "traces" / "f.trace.json", root=tmp_path
    )
    assert result["valid"] is False
    assert any("receipt hash mismatch" in error for error in result["errors"])


def test_proof_trace_detects_stage_order_tampering(tmp_path):
    _write_proof_fixture(tmp_path)
    trace_path = tmp_path / ".factory" / "traces" / "f.trace.json"
    payload = json.loads(trace_path.read_text())
    payload["nodes"][0]["order"] = 99
    trace_path.write_text(json.dumps(payload))
    result = verify_trace(trace_path, root=tmp_path)
    assert result["valid"] is False
    assert any("stage order mismatch" in error for error in result["errors"])


def test_replay_plan_starts_smoke_manifest_changes_at_verify_tests(tmp_path):
    trace = _write_proof_fixture(tmp_path)
    plan = replay_plan(trace, ["smoke/f.json"])
    commands = [item["command"] for item in plan["commands"]]
    assert commands[:2] == [
        "forge verify-tests f f.ssat.yaml",
        "forge smoke f",
    ]


def test_hsf_replay_reruns_only_the_declared_checks(tmp_path):
    trace = _write_proof_fixture(tmp_path)
    plan = replay_plan(
        trace,
        ["registry_store/f.py", "harness/harness.yaml", "harness/protected.lock.json"],
    )
    assert [item["command"] for item in plan["commands"]] == [
        "hsf compile specs/f.yaml",
        "hsf harness check --json --no-cache",
    ]
    assert plan["commands"][1]["reasons"] == ["harness policy or protection changed"]


def test_risk_diff_maps_ssat_changes_to_stub_identity_and_smoke():
    risk = risk_for_paths(["f.ssat.yaml"])
    stages = [f"{item['module']}:{item['stage']}" for item in risk["rerun_stages"]]
    assert "forgeline:verify-tests" in stages
    assert "forgeline:smoke" in stages


def test_risk_diff_maps_spec_changes_to_validator_mutation():
    risk = risk_for_paths(["specs/f.md"])
    stages = [f"{item['module']}:{item['stage']}" for item in risk["rerun_stages"]]
    assert stages[:2] == ["specline:strict", "specline:verify-validators"]


def test_proof_path_precedence_and_independent_reasons():
    paths = [
        r".\specs\x.ssat.yaml",
        "registry/x.md",
        "smoke/probe.txt",
        "registry_store/x",
        "slices/x",
        ".github/demo.yml",
        "readme.md",
        "f.ssat.yaml",
    ]
    report = risk_for_paths(iter(paths))
    assert [p["invalidates"][0]["stage"] for p in report["paths"]] == [
        "strict",
        "compile",
        "verify-tests",
        "compile",
        "smoke",
        "strict",
        "evidence",
        "architect",
    ]
    assert report["paths"][5]["path"] == ".github/demo.yml"
    stages = {(r["module"], r["stage"]): r["reasons"] for r in report["rerun_stages"]}
    assert stages["hsf", "compile"] == ["compiled artifact changed"]
    assert stages["forgeline", "smoke"] == [
        "implementation behavior changed",
        "runtime evidence may be stale",
        "runtime smoke evidence changed",
        "unknown change may affect behavior",
    ]
    assert risk_for_paths([]) == {"paths": [], "rerun_stages": []}


def test_proof_hashes_large_artifacts_without_whole_file_reads(tmp_path, monkeypatch):
    from factoryline import proof

    artifact = tmp_path / "evidence.bin"
    content = b"test" * 600_001
    artifact.write_bytes(content)
    Receipt("hsf", "compile", "f", True, outputs={"paths": [artifact.name]}).write(
        tmp_path
    )
    trace = build_trace(tmp_path, "f")
    path = tmp_path / trace["trace_path"]
    original_hash = proof._sha256
    hashed = []

    def reject_read(self):
        if self == artifact:
            raise AssertionError("artifact was loaded into memory")
        return original_read_bytes(self)

    def observe_hash(candidate):
        if candidate == artifact:
            hashed.append(candidate)
        return original_hash(candidate)

    original_read_bytes = type(artifact).read_bytes
    monkeypatch.setattr(type(artifact), "read_bytes", reject_read)
    monkeypatch.setattr(proof, "_sha256", observe_hash)
    assert verify_trace(path, root=tmp_path)["valid"]
    assert hashed == [artifact]
    artifact.write_bytes(content[:-1])
    assert not verify_trace(path, root=tmp_path)["valid"]


def test_public_evidence_is_human_readable_and_public_safe(tmp_path):
    trace = _write_proof_fixture(tmp_path)
    evidence = public_evidence(tmp_path, "f")
    rendered = public_evidence_text(evidence)
    assert evidence["verified"] is True
    assert trace["trace_sha256"] in rendered
    assert "PROOF-CARRYING PR EVIDENCE" in rendered
    assert "log_tail" not in rendered


def test_attestation_export_writes_in_toto_and_slsa_statements(tmp_path):
    trace = _write_proof_fixture(tmp_path)
    outputs = export_attestations(trace, out_dir=tmp_path / "attestations")
    in_toto = json.loads(Path(outputs["in_toto"]).read_text())
    slsa = json.loads(Path(outputs["slsa"]).read_text())
    assert in_toto["_type"] == "https://in-toto.io/Statement/v1"
    assert in_toto["predicate"]["trace_sha256"] == trace["trace_sha256"]
    assert slsa["predicateType"] == "https://slsa.dev/provenance/v1"


def test_cli_replay_execute_refuses_tampered_trace(tmp_path, capsys):
    from factoryline.cli import main

    _write_proof_fixture(tmp_path)
    trace_path = tmp_path / ".factory" / "traces" / "f.trace.json"
    payload = json.loads(trace_path.read_text())
    payload["chain_head"] = "bad"
    trace_path.write_text(json.dumps(payload))
    code = main(
        [
            "replay",
            str(trace_path),
            "--root",
            str(tmp_path),
            "--changed",
            "smoke/f.json",
            "--execute",
        ]
    )
    assert code == 1
    assert "trace verification failed" in capsys.readouterr().out


def test_cli_doctor_is_windows_console_safe(capsys):
    from factoryline.cli import main

    code = main(["doctor"])
    out = capsys.readouterr().out
    assert "factory adopt --verify-workers" in out
    assert code == int("Resolve incompatible bricks" in out)
    assert any(word in out for word in ("compatible", "incompatible", "missing"))


def test_cli_command_prefers_the_running_launcher_directory(tmp_path, monkeypatch):
    import factoryline.cli as cli

    launcher_dir = tmp_path / "launcher"
    interpreter_dir = tmp_path / "interpreter"
    launcher_dir.mkdir()
    interpreter_dir.mkdir()
    expected = launcher_dir / "forge.exe"
    expected.write_text("", encoding="utf-8")
    expected.chmod(0o700)
    (interpreter_dir / "forge.exe").write_text("", encoding="utf-8")
    monkeypatch.setattr(cli.sys, "argv", [str(launcher_dir / "factory.exe")])
    monkeypatch.setattr(cli.sys, "executable", str(interpreter_dir / "python.exe"))

    assert cli._cli_command("forge") == str(expected)


def test_cli_version_has_machine_readable_provenance(capsys):
    from factoryline.cli import main

    assert main(["version", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert {
        "package",
        "version",
        "build_hash",
        "install_origin",
        "runtime",
        "receipt_schema",
        "identity_complete",
    } <= payload.keys()
    assert payload["package"] == "factoryline-code-factory"
    assert payload["build_hash"]


def test_doctor_requires_live_even_when_all_companions_pass(
    tmp_path, capsys, monkeypatch
):
    import factoryline.cli as cli
    from factoryline import live_activity

    # Isolate the viewer probe from local database health.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_doctor_checks", lambda **_: ([], []))
    assert cli.main(["doctor", "--strict", "--json"]) == 0
    ready = json.loads(capsys.readouterr().out)
    assert ready["live"]["ok"]
    assert ready["live"]["viewer_sha256"] == live_activity.viewer_fingerprint()

    def broken(*args):
        raise FileNotFoundError("private/template/path")

    monkeypatch.setattr(live_activity, "viewer_template", broken)
    for strict in (True, False):
        flags = ["--strict"] if strict else []
        assert cli.main(["doctor", *flags, "--json"]) == int(strict)
        raw = capsys.readouterr().out
        assert "private/template/path" not in raw
        report = json.loads(raw)
        assert not report["ok"] and not report["installation_ok"]
        assert report["workflow_ok"] and report["provenance_ok"]
        assert report["live"]["state"] == "INVALID_ASSETS"
        assert cli.main(["doctor", *flags]) == int(strict)
        text = capsys.readouterr().out
        assert report["live"]["remediation"] in text and "Live" in text
        assert "private/template/path" not in text and "satisfy" not in text


def test_doctor_separates_installation_from_workflow_status(capsys, monkeypatch):
    import factoryline.cli as cli

    monkeypatch.setattr(
        cli,
        "_workflow_canary",
        lambda module: {
            "ok": module.name != "forgeline",
            "provenance_ok": True,
            "reason": "mjs feature canary failed",
        },
    )
    assert cli.main(["doctor", "--strict", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert (
        "installation_ok" in payload
        and "workflow_ok" in payload
        and "provenance_ok" in payload
    )
    forge = next(item for item in payload["modules"] if item["module"] == "forgeline")
    assert forge["workflow"]["ok"] is False


def test_doctor_strict_rejects_incomplete_provenance_without_masking_workflow(
    capsys, monkeypatch
):
    import factoryline.cli as cli

    monkeypatch.setattr(
        cli,
        "_workflow_canary",
        lambda module: {
            "ok": True,
            "provenance_ok": False,
            "provenance": {"source_commit": None},
        },
    )
    assert cli.main(["doctor", "--strict", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["workflow_ok"] is True
    assert payload["provenance_ok"] is False
    assert payload["ok"] is False


def test_cli_no_args_returns_agent_home_with_definitive_empty_states(
    tmp_path, capsys, monkeypatch
):
    from factoryline.cli import main

    monkeypatch.chdir(tmp_path)
    assert main([]) == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[0] == f"Code Factory: {tmp_path.name}"
    assert "next     : See whether one of your tests catches a real break" in lines
    assert any("factory first-proof --mine --root" in line for line in lines)
    assert "proof    : 0 receipts" not in out and "0 of 4 installed" not in out
    assert any(line.startswith("run      : factory ") for line in lines)
    # Plain words for agents: no internal paths, raw state names or star request.
    assert "bin:" not in out and "NOT_REQUESTED" not in out and "star" not in out
    assert not (tmp_path / ".factory").exists()


def test_policy_writes_hollow_gate_defaults(tmp_path):
    from factoryline.proof import write_policy

    path = write_policy(tmp_path)
    payload = json.loads(path.read_text())
    assert payload["quality"]["require_hollow_tests"] is True
    assert payload["quality"]["require_hollow_validators"] is True
    assert payload["risk"]["default"] == "supervised"


def test_optimize_pr_adds_design_and_release_stages(tmp_path):
    from factoryline.proof import optimize_pr

    plan = optimize_pr(
        tmp_path, changed=["app/page.tsx", "pyproject.toml"], feature="f"
    )
    assert "prestige:audit" in plan["recommended_stages"]
    assert "factoryline:release-readiness" in plan["recommended_stages"]
    assert plan["loop"]["max_iterations"] == 5
    assert "must not merge" in plan["loop"]["authority"]


def test_pr_pack_writes_reviewer_markdown(tmp_path):
    from factoryline.proof import pr_pack

    _write_proof_fixture(tmp_path)
    packet = pr_pack(tmp_path, "f")
    text = Path(packet["packet_path"]).read_text()
    assert packet["evidence"]["verified"] is True
    assert "PR Evidence: f" in text
    assert "Deterministic gates run before AI review loops." in text


def test_app_builder_scaffolds_full_stack_repo(tmp_path):
    from factoryline.app_builder import app_from_prompt

    result = app_from_prompt(
        "Build a clinical prior auth portal with patient status and audit logs.",
        out_dir=tmp_path / "prior-auth",
        purpose="auto",
    )
    files = set(result["files"])
    assert "app_blueprint.json" in files
    assert "frontend/app/page.tsx" in files
    assert "frontend/app/layout.tsx" in files
    assert "frontend/next.config.ts" in files
    assert "frontend/tsconfig.json" in files
    assert "backend/main.py" in files
    assert "db/schema.sql" in files
    assert "smoke/clinical-prior-auth-portal-patient.json" in files
    assert "clinical-prior-auth-portal-patient.ssat.yaml" in files
    assert "coverage/requirements.json" in files
    assert ".forge/clinical-prior-auth-portal-patient/state.json" in files
    blueprint = json.loads((tmp_path / "prior-auth" / "app_blueprint.json").read_text())
    assert blueprint["app"]["purpose"] == "healthcare"
    assert "hollow_tests" in blueprint["app"]["required_gates"]
    smoke = json.loads(
        (
            tmp_path
            / "prior-auth"
            / "smoke"
            / "clinical-prior-auth-portal-patient.json"
        ).read_text()
    )
    assert smoke["checks"][0]["must_fail_on_stub"] is True
    assert smoke["checks"][0]["covers"] == ["RUNTIME_HEALTH"]
    state = json.loads(
        (
            tmp_path
            / "prior-auth"
            / ".forge"
            / "clinical-prior-auth-portal-patient"
            / "state.json"
        ).read_text()
    )
    assert state["state"] == "blocked"
    package = json.loads(
        (tmp_path / "prior-auth" / "frontend" / "package.json").read_text()
    )
    assert package["dependencies"]["next"] == "16.2.10"
    assert package["scripts"]["typecheck"] == "tsc --noEmit"
    assert package["overrides"]["postcss"] == "8.5.19"
    output_map = tmp_path / "prior-auth" / "docs" / "CODE_FACTORY_OUTPUT_MAP.md"
    assert result["output_map"] == str(output_map)
    assert result["output_map_sha256"] == sha256(output_map.read_bytes()).hexdigest()
    assert "APP_OUTPUT_MAP_WRITTEN" in result["markers"]
    mapped = {
        line[3:-1]
        for line in output_map.read_text(encoding="utf-8").splitlines()
        if line.startswith("- `") and line.endswith("`")
    }
    assert mapped == set(result["files"])


def test_app_builder_direct_and_prd_paths_preserve_blueprint_and_output_map(tmp_path):
    from factoryline.app_builder import app_from_prd, build_blueprint, scaffold_app

    prd = tmp_path / "PRD.md"
    prd.write_text("# Expense Desk\n\nTrack invoice approval and payment risk.\n")
    blueprint = build_blueprint(prd.read_text(), source=str(prd), name="expense-desk")
    assert blueprint.purpose == "fintech"
    direct = scaffold_app(
        blueprint, out_dir=tmp_path / "direct", prd_text=prd.read_text()
    )
    from_prd = app_from_prd(prd, out_dir=tmp_path / "from-prd", name="expense-desk")
    assert set(direct["files"]) == set(from_prd["files"])
    assert Path(direct["output_map"]).is_file()
    assert Path(from_prd["output_map"]).is_file()


def test_app_builder_requirement_coverage_blocks_uncovered_product_reqs(tmp_path):
    from factoryline.app_builder import app_from_prompt
    from factoryline.attribution import requirement_coverage

    app_from_prompt(
        "Build a clinical prior auth portal with patient status and audit logs.",
        out_dir=tmp_path / "prior-auth",
        purpose="auto",
    )
    result = requirement_coverage(tmp_path / "prior-auth")
    assert result["ok"] is False
    assert "RUNTIME_HEALTH" in result["covered"]
    assert "WORKFLOW_SUBMIT_REQUEST" in result["uncovered"]
    assert result["attribution"]["dominant_failure_class"] == "hollow_coverage"


def test_app_builder_stacks_generate_truthful_frontend_and_database(tmp_path):
    from factoryline.app_builder import app_from_prompt

    react_pg = tmp_path / "react-pg"
    app_from_prompt(
        "Build an expense app.", out_dir=react_pg, stack="react-fastapi-postgres"
    )
    assert (react_pg / "frontend" / "src" / "App.tsx").exists()
    assert (react_pg / "frontend" / "src" / "globals.css").exists()
    assert (react_pg / "frontend" / "vite.config.ts").exists()
    assert not (react_pg / "frontend" / "app").exists()
    assert "bigserial" in (react_pg / "db" / "schema.sql").read_text()

    react_sqlite = tmp_path / "react-sqlite"
    app_from_prompt(
        "Build an expense app.", out_dir=react_sqlite, stack="react-fastapi-sqlite"
    )
    assert (react_sqlite / "frontend" / "src" / "App.tsx").exists()
    schema = (react_sqlite / "db" / "schema.sql").read_text()
    assert "autoincrement" in schema and "jsonb" not in schema


def test_cli_app_from_prompt_outputs_json(tmp_path, capsys):
    from factoryline.cli import main

    code = main(
        [
            "app",
            "from-prompt",
            "Build a developer API dashboard with GitHub receipts.",
            "--out",
            str(tmp_path / "api-dash"),
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["app"] == "developer-api-dashboard-github-receipts"
    assert (tmp_path / "api-dash" / "docs" / "WORKFLOW.md").exists()
    assert (
        tmp_path / "api-dash" / "developer-api-dashboard-github-receipts.ssat.yaml"
    ).exists()


def test_cli_target_create_and_studio_check_are_machine_readable(tmp_path, capsys):
    from factoryline.cli import main

    output = tmp_path / "receipt-worker"
    code = main(
        [
            "create",
            "Build a deterministic receipt worker.",
            "--target",
            "worker",
            "--out",
            str(output),
            "--name",
            "receipt-worker",
            "--deployment-profile",
            "container-host",
            "--json",
        ]
    )
    assert code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["target_kind"] == "worker"
    assert result["status"] == "compiled_blocked"
    assert result["deployment"]["selected_profile_id"] == "container-host"
    assert result["deployment"]["external_effects_authorized"] is False

    code = main(["studio", "--root", str(tmp_path), "--check", "--json"])
    assert code == 0
    status = json.loads(capsys.readouterr().out)
    assert status["marker"] == "STUDIO_STATUS_EXACT"
    assert status["listener"]["host"] == "127.0.0.1"

    code = main(["targets", "--json"])
    assert code == 0
    inventory = json.loads(capsys.readouterr().out)
    assert inventory["schema"] == "factory.targets.v1"
    assert sorted(inventory["targets"]) == [
        "agent-ui",
        "api",
        "cli",
        "mcp",
        "mobile",
        "web",
        "worker",
    ]
    assert (
        inventory["targets"]["mobile"]["deployment_profiles"][0]["id"] == "expo-preview"
    )

    code = main(["targets"])
    assert code == 0
    human_inventory = capsys.readouterr().out
    assert "worker: Headless worker" in human_inventory
    assert "container-host" in human_inventory
    assert "eas-store" in human_inventory


def test_cli_target_create_rejects_zero_or_two_sources(tmp_path, capsys):
    from factoryline.cli import main

    code = main(["create", "--target", "worker", "--out", str(tmp_path / "missing")])
    assert code == 2
    missing = json.loads(capsys.readouterr().err)
    assert missing["code"] == "SOURCE_EXACTLY_ONE"
    assert missing["marker"] == "COMPILE_FAILED"

    prd = tmp_path / "PRD.md"
    prd.write_text("# Worker\n", encoding="utf-8")
    code = main(
        [
            "create",
            "Build a worker.",
            "--prd",
            str(prd),
            "--target",
            "worker",
            "--out",
            str(tmp_path / "two"),
        ]
    )
    assert code == 2
    two = json.loads(capsys.readouterr().err)
    assert two["code"] == "SOURCE_EXACTLY_ONE"


def test_cli_coverage_outputs_json_and_fails_closed(tmp_path, capsys):
    from factoryline.app_builder import app_from_prompt
    from factoryline.cli import main

    app_from_prompt(
        "Build an expense app with approval rules.", out_dir=tmp_path / "expense"
    )
    code = main(["coverage", "--root", str(tmp_path / "expense"), "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["attribution"]["dominant_failure_class"] == "hollow_coverage"


def test_shared_digest_helpers_match_their_folded_definitions(tmp_path):
    import ast
    import hashlib

    import factoryline as fl

    value = {"b": [1, "é"], "a": None}
    strict = fl.canonical_json_bytes(value)
    assert fl.sha256_hex(b"x") == hashlib.sha256(b"x").hexdigest()
    assert fl.canonical_sha(value) == hashlib.sha256(strict).hexdigest()
    assert fl.canonical_or_bytes_sha(value) == fl.canonical_sha(value)
    assert fl.canonical_or_bytes_sha(b"raw") == fl.sha256_hex(b"raw")
    assert fl.compat_sha(float("nan")) == fl.sha256_hex(b"NaN")
    assert fl.ascii_compat_sha("é") == fl.sha256_hex(b'"\\u00e9"')
    with pytest.raises(ValueError):
        fl.canonical_sha(float("nan"))
    target = tmp_path / "note.txt"
    target.write_text("old", encoding="utf-8")
    assert fl.atomic_text(target, "new") == fl.sha256_hex(b"new")
    assert target.read_text(encoding="utf-8") == "new"
    assert not target.with_name(".note.txt.tmp").exists()
    assert (
        fl.file_sha256(str(target)) == fl.file_sha256(target) == fl.sha256_hex(b"new")
    )
    assert fl.is_sha256_hex(fl.sha256_hex(b""))
    assert not fl.is_sha256_hex("A" * 64) and not fl.is_sha256_hex(b"0" * 64)
    node = ast.parse("x = 1").body[0]
    assert fl.node_span(node) == [1, 0, 1, 5]
    assert fl.node_span(object()) == [None, None, None, None]


def test_shared_clock_helpers_are_utc():
    import factoryline as fl

    assert fl.utc_now().utcoffset().total_seconds() == 0
    assert fl.utc_iso().endswith("+00:00")
    stamp = fl.utc_stamp()
    assert stamp.endswith("Z") and "." not in stamp and len(stamp) == 20


def test_tree_index_is_cached_until_scope_rebinding():
    import ast

    import factoryline as fl
    from factoryline.import_context import bind_security_call_scopes

    tree = ast.parse("def f(a):\n    return g(a)\n")
    nodes, parents = fl.tree_index(tree)
    assert fl.tree_index(tree) is fl.tree_index(tree)
    call = tree.body[0].body[0].value
    assert parents[id(call)] is tree.body[0].body[0] and tree in nodes
    tree.body.append(ast.parse("h()").body[0])
    bind_security_call_scopes(tree)
    assert len(fl.tree_index(tree)[0]) > len(nodes)


@pytest.mark.parametrize(
    ("segment", "reserved"),
    [
        ("con", True),
        ("Nul.txt", True),
        ("LPT9.log", True),
        ("com\xb9", True),
        ("CONOUT$", True),
        ("console", False),
        ("com0", False),
        ("file.py", False),
    ],
)
def test_windows_reserved_segment_matches_pathlib(segment, reserved):
    import warnings
    from pathlib import PureWindowsPath

    from factoryline import windows_reserved_segment

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        assert PureWindowsPath(segment).is_reserved() is reserved
    assert windows_reserved_segment(segment) is reserved


@pytest.mark.parametrize(
    ("base", "text", "message_attr", "parent"),
    [
        ("CodedError", "why", False, ValueError),
        ("CodedMessageError", "why", True, ValueError),
        ("PrefixedCodedError", "E_X: why", True, ValueError),
        ("CodedRuntimeError", "why", True, RuntimeError),
        ("PrefixedCodedRuntimeError", "E_X: why", True, RuntimeError),
    ],
)
def test_coded_error_bases_keep_folded_exception_contracts(
    base, text, message_attr, parent
):
    import factoryline as fl

    error = getattr(fl, base)("E_X", "why")
    assert isinstance(error, parent) and str(error) == text and error.code == "E_X"
    assert (getattr(error, "message", None) == "why") is message_attr


def test_companion_minimums_have_one_source():
    import re
    import shlex

    import yaml

    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib

    from factoryline.protocol import MINIMUM_VERSIONS, version_tuple

    root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]
    packages = {
        meta["pip"]: name for name, meta in MODULES.items() if name in MINIMUM_VERSIONS
    }
    pins = {}
    for requirement in project["optional-dependencies"]["factory"]:
        package, version = re.split(r"[=><~!]=", requirement, maxsplit=1)
        pins[packages[package.strip()]] = version.strip()
    assert set(pins) == set(MINIMUM_VERSIONS)
    assert all(
        version_tuple(pins[name]) >= version_tuple(minimum)
        for name, minimum in MINIMUM_VERSIONS.items()
    )
    topology = json.loads((root / "factory.topology.json").read_text(encoding="utf-8"))
    assert {
        brick["id"]: brick["minimum"] for brick in topology["bricks"]
    } == MINIMUM_VERSIONS

    workflow = yaml.safe_load(
        (root / ".github/workflows/factory-proof.yml").read_bytes()
    )
    commands = [
        step.get("run", "")
        for job in workflow["jobs"].values()
        for step in job.get("steps", [])
    ]
    installs = [cmd for cmd in commands if "factoryline-code-factory>=" in cmd]
    assert len(installs) == 1
    args = shlex.split(installs[0])
    for package, name in packages.items():
        assert [arg for arg in args if arg.startswith(package + ">=")] == [
            f"{package}>={MINIMUM_VERSIONS[name]}"
        ]


def test_published_vocabulary_covers_factoryline():
    from importlib import resources

    from factoryline.attribution import FailureClass

    vocabulary = json.loads(
        resources.files("factoryline")
        .joinpath("data/protocol.json")
        .read_text(encoding="utf-8")
    )
    assert {item.value for item in FailureClass} <= set(vocabulary["failure_classes"])
    assert vocabulary["failure_classes"] == sorted(set(vocabulary["failure_classes"]))
    assert (
        "version" in vocabulary["provenance_fields"]
        and "factory.provenance.v1" in vocabulary["provenance_schemas"]
    )


def test_doctor_install_hints_are_shell_safe(monkeypatch):
    from types import SimpleNamespace

    import factoryline.protocol as protocol
    from factoryline.cli import doctor_install_hints

    monkeypatch.setattr(protocol, "package_version", lambda package: "9.9.9")
    hints = doctor_install_hints(
        [SimpleNamespace(package="code-factory-4-design", minimum="0.7.4")]
    )
    assert (
        hints[0] == 'python -m pip install "factoryline-code-factory[factory]==9.9.9"'
    )
    assert hints[1] == 'python -m pip install --upgrade "code-factory-4-design>=0.7.4"'
    assert all(hint.count('"') == 2 for hint in hints)


def test_cli_command_prefers_the_venv_bin_over_the_resolved_interpreter(
    tmp_path, monkeypatch
):
    from factoryline import cli_foundations

    real = tmp_path / "base" / "bin"
    venv = tmp_path / "venv" / "bin"
    real.mkdir(parents=True)
    venv.mkdir(parents=True)
    (real / "python3").write_text("", encoding="utf-8")
    (venv / "python3").symlink_to(real / "python3")
    (venv / "forge").write_text("", encoding="utf-8")
    (venv / "forge").chmod(0o700)
    (real / "forge").write_text("", encoding="utf-8")
    monkeypatch.setattr(cli_foundations.sys, "executable", str(venv / "python3"))
    monkeypatch.setattr(
        cli_foundations.sys, "argv", [str(tmp_path / "elsewhere" / "python")]
    )
    assert cli_foundations.cli_command("forge") == str(venv / "forge")


def test_doctor_and_assembly_discover_companion_binary_with_trimmed_path(
    tmp_path, monkeypatch
):
    import os
    import sys
    from factoryline import assembly, cli_foundations, protocol

    scripts = tmp_path / "scripts"
    scripts.mkdir()
    companion = scripts / ("forge.exe" if os.name == "nt" else "forge")
    companion.touch()
    companion.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(sys, "argv", [str(tmp_path / "factory")])
    monkeypatch.setattr(sys, "executable", str(scripts / "python"))
    monkeypatch.setattr(protocol, "package_version", lambda _: "99.0")
    assert cli_foundations.cli_command("forge") == str(companion)
    assert protocol.companion_binary("forge") == str(companion)
    assert protocol.compatibility("forgeline", MODULES["forgeline"]).ok
    monkeypatch.setattr(assembly, "package_version", lambda _: "99.0")
    status = next(m for m in assembly.detect() if m.name == "forgeline")
    assert status.installed and status.cli_reachable
    observed = []
    monkeypatch.setattr(
        assembly, "run_cli", lambda command, *_a, **_k: observed.append(command)
    )
    assembly._run_cli("forge", ["--help"], tmp_path)
    assert observed == [str(companion)]
    companion.unlink()
    assert protocol.companion_binary("forge") is None
    check = protocol.compatibility("forgeline", MODULES["forgeline"])
    assert (
        check.installed
        and not check.cli_reachable
        and check.version == "99.0"
        and not check.ok
    )


@pytest.mark.parametrize("name", list(MODULES))
def test_doctor_missing_entrypoint_reports_targeted_remediation(monkeypatch, name):
    from factoryline import cli, protocol
    from factoryline.assembly import detect
    from importlib import metadata

    monkeypatch.setattr(metadata, "version", lambda _: "99.0")
    monkeypatch.setattr(protocol, "cached_which", lambda _: None)
    monkeypatch.setattr(protocol, "cli_command", lambda name: name)
    status = next(m for m in detect() if m.name == name)
    assert status.installed and not status.cli_reachable
    check, workflow = cli._doctor_module_check(status)
    assert (
        check.installed
        and not check.cli_reachable
        and not check.ok
        and not workflow["ok"]
    )
    assert cli._doctor_module_mark(None, check, workflow) == "unreachable"
    assert workflow["reason"] == "package installed but CLI entry point unavailable"
    assert any("entry point" in hint for hint in cli.doctor_install_hints([check]))
    assert all("pip install" not in hint for hint in cli.doctor_install_hints([check]))
    assert cli.doctor_fixes([check], {"ok": True}) == cli.doctor_install_hints([check])


def test_doctor_flags_a_binary_reporting_a_different_build(monkeypatch):
    from types import SimpleNamespace

    import factoryline.protocol as protocol
    from factoryline import cli

    monkeypatch.setattr(
        cli,
        "_run_cli_bounded",
        lambda *_a, **_k: {"ok": True, "stdout": b"", "stderr": b""},
    )
    monkeypatch.setattr(
        cli,
        "_workflow_canary",
        lambda _m: {"ok": True, "provenance": {"version": "0.10.8+local.x"}},
    )
    monkeypatch.setattr(protocol, "package_version", lambda _p: "0.10.8")
    monkeypatch.setattr(
        cli, "_doctor_binary", lambda cli_name: f"/usr/local/bin/{cli_name}"
    )
    check, workflow = cli._doctor_module_check(
        SimpleNamespace(name="forgeline", cli="forge", installed=True)
    )
    assert (
        workflow["version_mismatch"] is True
        and workflow["binary"] == "/usr/local/bin/forge"
    )
    monkeypatch.setattr(protocol, "package_version", lambda _p: "0.10.8+local.x")
    assert (
        cli._doctor_module_check(
            SimpleNamespace(name="forgeline", cli="forge", installed=True)
        )[1]["version_mismatch"]
        is False
    )


@pytest.mark.parametrize(
    "argv",
    [
        ["revenue", "appforge-status", "--root", ".", "--json"],
        ["appforge", "next", "--root", "."],
        ["revenue", "submission-assurance", "--contract", "c", "--saas-proof", "s"],
        ["saas", "--help"],
        ["release", "--help"],
        ["pack", "--help"],
        ["verifier", "--help"],
        ["ops", "--help"],
        ["revenue", "--help"],
        ["appforge", "init", "--help"],
    ],
)
def test_group_fast_parser_matches_the_full_parser(argv, capsys):
    from factoryline.cli import FAST_GROUP_MODULES, _build_parser, group_parser

    def parse(parser):
        try:
            return vars(parser.parse_args(argv)), capsys.readouterr().out
        except SystemExit as exit_:
            return exit_.code, capsys.readouterr().out

    assert argv[0] in FAST_GROUP_MODULES
    assert parse(group_parser(argv[0])) == parse(_build_parser())


def test_provenance_is_cached_across_processes_until_a_source_file_changes(
    tmp_path, monkeypatch
):
    import factoryline.ops_telemetry as telemetry
    from factoryline import protocol

    monkeypatch.setenv("FACTORYLINE_CACHE_DIR", str(tmp_path))
    calls = []
    real = protocol.provenance
    monkeypatch.setattr(protocol, "provenance", lambda: calls.append(1) or real())
    telemetry._cached_provenance.cache_clear()
    first = telemetry._cached_provenance()
    telemetry._cached_provenance.cache_clear()
    assert telemetry._cached_provenance() == first and len(calls) == 1
    assert len(list(tmp_path.glob("provenance-*.json"))) == 1
    package = Path(telemetry.__file__).resolve().parent
    key = telemetry.provenance_cache_key(package)
    monkeypatch.setattr(telemetry, "provenance_cache_key", lambda _p: key + "-changed")
    telemetry._cached_provenance.cache_clear()
    telemetry._cached_provenance()
    assert len(calls) == 2
    telemetry._cached_provenance.cache_clear()


def test_provenance_cache_keeps_other_installs_and_prunes_the_oldest(
    tmp_path, monkeypatch
):
    import os

    import factoryline.ops_telemetry as telemetry

    monkeypatch.setattr(telemetry, "_PROVENANCE_CACHE_ENTRIES", 3)
    for age in range(4):
        entry = tmp_path / f"provenance-install{age}.json"
        entry.write_text("{}")
        os.utime(entry, ns=(age * 10**9, age * 10**9))
    current = tmp_path / "provenance-current.json"
    telemetry._write_provenance_cache(current, {"schema": "factoryline.provenance.v1"})
    assert sorted(path.name for path in tmp_path.glob("provenance-*.json")) == [
        "provenance-current.json",
        "provenance-install2.json",
        "provenance-install3.json",
    ]


def test_provenance_cache_directory_preserves_override_precedence(
    tmp_path, monkeypatch
):
    from factoryline.ops_telemetry import _provenance_cache_dir

    monkeypatch.setenv("FACTORYLINE_CACHE_DIR", str(tmp_path / "explicit"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert _provenance_cache_dir() == tmp_path / "explicit"
    monkeypatch.delenv("FACTORYLINE_CACHE_DIR")
    assert _provenance_cache_dir() == tmp_path / "xdg" / "factoryline"
    monkeypatch.delenv("XDG_CACHE_HOME")
    assert _provenance_cache_dir() == Path.home() / ".cache" / "factoryline"


def test_provenance_cache_denial_attempts_once_and_keeps_lifecycle_receipt(
    tmp_path, monkeypatch
):
    import os
    import time

    import factoryline.ops_telemetry as telemetry
    from factoryline import protocol

    cache = tmp_path / "cache"
    monkeypatch.setenv("FACTORYLINE_CACHE_DIR", str(cache))
    identity = {
        "schema": "factoryline.provenance.v1",
        "build_hash": "verified-build",
        "source_commit": "verified-source",
        "install_origin": "site-packages",
        "identity_complete": True,
    }
    monkeypatch.setattr(protocol, "provenance", lambda: identity)
    real_open, attempts = os.open, []

    def denied(path, *args, **kwargs):
        if Path(path).name.startswith(".provenance-"):
            attempts.append(path)
            assert len(attempts) == 1, "PermissionError must not retry"
            raise PermissionError("sandbox denied cache write")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", denied)
    telemetry._cached_provenance.cache_clear()
    try:
        receipt = telemetry.record_lifecycle(
            tmp_path,
            ["check"],
            started_monotonic=time.monotonic(),
            exit_code=0,
            status="completed",
        )
        assert telemetry._cached_provenance() == identity
        observed = json.loads(receipt.read_text())["provenance"]
        assert all(
            observed[key] == identity[key] for key in identity if key != "schema"
        )
        assert len(attempts) == 1
        assert list(cache.iterdir()) == []
    finally:
        telemetry._cached_provenance.cache_clear()


def test_provenance_cache_concurrent_writers_publish_complete_json(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    import factoryline.ops_telemetry as telemetry

    target = tmp_path / "provenance-current.json"
    values = [dict(schema="factoryline.provenance.v1", writer=i) for i in range(4)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(
            pool.map(
                lambda value: telemetry._write_provenance_cache(target, value), values
            )
        )
    assert json.loads(target.read_text()) in values
    assert list(tmp_path.iterdir()) == [target]


def test_bare_factory_parses_without_building_every_command_parser(monkeypatch):
    from factoryline import cli

    monkeypatch.setattr(cli, "_build_parser", lambda **_: pytest.fail("full parser"))
    assert cli._parse_command([])[1].cmd is None


def test_help_writes_no_lifecycle_receipt_but_a_bad_flag_still_does(
    tmp_path, monkeypatch
):
    from factoryline import cli
    from factoryline.ops_telemetry import LIFECYCLE_DIR

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FACTORYLINE_CACHE_DIR", str(tmp_path / "cache"))
    with pytest.raises(SystemExit) as helped:
        cli.main(["scan", "--help"])
    assert helped.value.code == 0 and not (tmp_path / LIFECYCLE_DIR).exists()
    with pytest.raises(SystemExit) as refused:
        cli.main(["scan", "--no-such-flag"])
    assert refused.value.code == 2
    assert len(list((tmp_path / LIFECYCLE_DIR).glob("*.json"))) == 1


def test_provenance_key_walks_once_and_matches_the_per_file_stat_key(tmp_path):
    import hashlib

    import factoryline.ops_telemetry as telemetry

    package = tmp_path / "pkg"
    (package / "sub" / "deeper").mkdir(parents=True)
    (package / "Zeta.py").write_text("z = 1\n")
    (package / "alpha.py").write_text("a = 1\n")
    (package / "sub" / "mid.py").write_text("m = 1\n")
    (package / "sub" / "deeper" / "leaf.py").write_text("x = 1\n")
    (package / "sub" / "notes.txt").write_text("ignored\n")

    def reference(directory):
        rows = [telemetry.__version__, str(directory)]
        for path in sorted(directory.rglob("*.py")):
            info = path.stat()
            relative = path.relative_to(directory).as_posix()
            rows.append(f"{relative}:{info.st_size}:{info.st_mtime_ns}")
        for name in ("HEAD", "index"):
            rows.append(f"{name}:-")
        return hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()

    calls = []
    real_rglob = Path.rglob
    try:
        Path.rglob = lambda self, *a: calls.append(a) or real_rglob(self, *a)
        key = telemetry.provenance_cache_key(package)
    finally:
        Path.rglob = real_rglob
    assert calls == [] and key == reference(package)
    (package / "sub" / "deeper" / "leaf.py").write_text("x = 22\n")
    changed = telemetry.provenance_cache_key(package)
    assert changed != key and changed == reference(package)
    (package / "sub" / "notes.txt").write_text("still ignored, longer\n")
    assert telemetry.provenance_cache_key(package) == changed


_STUB_SCANNER = """
import os, subprocess, sys, time

def add_scan_parser(sub):
    scan = sub.add_parser("scan")
    scan.add_argument("--root")
    scan.add_argument("--json", action="store_true")
    scan.add_argument("--staged", action="store_true")

def _run_scan(args):
    if MODE == "hang":
        beat = os.path.join(args.root, "beat.txt")
        if not os.path.exists(beat):
            subprocess.Popen([sys.executable, "-c",
                "import time\\nwhile True:\\n open(%r, 'a').write('.')\\n time.sleep(0.05)" % beat])
            while not os.path.exists(beat) or not os.path.getsize(beat):
                time.sleep(0.02)
            print("ready")
            return 0
        time.sleep(60)
    print(MODE)
    return 0
"""


def _stub_scanner_package(tmp_path, mode):
    package = tmp_path / "pkg"
    (package / "factoryline").mkdir(parents=True, exist_ok=True)
    # Exercise the real isolated worker protocol. Only the scanner itself is a stub.
    source = Path(__file__).resolve().parents[1] / "factoryline"
    for name in (
        "__init__.py",
        "assembly_process.py",
        "first_lap.py",
        "proof_delta_telemetry.py",
    ):
        (package / "factoryline" / name).write_bytes((source / name).read_bytes())
    module = package / "factoryline" / "cli_first_lap.py"
    module.write_text(f"MODE = {mode!r}\n" + _STUB_SCANNER)
    return package, module


def test_workspace_collection_policy_is_confined_to_disposable_offline_scans(tmp_path):
    import gc
    import time
    from factoryline.assembly_process import _spawn_check_child

    def capture(_executable, args, _package, **kwargs):
        assert args[:2] == ["-I", "-c"]
        return args[2]

    before = gc.get_threshold()
    for flags in (
        ("--static-only",),
        ("--staged",),
        ("--staged", "--commit-range", "base", "head"),
        ("--deep",),
    ):
        launch = _spawn_check_child(
            tmp_path, time.monotonic() + 30, "scan", flags, tmp_path, capture
        )
        assert ("gc.set_threshold" in launch) == (flags != ("--deep",))
        assert "gc.disable" not in launch
    proof = _spawn_check_child(
        tmp_path, time.monotonic() + 30, "first-proof", ("--staged",), tmp_path, capture
    )
    assert "gc.set_threshold" not in proof
    assert gc.get_threshold() == before


@pytest.mark.parametrize(
    ("host", "flags", "inherit"),
    (
        ("nt", ("--static-only",), True),
        ("posix", ("--static-only",), False),
        ("nt", ("--static-only", "--check-deps"), False),
        ("nt", ("--deep",), False),
        ("nt", ("--staged",), False),
        ("nt", ("--staged", "--commit-range", "base", "head"), False),
    ),
)
def test_check_worker_inherits_only_offline_windows_deadline(
    tmp_path, monkeypatch, host, flags, inherit
):
    import sys
    from types import SimpleNamespace

    from factoryline import assembly_process as process, cli_first_lap as lap
    from factoryline import repo_coordination, worker_budget as budget
    from factoryline.runtime_audit_stateful import _skip_scan_startup

    # Reproduce the Windows rounding case at the binary exponent boundary.
    start = 500.00000000000017
    assert (start + 40.125) - start > 40.125
    deadline = lap._check_deadline(start, 40.125)
    clock = SimpleNamespace(monotonic=lambda: start)
    monkeypatch.setattr(repo_coordination, "time", clock)

    def capture(executable, argv, package, **limits):
        assert 0 < limits["timeout"] <= 40.125
        assert limits["timeout"] == deadline - start
        assert argv[4] == "scan" and tuple(argv[8 : 8 + len(flags)]) == flags
        assert "--time-budget" not in argv
        return ["child", *argv[4:]]

    def inspect(args):
        with lap._scan_clock(args) as stats:
            assert stats.get("_scan_deadline") == (deadline if inherit else None)
            assert budget._SCAN_STATS.get() is stats
            assert budget._scan_limit(args) is None
            assert not _skip_scan_startup(stats, 100, False, lambda: deadline - 20)
            assert (
                _skip_scan_startup(stats, 100, False, lambda: deadline - 19) is inherit
            )
            return 17

    parent = budget._SCAN_STATS.get()
    monkeypatch.setattr(process, "os", SimpleNamespace(name=host))
    argv = process._spawn_check_child(
        tmp_path, deadline, "scan", flags, tmp_path, capture
    )
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(lap, "_run_scan", inspect)
    assert lap._offline_scan_child() == 17
    assert budget._SCAN_STATS.get() is parent


def test_staged_worker_lock_respects_deadline(tmp_path):
    import time
    from factoryline.assembly_process import _StagedScanWorker
    from factoryline.repo_coordination import CheckDeadline

    worker = _StagedScanWorker()
    with worker._lock, pytest.raises(CheckDeadline, match="busy"):
        worker.run_staged(tmp_path, tmp_path, time.monotonic() + 0.01)


def test_staged_worker_digest_parity_and_identity(tmp_path, monkeypatch):
    import hashlib
    import time
    import importlib.util
    from importlib.machinery import ExtensionFileLoader
    from types import SimpleNamespace
    from factoryline import assembly_process as ap, worker_budget as wb
    from factoryline.repo_coordination import CheckDeadline

    root = tmp_path / "scanner"
    root.mkdir()
    for i in range(9):
        (root / f"{i}.py").write_bytes(bytes(range(256)) * i)
    (root / "large").write_bytes(b"x" * 262145)
    deadline = time.monotonic() + 30
    a, b = hashlib.sha256(), hashlib.sha256()
    ap._watch_package(root, a, deadline)
    ap._watch_package(root, b, deadline, wb.fast_sha256_files)
    assert a.digest() == b.digest()
    with pytest.raises(ValueError, match="Cannot read"):
        ap._watch_package(root, a, deadline, lambda paths: {})
    with pytest.raises(CheckDeadline):
        ap._watch_package(root, a, time.monotonic() - 1)
    binary = tmp_path / "worker.pyd"
    binary.write_bytes(b"build1")
    spec = SimpleNamespace(
        origin=str(binary), loader=ExtensionFileLoader("_cf_fast", str(binary))
    )
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: spec)
    monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
    monkeypatch.setattr(
        wb,
        "fast_sha256_files",
        lambda paths: {
            p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in paths
        },
    )
    before = ap._scanner_stamp(root, deadline)
    binary.write_bytes(b"build2")
    assert ap._scanner_stamp(root, deadline) != before


def test_staged_worker_failure_does_not_leak_into_next_reply():
    import argparse
    from factoryline.first_lap import _staged_reply

    parser = argparse.ArgumentParser()
    scan = parser.add_subparsers().add_parser("scan")
    scan.add_argument("--root")
    scan.add_argument("--json", action="store_true")
    scan.add_argument("--staged", action="store_true")

    def run(args):
        print(args.root)
        if args.root == "broken":
            raise ValueError("missing input")
        return 0

    failed = _staged_reply(parser, run, "broken")
    assert failed["exit_code"] == 1
    assert failed["stderr"] == "ValueError: missing input\n"
    clean = _staged_reply(parser, run, "valid")
    assert clean["exit_code"] == 0
    assert clean["stdout"] == "valid\n" and clean["stderr"] == ""


def test_staged_worker_restarts_when_scanner_code_changes(tmp_path):
    import os
    import time

    from factoryline.assembly_process import _StagedScanWorker

    package, module = _stub_scanner_package(tmp_path, "first")
    worker = _StagedScanWorker()
    try:
        first = worker.run_staged(tmp_path, package, time.monotonic() + 60)
        assert first["stdout"].strip() == "first"
        original = module.stat()
        module.write_text("MODE = 'fresh'\n" + _STUB_SCANNER)
        os.utime(module, ns=(original.st_atime_ns, original.st_mtime_ns))
        assert module.stat().st_size == original.st_size
        same_size = worker.run_staged(tmp_path, package, time.monotonic() + 60)
        assert same_size["stdout"].strip() == "fresh"
        module.write_text("MODE = 'second-build'\n" + _STUB_SCANNER)
        later = time.time() + 5
        os.utime(module, (later, later))
        second = worker.run_staged(tmp_path, package, time.monotonic() + 60)
        assert second["stdout"].strip() == "second-build"
    finally:
        worker.close()


def test_staged_worker_timeout_confirms_cleanup_of_the_whole_process_tree(tmp_path):
    import time

    from factoryline.assembly_process import _StagedScanWorker

    package, _module = _stub_scanner_package(tmp_path, "hang")
    beat = tmp_path / "beat.txt"
    worker = _StagedScanWorker()
    try:
        # Start the deadline test only once the real descendant is writing.
        ready = worker.run_staged(tmp_path, package, time.monotonic() + 30)
        assert ready and ready["stdout"].strip() == "ready"
        assert beat.read_bytes()
        result = worker.run_staged(tmp_path, package, time.monotonic() + 3)
        assert result["reason"] == "stage timed out"
        assert result["cleanup_confirmed"] is True
        time.sleep(0.5)
        # A directory entry can lag the last closed write on Windows. Read
        # through a fresh handle and require proof the descendant actually ran.
        heartbeat = beat.read_bytes()
        assert heartbeat and heartbeat.strip(b".") == b""
        time.sleep(0.6)
        assert beat.read_bytes() == heartbeat
    finally:
        worker.close()


def test_wait_briefly_returns_when_the_child_exits():
    import subprocess
    import sys
    import time

    from factoryline.assembly_process import _wait_briefly

    child = subprocess.Popen([sys.executable, "-c", "pass"])
    started = time.monotonic()
    while child.poll() is None:
        _wait_briefly(child, [], quantum=5)
    assert time.monotonic() - started < 4


@pytest.mark.parametrize("phase", ["launch", "observer"])
def test_cli_deadline_includes_launch_and_observer(tmp_path, monkeypatch, phase):
    import sys
    import time
    from types import SimpleNamespace

    from factoryline import assembly_process as ap

    offset = 0
    monkeypatch.setattr(
        ap,
        "time",
        SimpleNamespace(monotonic=lambda: time.monotonic() + offset, sleep=time.sleep),
    )
    launch = ap._launch

    def delayed_launch(*args, **kwargs):
        nonlocal offset
        result = launch(*args, **kwargs)
        if phase == "launch":
            offset = 60
        return result

    def observer(_identity):
        nonlocal offset
        if phase == "observer":
            offset = 60

    monkeypatch.setattr(ap, "_launch", delayed_launch)
    monkeypatch.setattr(ap, "_process_creation_identity", lambda _pid: "test identity")
    result = ap.run_cli_detailed(
        sys.executable, ["-c", "pass"], tmp_path, timeout=5, started_observer=observer
    )
    assert result["reason"] == "stage timed out"
    assert result["ok"] is False
    assert result["cleanup_confirmed"] is True


def test_cli_monitor_rejects_late_exit_observation(monkeypatch):
    from threading import Event
    from types import SimpleNamespace

    from factoryline import assembly_process as ap

    now = 1.0

    def poll():
        nonlocal now
        now = 3.0
        return 0

    monkeypatch.setattr(ap, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(ap, "_observe_descendants", lambda *_: None)
    assert ap._monitor(SimpleNamespace(poll=poll), None, [], Event(), None, 2) == (
        "stage timed out"
    )


def test_cli_reader_joins_share_cleanup_budget(monkeypatch):
    from types import SimpleNamespace

    from factoryline import assembly_process as ap

    now = 10.0
    waits = []

    class Reader:
        def join(self, timeout):
            nonlocal now
            waits.append(timeout)
            now += timeout

        def is_alive(self):
            return True

    monkeypatch.setattr(ap, "_stop", lambda *_: True)
    monkeypatch.setattr(ap, "time", SimpleNamespace(monotonic=lambda: now))
    result = ap._finish_result(
        SimpleNamespace(returncode=0), None, [Reader(), Reader()], [b"", b""], ""
    )
    assert waits == [2, 0]
    assert result["cleanup_confirmed"] is False
    assert result["streams_closed"] is False
    assert result["ok"] is False


@pytest.mark.parametrize("planned, workers", [(1, 1), (2, 2), (2, 1)])
def test_doctor_probes_run_in_parallel_and_keep_module_order(
    monkeypatch, planned, workers
):
    import threading
    from types import SimpleNamespace

    from factoryline import cli

    modules = [
        SimpleNamespace(name=name)
        for name in ("specline", "forgeline", "hsf", "prestige")
    ]
    monkeypatch.setattr(cli, "_lazy_import", lambda module, symbol: (lambda: modules))
    # Plan and admission read the host independently. Keep the real limiter.
    samples = iter([planned])

    def profile():
        return dict(io_bound=4, subprocess=next(samples, workers), available_mib=8192)

    monkeypatch.setattr("factoryline.worker_budget.cpu_kernel_profile", profile)
    overlap = threading.Barrier(workers, timeout=5)
    caller = threading.get_ident()

    def probe(module):
        assert (threading.get_ident() == caller) == (workers == 1)
        overlap.wait()
        return module.name, {}

    monkeypatch.setattr(cli, "_doctor_module_check", probe)
    mods, checks = cli._doctor_checks()
    assert [name for name, _ in checks] == ["specline", "forgeline", "hsf", "prestige"]
    assert mods == modules


# --- GitHub first-run launch and report card ---


IDEA = "a booking app for my yoga studio"
APP = "booking-app-my-yoga-studio"


def test_plan_is_a_dry_run_listing_every_github_step(tmp_path):
    plan = gl.plan_launch(IDEA, base_dir=tmp_path)
    assert plan["schema"] == gl.LAUNCH_SCHEMA
    assert plan["app"] == APP
    assert plan["visibility"] == "private"
    assert plan["stack"] == "react-fastapi-sqlite"
    commands = [" ".join(step["command"]) for step in plan["steps"]]
    assert any(
        c.startswith(f"gh repo create {APP} --private --source") for c in commands
    )
    assert any(c.startswith("gh pr create") and gl.LABEL in c for c in commands)
    assert plan["steps"][-1]["command"][:3] == ["gh", "pr", "checks"]


def test_public_launch_is_opt_in_and_name_override(tmp_path):
    plan = gl.plan_launch(IDEA, base_dir=tmp_path, name="studio", public=True)
    assert plan["app"] == "studio" and plan["visibility"] == "public"
    assert any("--public" in step["command"] for step in plan["steps"])


def test_render_plan_tells_the_user_nothing_ran_yet(tmp_path):
    text = gl.render_plan(gl.plan_launch(IDEA, base_dir=tmp_path))
    assert "nothing runs until you add --yes" in text
    assert "gh repo create" in text


def test_first_run_files_add_ci_a_direct_unit_test_and_ignores():
    files = gl.first_run_files(APP, factory_spec="factoryline-code-factory==9.9.9")
    workflow = files[".github/workflows/factory-first-run.yml"]
    assert "factoryline-code-factory==9.9.9" in workflow
    assert "factory github report-card" in workflow
    assert "pull-requests: write" in workflow
    assert "--junitxml" in workflow and "first-proof" in workflow
    unit = files["tests/test_first_run.py"]
    assert "from backend.main import healthz" in unit and APP in unit
    assert ".factory/" in files[".gitignore"]


class FakeRunner:
    def __init__(self, fail_on=None, auth_ok=True):
        self.calls = []
        self.fail_on = fail_on
        self.auth_ok = auth_ok

    def __call__(self, argv, *, cwd=None, stdin=None):
        self.calls.append(argv)
        joined = " ".join(argv)
        if argv[:3] == ["gh", "auth", "status"]:
            return (
                (0, "", "Logged in to github.com account octo")
                if self.auth_ok
                else (1, "", "not logged in")
            )
        if self.fail_on and joined.startswith(self.fail_on):
            return 1, "", "name already exists on this account"
        if argv[:3] == ["gh", "pr", "create"]:
            return 0, "https://github.com/octo/booking-app-my-yoga-studio/pull/1\n", ""
        return 0, "", ""


def _fake_scaffold(prompt, *, out_dir, name, stack, purpose):
    root = Path(out_dir)
    (root / "backend").mkdir(parents=True)
    (root / "README.md").write_text("# app\n", encoding="utf-8")
    (root / "backend" / "main.py").write_text(
        "def healthz():\n    return {}\n", encoding="utf-8"
    )
    return {
        "app": name,
        "out_dir": str(root),
        "files": ["README.md", "backend/main.py"],
    }


def test_execute_opens_the_first_pr_from_a_readme_only_base(tmp_path):
    runner = FakeRunner()
    plan = gl.plan_launch(IDEA, base_dir=tmp_path)
    result = gl.execute_launch(plan, runner, scaffold=_fake_scaffold)
    assert result["status"] == "opened"
    assert result["pr_url"].endswith("/pull/1")
    root = tmp_path / APP
    assert (root / ".github/workflows/factory-first-run.yml").is_file()
    joined = [" ".join(c) for c in runner.calls]
    base_add = joined.index("git add README.md")
    assert (
        joined.index("git add -A") > base_add
    )  # app lands on the PR branch, not on main
    assert joined[-1].startswith("gh pr create")


def test_execute_stops_before_anything_when_gh_is_not_signed_in(tmp_path):
    runner = FakeRunner(auth_ok=False)
    result = gl.execute_launch(
        gl.plan_launch(IDEA, base_dir=tmp_path), runner, scaffold=_fake_scaffold
    )
    assert result["status"] == "blocked"
    assert result["fix"] == "gh auth login"
    assert not (tmp_path / APP).exists()


def test_execute_reports_the_failed_step_with_a_plain_fix(tmp_path):
    runner = FakeRunner(fail_on="gh repo create")
    result = gl.execute_launch(
        gl.plan_launch(IDEA, base_dir=tmp_path), runner, scaffold=_fake_scaffold
    )
    assert result["status"] == "blocked"
    assert result["failed_step"] == "repo"
    assert "--name" in result["fix"]
    assert not any(c[:3] == ["gh", "pr", "create"] for c in runner.calls)


def test_execute_refuses_to_overwrite_an_existing_folder(tmp_path):
    (tmp_path / APP).mkdir()
    result = gl.execute_launch(
        gl.plan_launch(IDEA, base_dir=tmp_path), FakeRunner(), scaffold=_fake_scaffold
    )
    assert result["status"] == "blocked" and result["failed_step"] == "folder"


# --- report card ---------------------------------------------------------

JUNIT = """<?xml version="1.0"?><testsuites><testsuite name="pytest" tests="2" failures="0" errors="0" skipped="0" time="0.5"></testsuite></testsuites>"""
CAUGHT = {
    "activation": {
        "schema": "factory.first-proof.v1",
        "marker": "TEST_CAUGHT_BREAK",
        "demo": False,
        "subject": {
            "function": "backend/main.py:healthz",
            "test": "tests/test_first_run.py::test_healthz_reports_ok",
            "mutation": {
                "line": 9,
                "original": "return {'ok': True}",
                "broken": "return None",
            },
        },
    }
}


def _app(tmp_path):
    root = tmp_path / "app"
    (root / "frontend/src").mkdir(parents=True)
    (root / "backend").mkdir()
    (root / "app_blueprint.json").write_text(
        json.dumps(
            {
                "app": {
                    "name": APP,
                    "purpose": "saas",
                    "stack": {
                        "key": "react-fastapi-sqlite",
                        "frontend": "React + Vite",
                        "backend": "FastAPI",
                        "database": "SQLite",
                    },
                    "roles": ["user", "admin"],
                    "workflows": ["create_record", "review_record"],
                }
            }
        ),
        encoding="utf-8",
    )
    (root / "backend/main.py").write_text(
        '@app.get("/healthz")\ndef healthz():\n    return {}\n', encoding="utf-8"
    )
    (root / "frontend/src/App.tsx").write_text(
        "export default function App() { return null }\n", encoding="utf-8"
    )
    (root / "junit.xml").write_text(JUNIT, encoding="utf-8")
    (root / "fp.json").write_text(json.dumps(CAUGHT), encoding="utf-8")
    return root


def test_report_card_celebrates_only_what_was_verified(tmp_path):
    root = _app(tmp_path)
    facts = gl.collect_report_facts(
        root, junit=root / "junit.xml", first_proof=root / "fp.json", duration_s=161
    )
    assert facts["tests"] == {"passed": 2, "failed": 0, "skipped": 0, "total": 2}
    assert facts["apis"] == ["/healthz"]
    body = gl.render_report_card(facts)
    assert body.startswith(gl.MARKER)
    assert "Your app is on GitHub and its checks pass" in body
    assert "```mermaid" in body and "FastAPI" in body
    assert "return None" in body  # explains the break test in plain words
    assert "2 min 41 s" in body


def test_report_card_holds_incomplete_sensors_despite_passing_tests(tmp_path):
    root = _app(tmp_path)
    source = root / "frontend/src/Other.mts"
    source.write_bytes(b"\xff")
    facts = gl.collect_report_facts(
        root, junit=root / "junit.xml", first_proof=root / "fp.json"
    )
    # Both backend/main.py and frontend/src/App.tsx have pattern coverage.
    assert facts["sensors"]["omitted"] == 1
    assert facts["sensors"]["files"] == 2
    body = gl.render_report_card(facts)
    assert "checks pass" not in body and "1 omitted" in body
    source.write_bytes(b"export const ready = true;")
    fresh = gl.collect_report_facts(
        root, junit=root / "junit.xml", first_proof=root / "fp.json"
    )
    assert fresh["sensors"]["omitted"] == 0 and fresh["sensors"]["files"] == 3
    assert "checks pass" in gl.render_report_card(fresh)


def test_report_card_never_claims_green_when_tests_fail_or_lanes_did_not_run(tmp_path):
    root = _app(tmp_path)
    (root / "junit.xml").write_text(
        JUNIT.replace('failures="0"', 'failures="1"'), encoding="utf-8"
    )
    body = gl.render_report_card(
        gl.collect_report_facts(root, junit=root / "junit.xml", first_proof=None)
    )
    assert "checks pass" not in body
    assert "1 test failing" in body
    assert "not checked" in body


def test_report_card_treats_an_empty_test_run_as_not_checked_and_shows_skips(tmp_path):
    root = _app(tmp_path)
    (root / "junit.xml").write_text(
        JUNIT.replace('tests="2"', 'tests="0"'), encoding="utf-8"
    )
    body = gl.render_report_card(
        gl.collect_report_facts(root, junit=root / "junit.xml")
    )
    assert "pass 0/0" not in body and "checks pass" not in body
    (root / "junit.xml").write_text(
        JUNIT.replace('tests="2"', 'tests="3"').replace('skipped="0"', 'skipped="1"'),
        encoding="utf-8",
    )
    body = gl.render_report_card(
        gl.collect_report_facts(root, junit=root / "junit.xml")
    )
    assert "pass 2/2 (1 skipped)" in body


def test_execute_reports_a_scaffold_failure_instead_of_crashing(tmp_path):
    def broken(*a, **kw):
        raise OSError("disk full")

    result = gl.execute_launch(
        gl.plan_launch(IDEA, base_dir=tmp_path), FakeRunner(), scaffold=broken
    )
    assert result["status"] == "blocked" and result["failed_step"] == "scaffold"


def test_launch_receipt_and_report_when_auth_is_missing(tmp_path, monkeypatch):
    from importlib import metadata

    monkeypatch.setattr(metadata, "version", lambda name: "0.52.8")
    assert gl.default_factory_spec() == "factoryline-code-factory==0.52.8"
    plan = gl.plan_launch(IDEA, base_dir=tmp_path)
    result = gl.execute_launch(plan, FakeRunner(auth_ok=False))
    assert "auth" in gl.render_result(result) and not list(tmp_path.iterdir())
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs.get("stdin")))
        return 0, "[]", ""

    assert gl.publish_report_card(gl.MARKER, run, repo="test/one", pr=17) == "created"
    assert calls[-1][0][-1] == "repos/test/one/issues/17/comments"
    assert json.loads(calls[-1][1]) == {"body": gl.MARKER}


def test_contract_shared_primitives_validate_and_persist_atomically(tmp_path):
    from factoryline import CodedError
    from factoryline.contract import (
        bounded_text,
        load_json_object,
        require_candidate_identity,
        write_atomic_bytes,
    )

    target = tmp_path / "nested" / "out.json"
    written = write_atomic_bytes(
        target, b'{"ok": true}', force=False, on_exists=lambda: CodedError("E_EX", "ex")
    )
    assert written == target and target.read_bytes() == b'{"ok": true}'
    # Identical bytes succeed without force; differing bytes fail closed.
    assert (
        write_atomic_bytes(
            target,
            b'{"ok": true}',
            force=False,
            on_exists=lambda: CodedError("E_EX", "ex"),
        )
        == target
    )
    with pytest.raises(CodedError, match="ex"):
        write_atomic_bytes(
            target,
            b'{"ok": false}',
            force=False,
            on_exists=lambda: CodedError("E_EX", "ex"),
        )
    assert load_json_object(target, CodedError, "E_JSON") == {"ok": True}
    bad = tmp_path / "list.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(CodedError, match="object"):
        load_json_object(bad, CodedError, "E_JSON")

    assert (
        bounded_text("  hello ", "f", limit=10, error_type=CodedError, code="E_TXT")
        == "hello"
    )
    with pytest.raises(CodedError, match="bounded"):
        bounded_text("   ", "f", limit=10, error_type=CodedError, code="E_TXT")

    ident = require_candidate_identity(
        {"a": " 1 ", "b": "2"},
        "cand",
        ("a", "b"),
        text_fn=lambda v, fld, *, limit=200: bounded_text(
            v, fld, limit=limit, error_type=CodedError, code="E_TXT"
        ),
        error_type=CodedError,
        code="E_CAND",
    )
    assert ident == {"a": "1", "b": "2"}
    with pytest.raises(CodedError, match="object"):
        require_candidate_identity(
            "bad",
            "cand",
            ("a",),
            text_fn=lambda v, fld, *, limit=200: str(v),
            error_type=CodedError,
            code="E_CAND",
        )


def test_doctor_missing_brick_always_requires_setup(capsys, monkeypatch):
    from types import SimpleNamespace
    from factoryline import cli

    module = SimpleNamespace(name="specline")
    check = SimpleNamespace(
        ok=False,
        installed=False,
        version=None,
        minimum="0.6.1",
        missing_commands=[],
        package="code-factory-1-spec",
        version_mismatch=False,
    )
    workflow = {"ok": False, "reason": "missing", "provenance_ok": False}
    monkeypatch.setattr(
        cli, "_doctor_checks", lambda **_: ([module], [(check, workflow)])
    )
    assert cli.main(["doctor", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert cli.main(["doctor"]) == 1
    assert "[factory]" in capsys.readouterr().out


def test_trace_and_rollup_ignore_receipts_of_a_feature_sharing_the_prefix(tmp_path):
    from factoryline.contract import rollup_receipts

    ensure_layout(tmp_path)
    Receipt("specline", "strict", "auth", False).write(tmp_path)
    Receipt("specline", "strict", "auth-login", True).write(tmp_path)

    trace = build_trace(tmp_path, "auth")
    assert [(node["stage"], node["ok"]) for node in trace["nodes"]] == [
        ("strict", False)
    ]
    assert all("auth-login" not in node["receipt_path"] for node in trace["nodes"])
    rollup = rollup_receipts(tmp_path, "auth")
    assert rollup["receipt_snapshot"]["invalid_count"] == 0
    assert [row["status"] for row in rollup["stages"]] == ["failed"]


def test_feature_receipt_paths_treat_glob_metacharacters_literally(tmp_path):
    from factoryline.contract import feature_receipt_paths

    for name in ("specline-f[1]-strict-1.json", "specline-f1-strict-2.json"):
        (tmp_path / name).write_text("{}", encoding="utf-8")
    found = feature_receipt_paths(tmp_path, "f[1]")
    assert [path.name for path in found] == ["specline-f[1]-strict-1.json"]


def test_trace_refuses_a_newer_unreadable_receipt_instead_of_an_older_pass(tmp_path):
    ensure_layout(tmp_path)
    Receipt("specline", "strict", "f", True).write(tmp_path)
    receipts = tmp_path / LAYOUT["receipts"]
    (receipts / "specline-f-strict-99999999999999.json").write_text(
        '{"module": "specline", "stage": "strict", "feature": "f", "ok": "false"',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unreadable"):
        build_trace(tmp_path, "f")


def test_replay_plan_covers_every_sealed_gate_and_design_and_decision_inputs(tmp_path):
    trace = _write_proof_fixture(tmp_path)
    stages = lambda paths: [  # noqa: E731
        f"{item['module']}:{item['stage']}"
        for item in replay_plan(trace, paths)["commands"]
    ]
    spec = stages(["specs/f.md"])
    assert {"specline:gate-spec", "specline:tasks", "specline:gate-plan"} <= set(spec)
    assert "specline:gate" not in spec
    assert all(
        item["command"]
        for item in replay_plan(trace, ["specs/f.md"])["commands"]
        if item["module"] == "specline"
    )
    assert "hsf:compile" in stages(["specs/f.yaml"])
    assert stages(["smoke/f.ui"]) == ["prestige:score", "prestige:states"]


def test_execute_replay_never_signs_spec_or_plan(tmp_path, monkeypatch):
    from factoryline import proof

    calls = []
    monkeypatch.setattr(
        proof.subprocess, "run", lambda *args, **kwargs: calls.append(args)
    )
    plan = {
        "feature": "f",
        "commands": [
            {
                "module": "specline",
                "stage": "gate-spec",
                "command": "specline gate spec f",
            },
            {
                "module": "specline",
                "stage": "gate-plan",
                "command": "specline gate plan f",
            },
        ],
    }
    blocked = proof.execute_replay(plan, root=tmp_path)
    assert not blocked["ok"] and blocked["results"][0]["status"] == "blocked"
    assert not calls
    monkeypatch.setattr(
        proof,
        "verify_manual_gate",
        lambda *_: {
            "verification_principal": "factoryline:automation",
            "historical_approver": "reviewer",
            "current_approver": None,
        },
    )
    checked = proof.execute_replay(plan, root=tmp_path)
    assert checked["ok"] and not calls
    assert all(
        row["approval_verification"]["current_approver"] is None
        for row in checked["results"]
    )


def test_execute_replay_does_not_pass_when_nothing_ran(tmp_path):
    from factoryline.proof import execute_replay

    for commands in (
        [],
        [{"module": "factoryline", "stage": "evidence", "command": None}],
    ):
        result = execute_replay({"feature": "f", "commands": commands}, root=tmp_path)
        assert result["ok"] is False


def test_prestige_stage_is_incomplete_not_a_crash_when_the_challenge_is_unavailable(
    tmp_path,
):
    from types import SimpleNamespace

    from factoryline.assembly import _record_prestige_challenge

    action: dict = {}
    passed, evidence = _record_prestige_challenge(
        tmp_path, SimpleNamespace(inputs={}), action
    )
    assert passed is False and action["state"] == "INCOMPLETE"
    assert (
        evidence["design_challenge"]["summary"]
        == "Prestige source challenge unavailable"
    )


def test_proof_delta_status_reports_the_newest_receipt_not_the_last_name(tmp_path):
    import os

    from factoryline.proof_delta import proof_delta_status

    directory = tmp_path / ".factory" / "proof-deltas"
    directory.mkdir(parents=True)
    for index, name in enumerate(["attempt-10.json", "attempt-9.json"]):
        path = directory / name
        path.write_text("{}", encoding="utf-8")
        os.utime(path, ns=(10**18 + index, 10**18 + index))
    os.utime(directory / "attempt-10.json", ns=(2 * 10**18, 2 * 10**18))
    status = proof_delta_status(tmp_path)
    assert status["latest"]["path"].endswith("attempt-10.json")


def test_doctor_trusts_the_cli_on_path_over_this_interpreters_metadata(monkeypatch):
    from factoryline import protocol

    monkeypatch.setattr(protocol, "package_version", lambda _package: "0.0.1")
    result = compatibility(
        "specline", MODULES["specline"], reported_version=MINIMUM_VERSIONS["specline"]
    )
    assert result.version == MINIMUM_VERSIONS["specline"] and result.version_ok


def test_survival_card_rejects_an_unsigned_legacy_envelope(tmp_path, monkeypatch):
    from factoryline import enterprise_receipts, gauntlet

    monkeypatch.setattr(
        enterprise_receipts,
        "verify_receipt_v2",
        lambda *_a: {"verdict": "LEGACY_UNVERIFIED"},
    )
    monkeypatch.setattr(gauntlet, "validate_survival_card", lambda value: value)
    card = tmp_path / "card.json"
    card.write_text(json.dumps({"card_sha256": "a" * 64}), encoding="utf-8")
    envelope = tmp_path / "legacy.json"
    envelope.write_text('{"schema": "factory.receipt.v1"}', encoding="utf-8")
    with pytest.raises(gauntlet.GauntletError) as exc:
        gauntlet.verify_survival_card(
            card, envelope_path=envelope, trust_root_path=tmp_path / "trust.json"
        )
    assert exc.value.code == "SURVIVAL_CARD_SIGNATURE_INVALID"


def test_cached_which_looks_up_once_and_never_caches_a_miss(tmp_path, monkeypatch):
    import os

    import factoryline.protocol as protocol

    exe = tmp_path / "toolx"
    exe.write_text("x", encoding="utf-8")
    exe.chmod(0o755)
    calls = []

    def fake_which(name):
        calls.append(name)
        return str(exe) if name == "toolx" else None

    monkeypatch.setattr(protocol.shutil, "which", fake_which)
    monkeypatch.setattr(protocol, "_WHICH_CACHE", {})
    assert protocol.cached_which("toolx") == str(exe)
    assert protocol.cached_which("toolx") == str(exe)
    assert calls == ["toolx"]
    assert protocol.cached_which("absent") is None
    assert protocol.cached_which("absent") is None
    assert calls == ["toolx", "absent", "absent"]
    # A removed binary is looked up again instead of served stale.
    os.remove(exe)
    assert protocol.cached_which("toolx") == str(exe)
    assert calls[-1] == "toolx"


def test_trace_default_root_does_not_trust_embedded_workspace(tmp_path, monkeypatch):
    from factoryline import proof

    local = tmp_path / "local"
    outside = tmp_path / "outside"
    trace = _write_proof_fixture(outside)
    target = local / trace["trace_path"]
    target.parent.mkdir(parents=True)
    target.write_bytes((outside / trace["trace_path"]).read_bytes())
    monkeypatch.setattr(
        proof, "_sha256", lambda path: pytest.fail(f"unexpected hash: {path}")
    )
    monkeypatch.setattr(
        proof,
        "assert_build_metadata_locations",
        lambda path: pytest.fail(f"unexpected scan: {path}"),
    )
    assert not verify_trace(target)["valid"]
    assert not verify_trace(target, root=local)["valid"]


@pytest.mark.parametrize("kind", ["receipt", "artifact"])
@pytest.mark.parametrize("escape", ["absolute", "traversal", "symlink"])
def test_trace_escapes_rejected_before_hashing(tmp_path, monkeypatch, kind, escape):
    from factoryline import proof

    root = tmp_path / "workspace"
    trace = _write_proof_fixture(root)
    path = root / trace["trace_path"]
    outside = tmp_path / "outside.txt"
    outside.write_text("local fixture")
    if escape == "absolute":
        escaped = str(outside)
    elif escape == "traversal":
        escaped = "../outside.txt"
    else:
        link = root / "escape.txt"
        try:
            link.symlink_to(outside)
        except OSError as exc:
            pytest.skip(f"symlinks unavailable: {exc}")
        escaped = link.name
    if kind == "receipt":
        trace["nodes"][0]["receipt_path"] = escaped
    else:
        trace["nodes"][-1]["artifacts"][0]["path"] = escaped
    path.write_text(json.dumps(trace))
    original = proof._sha256

    def check_hash(candidate):
        assert candidate.resolve().is_relative_to(root.resolve())
        return original(candidate)

    monkeypatch.setattr(proof, "_sha256", check_hash)
    assert not verify_trace(path, root=root)["valid"]


def test_trace_rejects_old_receipt_with_omitted_declared_input(tmp_path):
    from factoryline import proof

    trace = _write_proof_fixture(tmp_path)
    path = tmp_path / trace.pop("trace_path")
    node = trace["nodes"][-1]
    receipt_path = tmp_path / node["receipt_path"]
    receipt = json.loads(receipt_path.read_text())
    receipt["inputs"] = {"paths": ["missing-input.py"]}
    receipt_path.write_text(json.dumps(receipt))
    node["receipt_sha256"] = proof._sha256(receipt_path)
    node["node_sha256"] = proof._sha256_bytes(
        proof._canonical(proof._node_core(node, node["previous_hash"]))
    )
    trace["chain_head"] = node["node_sha256"]
    trace.pop("trace_sha256")
    trace["trace_sha256"] = proof._sha256_bytes(proof._canonical(trace))
    path.write_text(json.dumps(trace))
    assert not verify_trace(path, root=tmp_path)["valid"]
    with pytest.raises(ValueError, match="missing.*input"):
        build_trace(tmp_path, "f")


def test_trace_binds_existing_local_absolute_and_nested_inputs(tmp_path):
    ensure_layout(tmp_path)
    source = tmp_path / "input.py"
    source.write_text("local input")
    Receipt(
        "specline",
        "strict",
        "f",
        True,
        inputs={"artifacts": [{"path": str(source)}]},
    ).write(tmp_path)
    trace = build_trace(tmp_path, "f")
    assert trace["nodes"][0]["artifacts"] == [
        {
            "kind": "input",
            "path": "input.py",
            "sha256": sha256(source.read_bytes()).hexdigest(),
        }
    ]
    path = tmp_path / trace["trace_path"]
    assert verify_trace(path)["valid"]
    assert verify_trace(path, root=tmp_path)["valid"]
    source.unlink()
    assert not verify_trace(path)["valid"]


@pytest.mark.parametrize("change", ["earlier", "directory", "permission"])
def test_cached_which_reflects_path_changes(tmp_path, monkeypatch, change):
    import os
    import factoryline.protocol as protocol

    if change == "permission" and os.name == "nt":
        pytest.skip("POSIX execute permission bits")
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    name = "toolx.exe" if os.name == "nt" else "toolx"
    previous = second / name
    previous.touch(mode=0o755)
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, (first, second))))
    monkeypatch.setattr(protocol, "_WHICH_CACHE", {})
    if change == "permission":
        (first / name).touch(mode=0o644)
    assert protocol.cached_which(name) == str(previous)
    if change == "directory":
        previous.unlink()
        previous.mkdir()
        assert protocol.cached_which(name) is None
    else:
        earlier = first / name
        before = first.stat()
        if change == "permission":
            earlier.chmod(0o755)
        else:
            earlier.touch(mode=0o755)
            # A write in the same clock tick leaves the directory time unchanged.
            os.utime(first, ns=(before.st_atime_ns, before.st_mtime_ns))
        assert protocol.cached_which(name) == str(earlier)


@pytest.mark.parametrize("extensions", [None, "", ".CMD;.EXE"])
def test_cached_which_windows_extension_priority(tmp_path, monkeypatch, extensions):
    import os
    import shutil
    from factoryline.protocol import cached_which

    if os.name != "nt":
        pytest.skip("Windows PATHEXT semantics")
    monkeypatch.setenv("PATH", str(tmp_path))
    if extensions is None:
        monkeypatch.delenv("PATHEXT", raising=False)
    else:
        monkeypatch.setenv("PATHEXT", extensions)
    (tmp_path / "toolx.exe").touch()
    assert cached_which("toolx") == shutil.which("toolx")
    preferred = tmp_path / ("toolx.cmd" if extensions else "toolx.com")
    before = tmp_path.stat()
    preferred.touch()
    os.utime(tmp_path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert Path(cached_which("toolx")) == preferred


def test_which_candidates_bound_directory_reads_and_recover(tmp_path, monkeypatch):
    import os
    from contextlib import nullcontext
    from factoryline import protocol

    names = ("toolx.exe", "toolx.cmd")
    (tmp_path / names[0]).touch(mode=0o755)
    (tmp_path / names[1]).mkdir()
    expected = (names[0],)
    assert protocol._which_candidates(str(tmp_path), names) == expected
    with monkeypatch.context() as patch:
        patch.setattr(os, "access", lambda path, mode: False)
        assert protocol._which_candidates(str(tmp_path), names) == ()
    with monkeypatch.context() as patch:
        patch.setattr(os.path, "isfile", lambda _: pytest.fail("redundant probe"))
        assert protocol._which_candidates(str(tmp_path), ("no.exe", "no.cmd")) == ()
        assert protocol._which_candidates(str(tmp_path / "absent"), names) == ()

    def crowded():
        for _ in range(257):
            yield Path("unrelated")
        pytest.fail("unbounded PATH enumeration")

    def denied(_):
        raise PermissionError

    for scan in (lambda _: nullcontext(crowded()), denied):
        with monkeypatch.context() as patch:
            patch.setattr(os, "scandir", scan)
            assert protocol._which_candidates(str(tmp_path), names) == expected


@pytest.mark.parametrize("confirmed", [True, False])
def test_staged_worker_recycles_after_reply(tmp_path, monkeypatch, confirmed):
    import time
    from factoryline import assembly_process as ap

    package, _ = _stub_scanner_package(tmp_path, "first")
    worker = ap._StagedScanWorker()
    monkeypatch.setattr(ap, "_WORKER_RSS_LIMIT", 1)
    stop = ap._stop
    monkeypatch.setattr(ap, "_stop", lambda proc, unit: stop(proc, unit) and confirmed)
    try:
        result = worker.run_staged(tmp_path, package, time.monotonic() + 30)
        assert worker._proc is None
        assert result["stdout"].strip() == "first"
        assert result["cleanup_confirmed"] is confirmed
        assert bool(result["reason"]) is not confirmed
    finally:
        worker.close()


def test_metadata_only_review_accepts_only_a_checked_metadata_team_scan():
    from types import SimpleNamespace

    from factoryline.verification import metadata_only_review

    args = SimpleNamespace(agent=None, task=None, feature=None, require_complete=False)
    report = {
        "profile": "team",
        "missions": [],
        "required_security": [],
        "lanes": [
            {
                "lane": "scan",
                "state": "PASS",
                "metadata_checks": {"files": {".gitignore": "pin"}},
            }
        ],
    }
    snapshot = {"paths": [".gitignore"]}
    assert metadata_only_review(args, report, snapshot) is True
    assert metadata_only_review(args, {**report, "profile": "solo"}, snapshot) is False
    assert metadata_only_review(args, report, {"paths": ["value.py"]}) is False


def test_bind_repository_metadata_skips_a_snapshot_without_a_diff():
    from factoryline.verification import bind_repository_metadata

    row = {}
    bind_repository_metadata(
        Path("."), 0.0, {"base": "a", "head": "a", "paths": [".gitignore"]}, row
    )
    assert "metadata_checks" not in row
    bind_repository_metadata(Path("."), 0.0, {"paths": [".gitignore"]}, row)
    assert "metadata_checks" not in row
