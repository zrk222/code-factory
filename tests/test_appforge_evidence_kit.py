from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from factoryline.appforge_evidence_kit import (
    CANDIDATE_SCHEMA,
    appforge_init_projection,
    create_evidence_kit,
    initialize_appforge,
)
from factoryline.cli import main
from factoryline.revenueforge import RevenueForgeError


def _write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _candidate(tmp_path: Path) -> Path:
    return _write(
        tmp_path / "candidate.json",
        {
            "schema": CANDIDATE_SCHEMA,
            "candidate": {
                "bundle_identifier": "com.example.app",
                "version": "1.2.3",
                "build_number": "123",
                "source_commit": "a" * 40,
            },
        },
    )


@pytest.mark.parametrize(
    ("platform", "framework", "targets"),
    [
        ("ios", "native", ["ios"]),
        ("android", "kmp", ["android"]),
        ("both", "flutter", ["android", "ios"]),
        ("both", "expo", ["android", "ios"]),
    ],
)
def test_portable_kit_cli_generates_real_inputs_and_stops_at_missing_exports(
    tmp_path, capsys, platform, framework, targets
):
    from factoryline.appforge_mobile_evidence import _verify_mobile_spec
    from factoryline.appforge_submission_assurance import DOSSIER_INPUT_SCHEMA

    def run(*args, success=True):
        code = main(["appforge", *args, "--root", str(tmp_path), "--json"])
        result = json.loads(capsys.readouterr().out)
        assert (code == 0) == success, result
        return result

    init = run(
        "init",
        "--out-dir",
        ".factory/appforge/start",
        "--app-name",
        "Planner",
        "--bundle-identifier",
        "app.planner",
        "--version",
        "1",
        "--build-number",
        "1",
        "--source-commit",
        "a" * 40,
        "--audience",
        "Parents",
        "--primary-job",
        "Plan a day",
        "--desired-emotion",
        "Calm",
        "--platform",
        platform,
        "--framework",
        framework,
    )
    kit = run(
        "kit",
        "--candidate",
        init["artifacts"]["candidate"],
        "--design-input",
        init["artifacts"]["user_design_input"],
        "--out-dir",
        ".factory/appforge/build 1",
    )
    files = {key: tmp_path / path for key, path in kit["artifacts"].items()}

    def read(key):
        return json.loads(files[key].read_text(encoding="utf-8"))

    assert kit["mobile_workflow"] == {"platform": platform, "framework": framework}
    assert read("mobile_contract")["platforms"] == targets
    assert read("dossier_input")["schema"] == DOSSIER_INPUT_SCHEMA
    assert all(
        row["state"] == "missing" for row in read("dossier_input")["lanes"].values()
    )
    assert "eas_profile_template" not in files
    source = read("mobile_input")
    assert set(source["device_proofs"]) == set(targets)
    for target in targets:
        claims = read(f"{target}_tool_report")["claims"]
        assert claims["checks"] == {"build": "not_observed"}
        assert any(
            row["tool"] == claims["tool"] and row["platforms"] == [target]
            for row in source["reports"]
        )
        for role in ("declared", "observed"):
            inventory = read(f"{target}_privacy_{role}")
            assert inventory["role"] == role and inventory["binary_sha256"] is None
            assert all(value is None for value in inventory["inventory"].values())

    step = run("next")
    assert (
        step["stage"] == "mobile-evidence"
        and step["human_required"]
        and step["runs_nothing"]
    )
    old_out = step["argv"][step["argv"].index("--out") + 1]
    assert not (tmp_path / old_out).exists()
    argv = step["argv"][2:-1]
    blocked = run(*argv, success=False)
    assert blocked["marker"] == "APPFORGE_MOBILE_EVIDENCE_BLOCKED"
    assert any(
        row["code"] == "APPFORGE_MOBILE_SPEC_UNAPPROVED" for row in blocked["findings"]
    )
    retry = run("next")
    assert retry["state"] == "blocked" and old_out not in retry["argv"]
    spec = read("mobile_spec")
    spec["approval"] = {"origin": "human_confirmed", "approved_by": "Test reviewer"}
    _write(files["mobile_spec"], spec)
    source["mobile_spec"]["sha256"] = hashlib.sha256(
        files["mobile_spec"].read_bytes()
    ).hexdigest()
    _verify_mobile_spec(tmp_path, source["mobile_spec"], read("mobile_contract"), {})


def test_invalid_saved_mobile_settings_leave_no_kit(tmp_path):
    candidate = _candidate(tmp_path)
    document = json.loads(candidate.read_text())
    document["mobile_workflow"] = {"platform": "windows", "framework": "native"}
    _write(candidate, document)
    with pytest.raises(RevenueForgeError, match="supported mobile platform"):
        create_evidence_kit(tmp_path, candidate, candidate, Path("out"))
    assert not (tmp_path / "out").exists()


def test_completed_portable_kit_hands_off_to_dossier_and_detects_stale_capture(
    tmp_path,
    monkeypatch,
):
    """Run _write_mobile_kit and _seal_kit through the public kit path, then replay real verifier decisions."""
    from factoryline import appforge_design, appforge_mobile_evidence
    from factoryline.adoption import _t3_mission_delivery
    from factoryline.appforge_design import appforge_checkpoint_delivery, appforge_next
    from factoryline.appforge_mobile_evidence import verify_mobile_evidence
    from factoryline.cli_revenue import _command_appforge_status
    from factoryline.studio import studio_delivery_evidence
    from types import SimpleNamespace
    from test_appforge_mobile_evidence import _mobile_release_workflow_fixture

    candidate, _, observed, screenshot = _mobile_release_workflow_fixture(tmp_path)
    design = tmp_path / "design.md"
    design.write_bytes(b"approved-design")
    kit = create_evidence_kit(
        tmp_path,
        candidate,
        design,
        Path(".factory/appforge/android"),
        platform="android",
    )
    files = {key: tmp_path / path for key, path in kit["artifacts"].items()}
    spec = json.loads(files["mobile_spec"].read_bytes())
    spec["approval"] = {"origin": "human_confirmed", "approved_by": "Fixture reviewer"}
    _write(files["mobile_spec"], spec)
    evidence = json.loads(observed.read_bytes())
    evidence["contract_sha256"] = hashlib.sha256(
        files["mobile_contract"].read_bytes()
    ).hexdigest()
    evidence["mobile_spec"] = {
        "path": kit["artifacts"]["mobile_spec"],
        "sha256": hashlib.sha256(files["mobile_spec"].read_bytes()).hexdigest(),
    }
    _write(files["mobile_input"], evidence)
    step = appforge_next(tmp_path)
    args = dict(zip(step["argv"][3:-1:2], step["argv"][4:-1:2], strict=True))
    receipt = verify_mobile_evidence(
        tmp_path,
        *(
            Path(args[key])
            for key in ("--candidate", "--contract", "--evidence", "--out")
        ),
    )
    assert receipt["ok"], receipt["findings"]
    sibling = files["candidate"].parent.parent / "old-release"
    sibling.mkdir()
    _write(sibling / "mobile-evidence-receipt.json", {"fixture": "unrelated receipt"})
    checked = []

    def verify_one(root, path):
        checked.append(path.relative_to(tmp_path).as_posix())
        return verify_mobile_evidence_receipt(root, path)

    def unexpected_full_projection(*args, **kwargs):
        pytest.fail("The selected mobile kit does not need the legacy stage inventory")

    verify_mobile_evidence_receipt = (
        appforge_mobile_evidence.verify_mobile_evidence_receipt
    )
    monkeypatch.setattr(
        appforge_mobile_evidence, "verify_mobile_evidence_receipt", verify_one
    )
    status = _command_appforge_status(SimpleNamespace(stage=None, brief=True), tmp_path)
    assert status["stages"]["mobile-evidence"]["path"] == receipt["path"]
    assert status["next"]["stage"] == "dossier"
    assert checked == [receipt["path"]]
    checked.clear()
    monkeypatch.setattr(
        appforge_design, "appforge_design_projection", unexpected_full_projection
    )
    ready = appforge_next(tmp_path)
    assert ready["stage"] == "dossier" and ready["human_required"]
    assert ready["argv"][3] == kit["artifacts"]["dossier_input"]
    assert not (tmp_path / ready["argv"][5]).exists()
    assert checked == [receipt["path"]]
    studio = studio_delivery_evidence(tmp_path)
    assert studio["state"] == "verified"
    assert studio["delivery_evidence"]["path"] == receipt["path"]
    fallback = tmp_path / ".factory/appforge/release-candidate.json"
    fallback.write_bytes(files["candidate"].read_bytes())
    head = kit["candidate"]["source_commit"]
    mission = _t3_mission_delivery(tmp_path, head, head)
    assert mission["state"] == "verified" and mission["receipt_path"] == receipt["path"]
    assert checked == [receipt["path"]] * 3
    duplicated = files["candidate"].with_name("copied-candidate.json")
    duplicated.write_bytes(files["candidate"].read_bytes())
    wrong_candidate_receipt = files["candidate"].with_name(
        "mobile-evidence-receipt_999.json"
    )
    wrong = verify_mobile_evidence(
        tmp_path,
        duplicated,
        files["mobile_contract"],
        files["mobile_input"],
        wrong_candidate_receipt,
    )
    assert wrong["ok"], wrong["findings"]
    assert studio_delivery_evidence(tmp_path)["state"] == "blocked"
    assert _t3_mission_delivery(tmp_path, head, head)["state"] == "blocked"
    wrong_candidate_receipt.unlink()
    (tmp_path / ready["argv"][5]).write_bytes(b"existing dossier")
    verify = appforge_next(tmp_path)
    assert verify["inputs_missing"] == ["--expected-root"]
    assert "--out" not in verify["argv"]
    screenshot.write_bytes(b"changed capture")
    stale = appforge_next(tmp_path)
    assert stale["stage"] == "mobile-evidence" and stale["state"] == "blocked"
    assert "selected_delivery_evidence" not in stale
    assert studio_delivery_evidence(tmp_path)["delivery_evidence"] is None
    mission = _t3_mission_delivery(tmp_path, head, head)
    assert mission["state"] == "blocked" and "receipt_path" not in mission
    fallback_input = json.loads(fallback.read_bytes())
    fallback_input["mobile_workflow"]["framework"] = "flutter"
    _write(fallback, fallback_input)
    assert appforge_checkpoint_delivery(tmp_path, fallback_input) == {
        "delivery_state": "awaiting_evidence"
    }
    assert _t3_mission_delivery(tmp_path, head, head)["state"] == "awaiting_evidence"


def test_evidence_kit_binds_templates_to_one_candidate_and_user_design_input(
    tmp_path: Path,
) -> None:
    design = tmp_path / "design-intent.md"
    design.write_text(
        "The user wants a calm, accessible daily planning experience.", encoding="utf-8"
    )
    receipt = create_evidence_kit(
        tmp_path, _candidate(tmp_path), design, Path(".factory/appforge/kit-123")
    )
    kit = tmp_path / ".factory/appforge/kit-123"
    assert receipt["marker"] == "APPFORGE_EVIDENCE_KIT_WRITTEN"
    assert (
        receipt["user_design_input"]["sha256"]
        == hashlib.sha256(design.read_bytes()).hexdigest()
    )
    media = json.loads((kit / "store-media-contract.json").read_text(encoding="utf-8"))
    quality = json.loads((kit / "quality-contract.json").read_text(encoding="utf-8"))
    evidence = json.loads((kit / "quality-evidence.json").read_text(encoding="utf-8"))
    device_journeys = json.loads(
        (kit / "device-reality-journeys.json").read_text(encoding="utf-8")
    )
    device_evidence = json.loads(
        (kit / "device-reality-evidence.json").read_text(encoding="utf-8")
    )
    assert media["candidate"] == quality["candidate"] == receipt["candidate"]
    assert (
        media["intent_sha256"]
        == quality["user_design_input_sha256"]
        == receipt["user_design_input"]["sha256"]
    )
    assert [item["min_count"] for item in media["media_sets"]] == [10, 3]
    assert evidence["design_review"]["user_design_input_considered"] is False
    assert len(device_journeys["required_journeys"]) == 13
    assert (
        device_evidence["user_design_input_sha256"]
        == receipt["user_design_input"]["sha256"]
    )
    assert "credentials" in (kit / "README.md").read_text(encoding="utf-8").lower()


def test_evidence_kit_refuses_overwrite_and_invalid_candidate_schema(
    tmp_path: Path,
) -> None:
    design = tmp_path / "design.json"
    design.write_text("{}", encoding="utf-8")
    candidate = _candidate(tmp_path)
    create_evidence_kit(tmp_path, candidate, design, Path("kit"))
    with pytest.raises(RevenueForgeError, match="destination already exists"):
        create_evidence_kit(tmp_path, candidate, design, Path("kit"))
    invalid = _write(tmp_path / "invalid.json", {"candidate": {}})
    with pytest.raises(
        RevenueForgeError, match="factory.appforge.release-candidate.v1"
    ):
        create_evidence_kit(tmp_path, invalid, design, Path("other-kit"))


@pytest.mark.parametrize("framework", ["expo", "native"])
def test_expo_starter_respects_single_platform_and_framework(tmp_path, framework):
    from factoryline.appforge_evidence_kit import create_expo_starter

    initialize_appforge(
        tmp_path,
        Path("start"),
        app_name="Daily Focus",
        bundle_identifier="app.demo.focus",
        version="1",
        build_number="1",
        source_commit="a" * 40,
        audience="Students",
        primary_job="Complete a task",
        desired_emotion="Focus",
        platform="ios",
        framework=framework,
    )
    source = tmp_path / "start/release-candidate.json"
    output = tmp_path / "output"
    if framework == "native":
        with pytest.raises(ValueError, match="framework expo"):
            create_expo_starter(tmp_path, source, output)
        assert not output.exists()
    else:
        create_expo_starter(tmp_path, source, output)
        assert json.loads((output / "app.json").read_bytes())["expo"]["platforms"] == [
            "ios"
        ]


def test_expo_cli_binds_starter_and_rejects_drift(tmp_path, capsys):
    initialize_appforge(
        tmp_path,
        Path("init"),
        app_name="Mira's focus",
        bundle_identifier="app.example.focus",
        version="1.0.1",
        build_number="23",
        source_commit="c" * 40,
        audience="Writers",
        primary_job="Finish one task",
        desired_emotion="Calm",
        platform="both",
        framework="expo",
    )
    candidate = tmp_path / "init/release-candidate.json"
    args = [
        "appforge",
        "build",
        "--target",
        "expo",
        "--root",
        str(tmp_path),
        "--candidate",
        str(candidate),
        "--json",
        "--out-dir",
    ]
    assert main([*args, "mobile"]) == 0
    output = json.loads(capsys.readouterr().out)
    project = tmp_path / output["project_path"]
    assert json.loads((tmp_path / output["receipt_path"]).read_bytes()) == output
    assert (
        output["candidate_sha256"] == hashlib.sha256(candidate.read_bytes()).hexdigest()
    )
    assert output["authority"]["native_build"] is False
    assert set(output["files"]) == {"app.json", "index.js", "package.json"}
    for path, digest in output["files"].items():
        assert hashlib.sha256((project / path).read_bytes()).hexdigest() == digest
    app = json.loads((project / "app.json").read_bytes())["expo"]
    assert app["platforms"] == ["ios", "android"]
    assert app["name"] == "Mira's focus"
    assert (
        app["ios"]["bundleIdentifier"]
        == app["android"]["package"]
        == "app.example.focus"
    )
    assert app["ios"]["buildNumber"] == "23" and app["android"]["versionCode"] == 23
    assert "Mira's" not in (project / "index.js").read_text(encoding="utf8")
    assert main([*args, "mobile"]) == 2
    assert main([*args, "../outside"]) == 2
    stale = json.loads(candidate.read_bytes())
    stale["candidate"]["version"] = "2.0.0"
    _write(candidate, stale)
    assert main([*args, "stale"]) == 2
    assert not (tmp_path / "stale").exists()


def test_appforge_init_captures_user_mission_without_claiming_evidence(
    tmp_path: Path,
) -> None:
    receipt = initialize_appforge(
        tmp_path,
        Path(".factory/appforge/init-123"),
        app_name="Calm Plan",
        bundle_identifier="com.example.calm",
        version="1.0.0",
        build_number="100",
        source_commit="c" * 40,
        audience="Busy parents",
        primary_job="Plan a calmer day",
        desired_emotion="calm confidence",
    )
    initial = tmp_path / ".factory/appforge/init-123"
    assert receipt["marker"] == "APPFORGE_INIT_WRITTEN"
    assert receipt["candidate"]["build_number"] == "100"
    assert "not a design approval" in receipt["claim_boundary"]
    candidate = json.loads(
        (initial / "release-candidate.json").read_text(encoding="utf-8")
    )
    assert candidate["schema"] == CANDIDATE_SCHEMA
    assert "user's actual constraints" in (initial / "NEXT.md").read_text(
        encoding="utf-8"
    )
    projection = appforge_init_projection(tmp_path)
    assert projection["current_count"] == 1
    assert projection["latest"]["candidate"]["build_number"] == "100"


def test_appforge_status_is_a_read_only_projection_for_ide_adapters(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["revenue", "appforge-status", "--root", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "factory.appforge.design-projection.v1"
    assert result["marker"] == "APPFORGE_DESIGN_READ_ONLY"
    assert result["current_count"] == 0
    assert all(value is False for value in result["authority"].values())


def test_appforge_stage_status_is_actionable_and_does_not_scan_other_stages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from factoryline import canonical_sha
    from factoryline.appforge_design import appforge_status_lines

    root = tmp_path / ".factory" / "appforge"
    path = root / "submission-assurance.json"
    core = {
        "schema": "factory.appforge.submission-assurance-receipt.v1",
        "marker": "APPFORGE_SUBMISSION_DOSSIER_BLOCKED",
        "ok": False,
        "findings": [
            {"gate": "Store media truth", "detail": "Capture evidence is missing"}
        ],
    }
    _write(path, {**core, "receipt_sha256": canonical_sha(core)})
    _write(root / "quality-audit-corrupt.json", 42)
    calls = []
    rglob = Path.rglob

    def recording_glob(directory, pattern):
        calls.append(pattern)
        return rglob(directory, pattern)

    monkeypatch.setattr(Path, "rglob", recording_glob)
    invocation = ["revenue", "appforge-status", "--root", str(tmp_path)]
    focus = [*invocation, "--stage", "submission-assurance"]
    original = path.read_bytes()
    assert main([*focus, "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["schema"] == "factory.appforge.stage-projection.v1"
    assert summary["status"]["latest"]["ok"] is False
    assert summary["help_command"] == [
        "factory",
        "appforge",
        "submission-assurance",
        "--help",
    ]
    assert "Capture evidence is missing" in list(appforge_status_lines(summary))
    assert calls == ["submission-assurance*.json"]

    assert main(focus) == 0
    output = capsys.readouterr().out
    assert "Capture evidence is missing" in output
    assert "factory appforge submission-assurance --help" in output
    assert "quality-audit" not in output
    assert path.read_bytes() == original

    calls.clear()
    assert main([*invocation, "--stage", "unknown", "--json"]) == 2
    error = json.loads(capsys.readouterr().err)
    assert error["code"] == "APPFORGE_STATUS_STAGE_UNKNOWN"
    assert "submission-assurance" in error["message"]
    assert calls == []

    assert main([*invocation, "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert calls == ["*.json"]
    assert summary["quality_audit"]["invalid_count"] == 1
    assert summary["submission_assurance"]["latest"]["ok"] is False


def test_shared_receipt_discovery_and_reader_preserve_workspace_scope(
    tmp_path: Path,
) -> None:
    from factoryline.revenue_evidence import read_receipt, receipt_paths

    root = tmp_path / "workspace"
    evidence = root / ".factory/appforge/reports"
    target = _write(evidence / "receipt.json", {"current": True})
    malformed = _write(evidence / "invalid.json", [])
    _write(evidence / "receipt.log", {"irrelevant": True})
    outside = _write(tmp_path / "outside.json", {"outside": True})
    inventory = tuple(receipt_paths(root, "*.json"))
    assert list(receipt_paths(root, "receipt*.json", inventory)) == [target]
    assert read_receipt(root, target) == {"current": True}
    with pytest.raises(ValueError, match="JSON object"):
        read_receipt(root, malformed)
    with pytest.raises(ValueError):
        read_receipt(root, outside)


@pytest.mark.parametrize("stage", ["app-review", "quality-audit"])
def test_focused_status_shows_recorded_repair_guidance(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    stage: str,
) -> None:
    from factoryline import canonical_sha, compat_sha
    from factoryline.app_review_gate import SCHEMA as REVIEW_SCHEMA
    from factoryline.appforge_quality_audit import RECEIPT_SCHEMA as QUALITY_SCHEMA

    current = {
        "schema": REVIEW_SCHEMA if stage == "app-review" else QUALITY_SCHEMA,
        "marker": "APP_REVIEW_BLOCKED"
        if stage == "app-review"
        else "APPFORGE_QUALITY_AUDIT_BLOCKED",
        "ok": False,
        "findings": [{"remediation": "Publish a reachable privacy policy."}],
    }
    digest = canonical_sha if stage == "app-review" else compat_sha
    _write(
        tmp_path / ".factory/appforge" / f"{stage}.json",
        {**current, "receipt_sha256": digest(current)},
    )
    args = ["revenue", "appforge-status", "--root", str(tmp_path), "--stage", stage]
    assert main([*args, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["repair_messages"] == ["Publish a reachable privacy policy."]
    assert main(args) == 0
    assert "Publish a reachable privacy policy." in capsys.readouterr().out

    if stage == "quality-audit":
        assert (
            main(["revenue", "appforge-status", "--root", str(tmp_path), "--json"]) == 0
        )
        full = json.loads(capsys.readouterr().out)
        assert "findings" not in full["quality_audit"]["latest"]


def _init_args(out_dir: str, *, commit: str | None = "c" * 40) -> list[str]:
    args = [
        "revenue",
        "appforge-init",
        "--root",
        ".",
        "--out-dir",
        out_dir,
        "--app-name",
        "Calm Plan",
        "--bundle-identifier",
        "com.example.calm",
        "--version",
        "2.4.0",
        "--build-number",
        "42",
        "--audience",
        "Busy parents",
        "--primary-job",
        "Plan a calmer day",
        "--desired-emotion",
        "calm",
        "--json",
    ]
    return args + (["--source-commit", commit] if commit else [])


def test_every_command_in_next_md_runs_as_printed(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    import re
    import shlex

    monkeypatch.chdir(tmp_path)
    assert main(_init_args(".factory/appforge/init-42")) == 0
    capsys.readouterr()
    text = (tmp_path / ".factory/appforge/init-42/NEXT.md").read_text(encoding="utf-8")
    commands = re.findall(r"`factory (appforge [^`]+ --json)`", text)
    assert len(commands) == 2
    for command in commands:
        assert main(shlex.split(command)) == 0, (command, capsys.readouterr())


def test_doc_example_blocks_run_in_order(tmp_path: Path, monkeypatch, capsys) -> None:
    import re
    import shlex

    doc = (
        Path(__file__).resolve().parents[1] / "docs" / "APPFORGE_EVIDENCE_KIT.md"
    ).read_text(encoding="utf-8")
    blocks = re.findall(
        r"```powershell\n(factory appforge (?:init|kit|next) .*?)```",
        doc,
        flags=re.S,
    )
    assert len(blocks) >= 2
    monkeypatch.chdir(tmp_path)
    for block in blocks:
        argv = shlex.split(
            block.replace("`\n", " ").replace("<40-character-commit-sha>", "d" * 40)
        )
        assert main(argv[1:]) == 0, (block, capsys.readouterr())


def test_bad_source_commit_is_rejected_before_anything_is_written(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(_init_args(".factory/appforge/init-1", commit="abc")) != 0
    assert "APPFORGE_INIT_COMMIT_INVALID" in capsys.readouterr().err
    assert not (tmp_path / ".factory/appforge/init-1").exists()
    assert main(_init_args(".factory/appforge/init-1")) == 0


def test_source_commit_defaults_to_head_of_a_clean_checkout(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    import subprocess

    from factoryline.appforge_evidence_kit import resolve_source_commit

    with pytest.raises(RevenueForgeError) as missing:
        resolve_source_commit(tmp_path, None)
    assert missing.value.code == "APPFORGE_INIT_COMMIT_REQUIRED"
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@e",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@e",
    }
    for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "x"]):
        subprocess.run(
            ["git", *args],
            cwd=tmp_path,
            check=True,
            env={**__import__("os").environ, **env},
        )
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, capture_output=True, text=True
    ).stdout.strip()
    assert resolve_source_commit(tmp_path, None) == (head, True)
    assert resolve_source_commit(tmp_path, head.upper()) == (head, False)
    monkeypatch.chdir(tmp_path)
    assert main(_init_args(".factory/appforge/init-7", commit=None)) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert (
        receipt["candidate"]["source_commit"] == head
        and receipt["source_commit_derived"] is True
    )
    (tmp_path / "dirty.txt").write_text("x", encoding="utf-8")
    with pytest.raises(RevenueForgeError) as dirty:
        resolve_source_commit(tmp_path, None)
    assert dirty.value.code == "APPFORGE_INIT_COMMIT_REQUIRED"


def test_kit_pre_shapes_every_quality_check_and_store_capture(tmp_path: Path) -> None:
    from factoryline.appforge_evidence_kit import (
        IPAD_JOURNEYS,
        IPHONE_JOURNEYS,
        _capture_placeholders,
        _check_placeholders,
    )
    from factoryline.appforge_quality_audit import (
        CONDITIONAL_CHECKS,
        DESIGN_CHECKS,
        STACK_CHECKS,
    )

    checks = _check_placeholders()
    assert [row["id"] for row in checks] == [
        *DESIGN_CHECKS,
        *STACK_CHECKS,
        *CONDITIONAL_CHECKS,
    ]
    assert all(
        row["status"] != "passed" and "REPLACE_WITH" in row["artifact_sha256"]
        for row in checks
    )
    captures = _capture_placeholders()
    assert len(captures) == len(IPHONE_JOURNEYS) + len(IPAD_JOURNEYS)
    assert all(row["sha256"].startswith("REPLACE_WITH") for row in captures)


def test_dirty_checkout_refusal_names_the_paths_and_the_factory_output_cause() -> None:
    from factoryline.appforge_evidence_kit import _dirty_hint

    from types import SimpleNamespace

    def porcelain(text: str) -> SimpleNamespace:
        return SimpleNamespace(stdout=text, returncode=0)

    hint = _dirty_hint(porcelain("?? .factory/ops/\n"))
    assert (
        ".factory/ops/" in hint and "--source-commit" in hint and ".gitignore" in hint
    )
    other = _dirty_hint(porcelain(" M app.py\n?? a\n?? b\n?? c\n"))
    assert "app.py" in other and "..." in other and ".gitignore" not in other
    assert (
        _dirty_hint(None) == ""
        and _dirty_hint(SimpleNamespace(stdout="?? x", returncode=1)) == ""
    )


def test_refusals_name_the_offending_path(tmp_path: Path) -> None:
    from factoryline.revenueforge import _artifact_local, _local, _with_path

    with pytest.raises(RevenueForgeError) as missing:
        _artifact_local(tmp_path, Path("eas.json"), "APPFORGE_EAS")
    assert (
        missing.value.path == "eas.json"
        and str(missing.value) == "input must be a regular workspace file"
    )
    with pytest.raises(RevenueForgeError) as outside:
        _local(tmp_path, Path("../x.json"))
    assert outside.value.path == "../x.json"
    assert _with_path(RevenueForgeError("C", "m"), "p").path == "p"
