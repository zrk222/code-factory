from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from factoryline.appforge_mobile_evidence import (
    _sha as _canonical_sha,
    mobile_evidence_projection,
    verify_mobile_evidence,
    verify_mobile_evidence_receipt,
)
from factoryline.cli import main


CANDIDATE = {
    "bundle_identifier": "com.example.mobile",
    "version": "1.0.0",
    "build_number": "100",
    "source_commit": "a" * 40,
}
CHECKS = {
    "build",
    "tests",
    "snapshot",
    "device_frames",
    "layout",
    "contrast",
    "accessibility",
    "store_assets",
    "permissions",
    "privacy_manifest",
    "tracking_disclosure",
    "entitlements",
    "runtime_network",
    "listing_metadata",
    "design_system_conformance",
    "adaptive_layout",
    "r8_permissions",
    "play_metadata",
}
STAGES = (
    "build",
    "signing",
    "upload",
    "processing",
    "tester_group",
    "tester_invitation",
    "review_submission",
    "store_decision",
)


def _write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _candidate(root: Path) -> Path:
    return _write(
        root / "candidate.json",
        {"schema": "factory.appforge.release-candidate.v1", "candidate": CANDIDATE},
    )


def _contract(root: Path) -> Path:
    return _write(
        root / "contract.json",
        {
            "schema": "factory.appforge.mobile-evidence-contract.v1",
            "candidate": CANDIDATE,
            "platforms": ["ios", "android"],
            "user_design_input_sha256": hashlib.sha256(b"approved-design").hexdigest(),
            "required_checks": {key: True for key in CHECKS},
            "production_thresholds": {
                "crash_free_rate_min": 99.0,
                "anr_rate_max": 1.0,
                "hang_rate_max": 1.0,
                "startup_ms_max": 1200,
            },
        },
    )


def _report(
    root: Path,
    tool: str,
    platforms: list[str],
    checks: set[str],
    signals: dict[str, float] | None = None,
) -> dict[str, object]:
    source = root / "exports" / f"{tool}.json"
    _write(source, {"tool": tool, "observed": True})
    release_stages = {stage: "not_attempted" for stage in STAGES}
    # The fixture represents a locally signed candidate; store/provider stages
    # intentionally remain unattempted and are not treated as approval.
    release_stages["build"] = "passed"
    release_stages["signing"] = "passed"
    return {
        "tool": tool,
        "source_path": source.relative_to(root).as_posix(),
        "source_sha256": _sha(source),
        "platforms": platforms,
        "checks": {key: "passed" for key in checks},
        "release_stages": release_stages,
        "production_signals": signals or {},
    }


def _evidence(root: Path, contract: Path) -> Path:
    reports = [
        _report(
            root,
            "xcodebuild",
            ["ios"],
            {"build", "tests", "accessibility", "design_system_conformance"},
        ),
        _report(
            root,
            "android_gradle",
            ["android"],
            {
                "build",
                "tests",
                "adaptive_layout",
                "accessibility",
                "r8_permissions",
                "play_metadata",
                "design_system_conformance",
            },
        ),
        _report(
            root,
            "fastlane",
            ["ios"],
            {"snapshot", "device_frames", "layout", "contrast", "store_assets"},
        ),
        _report(
            root,
            "device_cloud",
            ["android"],
            {"snapshot", "device_frames", "layout", "contrast", "store_assets"},
        ),
        _report(
            root,
            "sentry",
            ["ios", "android"],
            {
                "permissions",
                "privacy_manifest",
                "tracking_disclosure",
                "entitlements",
                "runtime_network",
                "listing_metadata",
            },
            {
                "crash_free_rate": 99.8,
                "anr_rate": 0.2,
                "hang_rate": 0.1,
                "startup_ms": 800,
            },
        ),
    ]
    return _write(
        root / "evidence.json",
        {
            "schema": "factory.appforge.mobile-evidence-input.v1",
            "candidate": CANDIDATE,
            "contract_sha256": _sha(contract),
            "reports": reports,
        },
    )


def _strict_mobile_fixture(root: Path, *, privacy_mismatch=False, claim_mismatch=False):
    from factoryline.appforge_mobile_evidence import (
        PRIVACY_INVENTORY_SCHEMA,
        TOOL_REPORT_SCHEMA,
    )

    candidate = _candidate(root)
    contract = _contract(root)
    row = json.loads(contract.read_bytes())
    row.update(platforms=["android"], candidate_reports_required=True)
    _write(contract, row)
    binary = root / "release.apk"
    binary.write_bytes(b"original")

    def binding(path):
        return {"path": path.relative_to(root).as_posix(), "sha256": _sha(path)}

    producers = {
        "android_gradle": {
            "build",
            "tests",
            "adaptive_layout",
            "accessibility",
            "design_system_conformance",
            "r8_permissions",
        },
        "device_cloud": {
            "snapshot",
            "device_frames",
            "layout",
            "contrast",
            "store_assets",
            "listing_metadata",
            "play_metadata",
        },
        "mobsf": {
            "permissions",
            "privacy_manifest",
            "tracking_disclosure",
            "entitlements",
            "runtime_network",
        },
        "sentry": set(),
    }
    reports = []
    for tool, checks in producers.items():
        signals = {
            "crash_free_rate": 99.8,
            "anr_rate": 0.2,
            "hang_rate": 0.1,
            "startup_ms": 800,
        }
        item = _report(
            root, tool, ["android"], checks, signals if tool == "sentry" else {}
        )
        if tool not in {"android_gradle", "device_cloud"}:
            item["release_stages"] = dict.fromkeys(STAGES, "not_attempted")
        source = root / item["source_path"]
        artifact = _write(root / "exports" / f"{tool}-artifact.json", {"fixture": tool})
        claims = {
            key: value for key, value in item.items() if not key.startswith("source_")
        }
        if claim_mismatch and tool == "android_gradle":
            claims["checks"] = {}
        _write(
            source,
            {
                "schema": TOOL_REPORT_SCHEMA,
                "candidate": CANDIDATE,
                "binary": binding(binary),
                "artifact": binding(artifact),
                "claims": claims,
            },
        )
        item["source_sha256"] = _sha(source)
        reports.append(item)
    privacy = {}
    for role in ("declared", "observed"):
        backing = _write(
            root / "exports" / f"privacy-{role}-artifact.json", {"fixture": role}
        )
        inventory = _write(
            root / "exports" / f"privacy-{role}.json",
            {
                "schema": PRIVACY_INVENTORY_SCHEMA,
                "candidate": CANDIDATE,
                "platform": "android",
                "role": role,
                "binary_sha256": _sha(binary),
                "inventory": {
                    "sdks": ["telemetry"]
                    if role == "observed" and privacy_mismatch
                    else [],
                    "network_hosts": ["example.invalid"],
                    "consent_purposes": [],
                },
                "artifacts": [binding(backing)],
            },
        )
        privacy[role] = binding(inventory)
    evidence = _write(
        root / "evidence.json",
        {
            "schema": "factory.appforge.mobile-evidence-input.v1",
            "candidate": CANDIDATE,
            "contract_sha256": _sha(contract),
            "reports": reports,
            "privacy": {"android": privacy},
        },
    )
    return candidate, contract, evidence


def test_provider_return_replays_through_mobile_and_t3(tmp_path):
    from factoryline import canonical_sha
    from factoryline.adoption import _t3_mission_delivery
    from factoryline.appforge_mobile_evidence import verify_mobile_evidence_receipt

    candidate, contract, evidence = _strict_mobile_fixture(tmp_path)

    def ref(path):
        return {"path": path.relative_to(tmp_path).as_posix(), "sha256": _sha(path)}

    canonical = _write(
        tmp_path / ".factory/appforge/start-42/release-candidate.json",
        json.loads(candidate.read_bytes()),
    )
    init = {"schema": "factory.appforge.init-receipt.v1", "candidate": CANDIDATE}
    _write(
        canonical.with_name("appforge-init-receipt.json"),
        {**init, "receipt_sha256": canonical_sha(init)},
    )
    config = tmp_path / "codemagic.yaml"
    config.write_text(
        "workflows:\n  android-release:\n    name: Android\n", encoding="utf-8"
    )
    preflight = _write(
        tmp_path / "codemagic-preflight.json",
        {
            "schema": "factory.appforge.codemagic-preflight.v1",
            "candidate": CANDIDATE,
            "config": ref(config),
            "workflow": "android-release",
        },
    )
    preflights = {"codemagic:android": ref(preflight)}
    _write(
        contract,
        {**json.loads(contract.read_bytes()), "provider_preflights": preflights},
    )
    artifact = _write(tmp_path / "build-report.json", {"fixture": "completed"})
    returned = _write(
        tmp_path / "codemagic-return.json",
        {
            "schema": "factory.appforge.provider-return.v1",
            "candidate": CANDIDATE,
            "provider": "codemagic",
            "platform": "android",
            "status": "completed",
            "run_id": "fixture-build-1",
            "preflight_sha256": _sha(preflight),
            "identity": {"workflow": "android-release"},
            "binary": ref(tmp_path / "release.apk"),
            "artifacts": {"build_report": ref(artifact)},
        },
    )
    inputs = {**json.loads(evidence.read_bytes()), "contract_sha256": _sha(contract)}
    head = CANDIDATE["source_commit"]
    assert _t3_mission_delivery(tmp_path, head, "b" * 40)["state"] == "drifted"
    assert _t3_mission_delivery(tmp_path, head, head)["state"] == "awaiting_evidence"
    _write(evidence, inputs)
    blocked = verify_mobile_evidence(
        tmp_path, canonical, contract, evidence, Path("blocked.json")
    )
    assert not blocked["ok"]
    assert any(
        row["code"] == "APPFORGE_PROVIDER_RESULT_BLOCKED" for row in blocked["findings"]
    )

    _write(
        evidence, {**inputs, "provider_results": {"codemagic:android": ref(returned)}}
    )
    receipt_path = Path(".factory/appforge/mobile-evidence.json")
    result = verify_mobile_evidence(
        tmp_path, canonical, contract, evidence, receipt_path
    )
    assert result["ok"], result["findings"]
    assert result["provider_returns"][0]["artifacts"] == {
        "build_report": _sha(artifact)
    }
    projection = _t3_mission_delivery(tmp_path, head, head)
    assert projection["state"] == "verified"
    assert projection["provider_returns"] == [
        {"provider": "codemagic:android", "state": "BOUND"}
    ]
    assert "fixture-build-1" not in json.dumps(result)

    config.write_text("workflows: {}\n", encoding="utf-8")
    assert not verify_mobile_evidence_receipt(tmp_path, receipt_path)["ok"]
    assert _t3_mission_delivery(tmp_path, head, head)["state"] == "blocked"


@pytest.mark.parametrize(
    ("change", "expected_code"),
    [
        ({}, None),
        ({"privacy_mismatch": True}, "APPFORGE_PRIVACY_INVENTORY_MISMATCH"),
        ({"claim_mismatch": True}, "APPFORGE_TOOL_REPORT_UNBOUND"),
    ],
)
def test_strict_mobile_reports_pin_claims_binary_and_privacy(
    tmp_path, change, expected_code
):
    paths = _strict_mobile_fixture(tmp_path, **change)
    output = Path(".factory/appforge/mobile-evidence.json")
    receipt = verify_mobile_evidence(tmp_path, *paths, output)
    assert receipt["ok"] is (expected_code is None), receipt["findings"]
    if expected_code is not None:
        assert expected_code in {item["code"] for item in receipt["findings"]}
        return
    assert all(
        report["artifact_binding"] == "VERIFIED_ARTIFACT_BINDING"
        for report in receipt["reports"]
    )
    assert verify_mobile_evidence_receipt(tmp_path, output)["ok"]
    (tmp_path / "release.apk").write_bytes(b"changed artifact")
    assert not verify_mobile_evidence_receipt(tmp_path, output)["ok"]


def _mobile_release_workflow_fixture(tmp_path):
    from factoryline.appforge_mobile_evidence import _MOBILE_OBLIGATIONS
    from test_appforge_device_reality import _device_proof
    from test_appforge_submission_assurance import _png

    candidate, contract, evidence = _strict_mobile_fixture(tmp_path)
    policy = json.loads(contract.read_bytes())
    policy["release_workflow_required"] = True
    _write(contract, policy)
    spec = _write(
        tmp_path / "spec.json",
        {
            "schema": "factory.specline.delivery-packet.v1",
            "intent": {
                key: policy[key]
                for key in ("candidate", "platforms", "user_design_input_sha256")
            },
            "approval": {
                "origin": "human_confirmed",
                "approved_by": "Fixture Reviewer",
            },
            "obligations": [
                {
                    "id": key,
                    "gate": key,
                    "forbidden_behavior": "The fixture violates the approved outcome",
                }
                for key in sorted(_MOBILE_OBLIGATIONS)
            ],
            "required_gates": sorted(_MOBILE_OBLIGATIONS),
        },
    )
    path = _device_proof(
        tmp_path, '<failure message="APPFORGE_ASSERTION:expired-access-blocked"/>'
    )
    device = json.loads(path.read_bytes())
    approval_path = tmp_path / device["approval"]["path"]
    approval = json.loads(approval_path.read_bytes())
    screenshot = _png(tmp_path / "expected.png", 1, 1)
    image = {"path": screenshot.name, "sha256": _sha(screenshot)}
    observed = tmp_path / "observed.png"
    observed.write_bytes(screenshot.read_bytes())
    approval["candidate"] = device["candidate"] = CANDIDATE
    approval["oracles"]["screenshot"] = image
    device["runs"][-1]["oracles"]["screenshot"] = {
        "path": observed.name,
        "sha256": _sha(observed),
    }
    _write(approval_path, approval)
    device["approval"]["sha256"] = _sha(approval_path)
    _write(path, device)
    record = json.loads(evidence.read_bytes())
    record.update(
        contract_sha256=_sha(contract),
        mobile_spec={"path": spec.name, "sha256": _sha(spec)},
        device_proofs={"android": {"path": path.name, "sha256": _sha(path)}},
    )
    _write(evidence, record)
    return candidate, contract, evidence, screenshot


def test_mobile_release_requires_named_intent_and_current_device_oracles(tmp_path):
    candidate, contract, evidence, screenshot = _mobile_release_workflow_fixture(
        tmp_path
    )
    output = Path("released.json")
    receipt = verify_mobile_evidence(tmp_path, candidate, contract, evidence, output)
    assert receipt["ok"], receipt["findings"]
    assert verify_mobile_evidence_receipt(tmp_path, output)["ok"]
    screenshot.write_bytes(b"drifted visual")
    assert not verify_mobile_evidence_receipt(tmp_path, output)["ok"]


def test_mobile_target_cannot_omit_release_evidence_at_ship(tmp_path):
    from unittest.mock import Mock

    from factoryline.assembly import _AssemblyStage, _assembly_release_evidence_blocked
    from factoryline.release_contract import verify_release_contract
    from test_continuation import _release_contract_fixture

    stage = _AssemblyStage(
        "forgeline", "forge", ["ship", "mobile"], "ship", "forgeline:ship", False, True
    )
    contract, _ = _release_contract_fixture(tmp_path, "mobile", [])
    assert verify_release_contract(tmp_path, "mobile", contract, set())["ok"]
    _write(tmp_path / "target_manifest.json", {"target_kind": "mobile"})
    issue = verify_release_contract(tmp_path, "mobile", contract, set())
    assert issue["marker"] == "RELEASE_CONTRACT_MOBILE_WORKFLOW_REQUIRED"
    report = {"stages": []}
    assert _assembly_release_evidence_blocked(tmp_path, "mobile", stage, report, Mock())
    assert report["halted_at"] == "forgeline:ship"
    assert report["stages"][0]["marker"] == issue["marker"]


def test_mobile_release_rejects_initialized_platform_drift(tmp_path):
    from factoryline.release_contract import _sha, verify_release_contract
    from test_continuation import _release_contract_fixture

    candidate, contract, evidence, _ = _mobile_release_workflow_fixture(tmp_path)
    setup = json.loads(candidate.read_bytes())
    setup["mobile_workflow"] = {"platform": "android", "framework": "native"}
    _write(candidate, setup)
    configured = _write(tmp_path / ".factory/appforge/release-candidate.json", setup)
    stage = "appforge:mobile-evidence"
    out = Path("mobile-proof.json")
    assert verify_mobile_evidence(tmp_path, candidate, contract, evidence, out)["ok"]
    policy, value = _release_contract_fixture(tmp_path, "mobile", [stage])
    value.pop("policy_digest")
    value["evidence"] = {stage: out.as_posix()}
    value["candidate"] = {
        "source_version": CANDIDATE["version"],
        "source_commit": CANDIDATE["source_commit"],
    }
    _write(policy, {**value, "policy_digest": _sha(value)})
    assert verify_release_contract(tmp_path, "mobile", policy, {stage})["ok"]
    setup["mobile_workflow"]["platform"] = "ios"
    _write(configured, setup)
    assert verify_release_contract(tmp_path, "mobile", policy, {stage})["marker"] == (
        "RELEASE_CONTRACT_MOBILE_WORKFLOW_REQUIRED"
    )


def test_mobile_evidence_normalizes_ios_android_and_store_gates(tmp_path: Path) -> None:
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    receipt = verify_mobile_evidence(
        tmp_path,
        candidate,
        contract,
        _evidence(tmp_path, contract),
        Path(".factory/appforge/mobile-evidence.json"),
    )
    assert receipt["ok"] is True
    assert receipt["marker"] == "APPFORGE_MOBILE_EVIDENCE_READY"
    assert set(receipt["contract"]["platforms"]) == {"android", "ios"}
    assert (
        mobile_evidence_projection(tmp_path)["latest"]["receipt_sha256"]
        == receipt["receipt_sha256"]
    )


def test_mobile_evidence_fails_closed_when_a_source_report_changes(
    tmp_path: Path,
) -> None:
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    evidence = _evidence(tmp_path, contract)
    (tmp_path / "exports" / "sentry.json").write_text("tampered", encoding="utf-8")
    receipt = verify_mobile_evidence(
        tmp_path,
        candidate,
        contract,
        evidence,
        Path(".factory/appforge/mobile-evidence-blocked.json"),
    )
    assert receipt["ok"] is False
    assert any(
        item["code"] == "APPFORGE_MOBILE_EVIDENCE_SOURCE_STALE"
        for item in receipt["findings"]
    )


def test_release_contract_rejects_mobile_evidence_for_another_commit(tmp_path):
    from factoryline.release_contract import _sha as policy_sha, verify_release_contract
    from test_continuation import _release_contract_fixture

    stage = "appforge:mobile-evidence"
    evidence = Path(".factory/appforge/mobile-evidence.json")
    candidate, mobile_contract = _candidate(tmp_path), _contract(tmp_path)
    receipt = verify_mobile_evidence(
        tmp_path,
        candidate,
        mobile_contract,
        _evidence(tmp_path, mobile_contract),
        evidence,
    )
    assert receipt["ok"]
    policy, raw = _release_contract_fixture(tmp_path, "mobile", [stage])
    core = {key: value for key, value in raw.items() if key != "policy_digest"}
    core.update(evidence={stage: evidence.as_posix()})

    def verify(commit):
        core["candidate"] = {"source_version": "1.0.0", "source_commit": commit}
        _write(policy, {**core, "policy_digest": policy_sha(core)})
        return verify_release_contract(tmp_path, "mobile", policy, {stage})

    correct = verify(CANDIDATE["source_commit"])
    assert correct["ok"], correct
    assert correct["external_evidence_sha256"] == {stage: receipt["receipt_sha256"]}
    wrong = verify("b" * 40)
    assert not wrong["ok"]
    assert wrong["marker"] == "RELEASE_CONTRACT_EVIDENCE_CANDIDATE_MISMATCH"
    _write(
        tmp_path / ".factory/appforge/release-candidate.json",
        {
            "schema": "factory.appforge.release-candidate.v1",
            "candidate": CANDIDATE,
            "mobile_workflow": {"platform": "android", "framework": "native"},
        },
    )
    strict = verify(CANDIDATE["source_commit"])
    assert strict["marker"] == "RELEASE_CONTRACT_MOBILE_WORKFLOW_REQUIRED"


def test_mobile_evidence_cli_exposes_the_same_candidate_bound_gate(
    tmp_path: Path, capsys
) -> None:
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    evidence = _evidence(tmp_path, contract)
    assert (
        main(
            [
                "revenue",
                "appforge-mobile-evidence",
                "--root",
                str(tmp_path),
                "--candidate",
                candidate.name,
                "--contract",
                contract.name,
                "--evidence",
                evidence.name,
                "--out",
                ".factory/appforge/cli-mobile-evidence.json",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["marker"] == "APPFORGE_MOBILE_EVIDENCE_READY"


def test_mobile_evidence_does_not_use_android_passes_for_missing_ios_checks(
    tmp_path: Path,
) -> None:
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    evidence = _evidence(tmp_path, contract)
    value = json.loads(evidence.read_text(encoding="utf-8"))
    value["reports"][0]["checks"] = {"build": "passed"}
    _write(evidence, value)
    receipt = verify_mobile_evidence(
        tmp_path, candidate, contract, evidence, Path("blocked.json")
    )
    assert receipt["ok"] is False
    assert any(
        "ios:ios_native lacks passed evidence" in item["detail"]
        for item in receipt["findings"]
    )


def test_mobile_evidence_does_not_use_ios_passes_for_missing_android_checks(tmp_path):
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    evidence = _evidence(tmp_path, contract)
    value = json.loads(evidence.read_bytes())
    value["reports"] = [
        report for report in value["reports"] if report["platforms"] != ["android"]
    ]
    _write(evidence, value)
    receipt = verify_mobile_evidence(
        tmp_path, candidate, contract, evidence, Path("blocked.json")
    )
    assert not receipt["ok"]
    assert any(
        item["code"] == "APPFORGE_MOBILE_EVIDENCE_ANDROID_TOOL_MISSING"
        for item in receipt["findings"]
    )


def test_mobile_evidence_rejects_failed_check_even_when_another_report_passes(
    tmp_path: Path,
) -> None:
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    evidence = _evidence(tmp_path, contract)
    value = json.loads(evidence.read_text(encoding="utf-8"))
    value["reports"][0]["checks"]["tests"] = "failed"
    _write(evidence, value)
    receipt = verify_mobile_evidence(
        tmp_path, candidate, contract, evidence, Path("blocked.json")
    )
    assert receipt["ok"] is False
    assert any(
        item["code"] == "APPFORGE_MOBILE_EVIDENCE_CHECK_FAILED"
        for item in receipt["findings"]
    )


def test_mobile_evidence_rejects_nonfinite_production_metrics(tmp_path: Path) -> None:
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    evidence = _evidence(tmp_path, contract)
    value = json.loads(evidence.read_text(encoding="utf-8"))
    value["reports"][-1]["production_signals"]["anr_rate"] = float("nan")
    # The evidence input itself cannot be serialized with NaN in a canonical
    # receipt; write a raw JSON literal to exercise the parser boundary.
    evidence.write_text(json.dumps(value, allow_nan=True), encoding="utf-8")
    receipt = verify_mobile_evidence(
        tmp_path, candidate, contract, evidence, Path("blocked.json")
    )
    assert receipt["ok"] is False
    assert any(
        item["code"] == "APPFORGE_MOBILE_EVIDENCE_REPORT_INVALID"
        for item in receipt["findings"]
    )


def test_mobile_evidence_projection_uses_newest_receipt_not_lexical_path(
    tmp_path: Path,
) -> None:
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    first = verify_mobile_evidence(
        tmp_path,
        candidate,
        contract,
        _evidence(tmp_path, contract),
        Path(".factory/appforge/z-old-mobile-evidence.json"),
    )
    second = verify_mobile_evidence(
        tmp_path,
        candidate,
        contract,
        _evidence(tmp_path, contract),
        Path(".factory/appforge/a-new-mobile-evidence.json"),
    )
    import os

    old = tmp_path / first["path"]
    new = tmp_path / second["path"]
    os.utime(old, ns=(1_000_000_000, 1_000_000_000))
    os.utime(new, ns=(2_000_000_000, 2_000_000_000))

    assert (
        mobile_evidence_projection(tmp_path)["latest"]["receipt_sha256"]
        == second["receipt_sha256"]
    )


def test_mobile_evidence_requires_local_build_and_signing_per_platform(
    tmp_path: Path,
) -> None:
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    evidence = _evidence(tmp_path, contract)
    value = json.loads(evidence.read_text(encoding="utf-8"))
    for report in value["reports"]:
        report["release_stages"] = {stage: "not_attempted" for stage in STAGES}
    _write(evidence, value)
    receipt = verify_mobile_evidence(
        tmp_path, candidate, contract, evidence, Path("blocked.json")
    )
    assert receipt["ok"] is False
    assert any("release stage build" in item["detail"] for item in receipt["findings"])


def test_mobile_evidence_requires_platform_native_tool_provenance(
    tmp_path: Path,
) -> None:
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    evidence = _evidence(tmp_path, contract)
    value = json.loads(evidence.read_text(encoding="utf-8"))
    value["reports"][0]["platforms"] = ["android"]
    value["reports"][1]["platforms"] = ["ios"]
    _write(evidence, value)
    receipt = verify_mobile_evidence(
        tmp_path, candidate, contract, evidence, Path("blocked.json")
    )
    assert receipt["ok"] is False
    assert any(
        item["code"]
        in {
            "APPFORGE_MOBILE_EVIDENCE_IOS_TOOL_MISSING",
            "APPFORGE_MOBILE_EVIDENCE_ANDROID_TOOL_MISSING",
        }
        for item in receipt["findings"]
    )


def test_mobile_projection_replays_receipt_and_masks_a_newer_forged_ready_value(
    tmp_path: Path,
) -> None:
    candidate, contract = _candidate(tmp_path), _contract(tmp_path)
    first = verify_mobile_evidence(
        tmp_path,
        candidate,
        contract,
        _evidence(tmp_path, contract),
        Path(".factory/appforge/old-mobile-evidence.json"),
    )
    forged = dict(first)
    forged["path"] = None
    forged["reports"] = []
    forged["receipt_sha256"] = _canonical_sha(
        {
            key: item
            for key, item in forged.items()
            if key not in {"receipt_sha256", "path"}
        }
    )
    forged.pop("path", None)
    newer = tmp_path / ".factory/appforge/new-mobile-evidence.json"
    _write(newer, forged)
    import os

    os.utime(tmp_path / first["path"], ns=(1_000_000_000, 1_000_000_000))
    os.utime(newer, ns=(2_000_000_000, 2_000_000_000))
    projection = mobile_evidence_projection(tmp_path)
    assert projection["latest"] is None
    assert projection["marker"] == "APPFORGE_MOBILE_EVIDENCE_REVIEW_REQUIRED"


def test_mobile_projection_fails_closed_on_non_object_receipt(tmp_path: Path) -> None:
    path = tmp_path / ".factory" / "appforge" / "malformed-mobile-evidence.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("[]", encoding="utf-8")

    projection = mobile_evidence_projection(tmp_path)

    assert projection["latest"] is None
    assert projection["invalid_count"] == 1
    assert projection["marker"] == "APPFORGE_MOBILE_EVIDENCE_REVIEW_REQUIRED"
