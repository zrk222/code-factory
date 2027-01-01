from __future__ import annotations

import hashlib
import json
from pathlib import Path
import pytest
from factoryline import appforge_native_surface as native
from factoryline.appforge_native_surface import (
    ANDROID_CONTRACT_SCHEMA,
    CONTRACT_SCHEMA,
    EVIDENCE_SCHEMA,
    build_android_app,
    create_surface_matrix,
    native_surface_projection,
    verify_native_surface,
)
from factoryline.cli import main
from factoryline.revenueforge import RevenueForgeError
import builtins
import errno
import subprocess
import sys
import struct
import zlib
import factoryline.appforge_submission_assurance as assurance_module
from factoryline import contract
from factoryline.app_review_gate import RULES, verify_app_review_readiness
from factoryline.appforge_store_media import verify_store_media
from factoryline.appforge_submission_assurance import (
    _pdf,
    submission_assurance_projection,
    verify_submission_assurance,
)
from factoryline.appforge_quality_audit import (
    CONDITIONAL_CHECKS,
    DESIGN_CHECKS,
    STACK_CHECKS,
    verify_quality_audit,
)
from factoryline.oracle_firewall import capture_intent_handoff, seal_oracle_contract
from factoryline.saas_proof import verify_saas_proof
from factoryline.saas_proof import _sha as _receipt_sha
from factoryline.appforge_native_surface import (
    surface_matrix_projection,
)
from factoryline.appforge_oracle import (
    appforge_oracle_projection,
    verify_appforge_oracle_authority,
)
from factoryline.appforge_submission_integrity import (
    CONTRACT_SCHEMA as CONTRACT_SCHEMA_appforge_oracle,
)
from factoryline.appforge_submission_integrity import (
    _sha,
    reconcile_capture_evidence,
    submission_integrity_projection,
    verify_submission_integrity,
)
import factoryline.appforge_release_rehearsal as rehearsal_module
from factoryline.appforge_evidence_kit import CANDIDATE_SCHEMA
from factoryline.appforge_release_rehearsal import (
    PROFILE_SCHEMA,
    ZEALOT_MANIFEST_SCHEMA,
    create_release_rehearsal,
    release_rehearsal_projection,
)
import re
import shutil
from factoryline.release_integrity import (
    FORGELINE_REASSESSMENT_VERSION,
    REASSESSMENT_SCHEMA,
    _source_snapshot_digest,
    release_integrity,
    render_release_integrity,
    review_regression_audit,
    _fresh_reassessment_date,
    _valid_reassessment_metrics,
)
from factoryline.release_route_integrity import release_route_checks
import factoryline.release_candidate as candidate
from scripts.verify_release_preflight import main as verify_release_preflight_main
from scripts.verify_release_preflight import verify as verify_release_preflight


# Consolidated tests from tests/test_appforge_submission_assurance.py

CANDIDATE = {
    "bundle_identifier": "app.example.calm",
    "version": "1.0",
    "build_number": "42",
    "source_commit": "abc123",
}


def _sha_appforge_native_surface(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _candidate(root: Path) -> Path:
    return _write(
        root / "candidate.json",
        {"schema": "factory.appforge.release-candidate.v1", "candidate": CANDIDATE},
    )


def _android_candidate(root: Path, **edits: str) -> Path:
    return _write(
        root / "candidate.json",
        {
            "schema": "factory.appforge.release-candidate.v1",
            "candidate": CANDIDATE | {"source_commit": "a" * 40} | edits,
        },
    )


@pytest.mark.parametrize(
    "edits",
    [
        {"bundle_identifier": "app.example; bad"},
        {"version": '1.0" broken'},
        {"build_number": "2100000001"},
    ],
)
def test_android_build_rejects_invalid_candidate(tmp_path, edits):
    output = tmp_path / "android"
    candidate = _android_candidate(tmp_path, **edits)
    with pytest.raises(RevenueForgeError, match="valid Android package"):
        build_android_app(tmp_path, candidate, output)
    assert not output.exists()


def test_android_build_rejects_invalid_source_commit(tmp_path):
    candidate = _android_candidate(tmp_path, source_commit="abc123")
    output = tmp_path / "android"
    with pytest.raises(RevenueForgeError, match="40-character source commit SHA"):
        build_android_app(tmp_path, candidate, output)
    assert not output.exists()


def test_android_build_preserves_existing_output(tmp_path):
    output = tmp_path / "android"
    original = _write(output / "original.json", {"data": "preserved"})
    with pytest.raises(RevenueForgeError, match="new Android build output"):
        build_android_app(tmp_path, _android_candidate(tmp_path), output)
    assert original.read_bytes() == b'{"data": "preserved"}'


def test_android_build_rejects_escaping_output(tmp_path):
    workspace = tmp_path / "repo"
    candidate = _android_candidate(workspace)
    output = tmp_path / "outside"
    with pytest.raises(RevenueForgeError, match="inside the workspace"):
        build_android_app(workspace, candidate, output)
    assert not output.exists()


def test_android_build_cleans_scratch_after_failed_verification(tmp_path, monkeypatch):
    candidate = _android_candidate(tmp_path)
    output = tmp_path / "android"
    monkeypatch.setattr(native, "_android_toolchain", lambda: {})
    monkeypatch.setattr(
        native, "_android_compile", lambda stage, *args: stage / "bad.apk"
    )

    def reject(*_args):
        raise RevenueForgeError("APPFORGE_ANDROID_BUILD_FAILED", "Invalid signature")

    monkeypatch.setattr(native, "_android_apk_readback", reject)
    with pytest.raises(RevenueForgeError, match="Invalid signature"):
        build_android_app(tmp_path, candidate, output)
    assert list(tmp_path.iterdir()) == [candidate]


def _contract(root: Path, source: Path) -> Path:
    return _write(
        root / "contract.json",
        {
            "schema": CONTRACT_SCHEMA,
            "candidate": CANDIDATE,
            "user_design_input_sha256": "a" * 64,
            "platforms": ["iphone", "ipad"],
            "source_files": [source.relative_to(root).as_posix()],
            "adaptive": {
                "iphone_navigation": "tabs_or_stack",
                "ipad_navigation": "split_or_sidebar",
                "independent_destination_paths": True,
                "hardcoded_screen_geometry_allowed": False,
            },
            "accessibility": {
                "dynamic_type": True,
                "reduce_motion": True,
                "reduce_transparency": True,
                "icon_labels": True,
            },
            "materials": {
                "system_components_preferred": True,
                "content_layer_glass_allowed": False,
                "max_custom_glass_controls": 1,
            },
            "storyboard": [
                {
                    "id": "iphone-home",
                    "platform": "iphone",
                    "journey": "first value",
                    "user_value": "understand today",
                },
                {
                    "id": "ipad-workspace",
                    "platform": "ipad",
                    "journey": "core workspace",
                    "user_value": "work with context",
                },
            ],
        },
    )


def _evidence(root: Path, contract: Path) -> Path:
    return _write(
        root / "evidence.json",
        {
            "schema": EVIDENCE_SCHEMA,
            "candidate": CANDIDATE,
            "contract_sha256": _sha_appforge_native_surface(contract.read_bytes()),
            "review": {
                "reviewed_by": "Design Owner",
                "confirmed_at": "2026-09-02T12:00:00Z",
                "adaptive_navigation": True,
                "accessibility_fallbacks": True,
                "material_hierarchy": True,
                "storyboard_truth": True,
            },
        },
    )


def _source(root: Path, text: str | None = None) -> Path:
    source = root / "App" / "HomeView.swift"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(
        text
        or """import SwiftUI
struct HomeView: View {
  @Environment(\\.dynamicTypeSize) private var typeSize
  @Environment(\\.accessibilityReduceMotion) private var reduceMotion
  @Environment(\\.accessibilityReduceTransparency) private var reduceTransparency
  var body: some View {
    NavigationSplitView { Text(\"Menu\") } detail: { Image(systemName: \"plus\").accessibilityLabel(\"Add\") }
  }
}
""",
        encoding="utf-8",
    )
    return source


def _android_fixture(root: Path, *, extra_manifest="", source_text=None) -> tuple:
    candidate = _candidate(root)
    source = root / "Home.kt"
    source.write_text(
        source_text
        or (
            "import androidx.compose.material3.MaterialTheme\n"
            'fun Home() = MaterialTheme { currentWindowAdaptiveInfo(); Icon(icon, contentDescription = "Add") }\n'
        ),
        encoding="utf-8",
    )
    manifest = root / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="app.example.calm" android:versionName="1.0" android:versionCode="42">'
        '<uses-permission android:name="android.permission.INTERNET"/>'
        '<application android:usesCleartextTraffic="false">'
        '<activity android:name=".MainActivity" android:exported="true"/>'
        f"{extra_manifest}</application></manifest>",
        encoding="utf-8",
    )
    platforms = ["android_phone", "android_tablet"]

    def artifact(path):
        return {
            "path": path.name,
            "sha256": _sha_appforge_native_surface(path.read_bytes()),
        }

    contract = _write(
        root / "android.json",
        {
            "schema": ANDROID_CONTRACT_SCHEMA,
            "candidate": CANDIDATE,
            "user_design_input_sha256": "a" * 64,
            "platforms": platforms,
            "source_files": [artifact(source)],
            "manifest": artifact(manifest),
            "allowed_permissions": ["android.permission.INTERNET"],
            "approved_exports": ["app.example.calm.MainActivity"],
            "storyboard": [
                {
                    "id": platform,
                    "platform": platform,
                    "journey": "home",
                    "user_value": "see status",
                }
                for platform in platforms
            ],
        },
    )
    return candidate, contract, _evidence(root, contract)


def test_android_native_surface_and_device_matrix_reject_stale_inputs(tmp_path):
    candidate, contract, evidence = _android_fixture(tmp_path)
    path = Path(".factory/appforge/native-surface-android.json")
    receipt = verify_native_surface(tmp_path, candidate, contract, evidence, path)
    assert receipt["ok"], receipt
    matrix = create_surface_matrix(tmp_path, candidate, path, Path("matrix.json"))
    assert {item["platform"] for item in matrix["scenarios"]} == {
        "android_phone",
        "android_tablet",
    }
    assert "TalkBack" in {item["configuration"] for item in matrix["scenarios"]}
    assert native_surface_projection(tmp_path)["current_count"] == 1
    (tmp_path / "Home.kt").write_text("fun Home() = Unit", encoding="utf-8")
    assert native_surface_projection(tmp_path)["current_count"] == 0
    with pytest.raises(RevenueForgeError, match="exact candidate"):
        create_surface_matrix(tmp_path, candidate, path, Path("stale-matrix.json"))
    with pytest.raises(RevenueForgeError, match="reviewed bytes"):
        verify_native_surface(
            tmp_path, candidate, contract, evidence, Path("stale.json")
        )


def test_android_native_surface_rejects_unapproved_exports_and_noncode_signals(
    tmp_path,
):
    paths = _android_fixture(
        tmp_path,
        extra_manifest='<service android:name=".PrivateService" android:exported="true"/>',
        source_text='/* nested /* currentWindowAdaptiveInfo() */ */\nval example = "contentDescription = label"\n',
    )
    receipt = verify_native_surface(tmp_path, *paths, Path("blocked.json"))
    assert receipt["marker"] == "APPFORGE_NATIVE_SURFACE_BLOCKED"
    assert {finding["code"] for finding in receipt["findings"]} == {
        "APPFORGE_ANDROID_EXPORT_UNAPPROVED",
        "APPFORGE_ANDROID_ADAPTIVE_SIGNAL_MISSING",
        "APPFORGE_ANDROID_ACCESSIBILITY_SIGNAL_MISSING",
        "APPFORGE_ANDROID_MATERIAL_SIGNAL_MISSING",
    }


def test_native_surface_binds_intent_source_platform_and_storyboard(
    tmp_path: Path,
) -> None:
    candidate = _candidate(tmp_path)
    source = _source(tmp_path)
    contract = _contract(tmp_path, source)
    evidence = _evidence(tmp_path, contract)
    receipt = verify_native_surface(
        tmp_path,
        candidate,
        contract,
        evidence,
        Path(".factory/appforge/native-surface.json"),
    )
    assert receipt["marker"] == "APPFORGE_NATIVE_SURFACE_READY"
    assert receipt["platforms"] == ["ipad", "iphone"]
    assert receipt["static_observations"][0]["path"] == "App/HomeView.swift"
    assert receipt["authority"]["apple_asset_download"] is False
    assert native_surface_projection(tmp_path)["current_count"] == 1


def test_native_surface_blocks_geometry_glass_and_icon_shortcuts(
    tmp_path: Path,
) -> None:
    candidate = _candidate(tmp_path)
    source = _source(
        tmp_path,
        """import SwiftUI
struct HomeView: View { var body: some View { Text(String(UIScreen.main.bounds.width)); Image(systemName: \"plus\"); Image(systemName: \"minus\").glassEffect() } }
""",
    )
    contract = _contract(tmp_path, source)
    evidence = _evidence(tmp_path, contract)
    receipt = verify_native_surface(
        tmp_path,
        candidate,
        contract,
        evidence,
        Path(".factory/appforge/native-surface.json"),
    )
    codes = {item["code"] for item in receipt["findings"]}
    assert receipt["marker"] == "APPFORGE_NATIVE_SURFACE_BLOCKED"
    assert {
        "APPFORGE_NATIVE_FIXED_SCREEN_GEOMETRY",
        "APPFORGE_NATIVE_ADAPTIVE_API_MISSING",
        "APPFORGE_NATIVE_ICON_LABEL_REVIEW_REQUIRED",
    } <= codes


def test_native_surface_blocks_when_required_accessibility_signals_are_absent(
    tmp_path: Path,
) -> None:
    candidate = _candidate(tmp_path)
    source = _source(
        tmp_path,
        'import SwiftUI\nstruct HomeView: View { var body: some View { NavigationSplitView { Text("Menu") } detail: { Text("Home") } } }\n',
    )
    contract = _contract(tmp_path, source)
    receipt = verify_native_surface(
        tmp_path,
        candidate,
        contract,
        _evidence(tmp_path, contract),
        Path(".factory/appforge/native-surface.json"),
    )
    assert receipt["ok"] is False
    assert (
        sum(
            item["code"] == "APPFORGE_NATIVE_ACCESSIBILITY_SIGNAL_MISSING"
            for item in receipt["findings"]
        )
        == 3
    )


def test_native_surface_preserves_an_existing_immutable_receipt(tmp_path: Path) -> None:
    candidate = _candidate(tmp_path)
    source = _source(tmp_path)
    contract = _contract(tmp_path, source)
    evidence = _evidence(tmp_path, contract)
    output = Path(".factory/appforge/native-surface.json")
    verify_native_surface(tmp_path, candidate, contract, evidence, output)
    with pytest.raises(RevenueForgeError) as raised:
        verify_native_surface(tmp_path, candidate, contract, evidence, output)
    assert raised.value.code == "APPFORGE_NATIVE_SURFACE_OUTPUT_COLLISION"


def test_native_surface_rejects_tampered_contract_binding_and_cli_round_trip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    candidate = _candidate(tmp_path)
    source = _source(tmp_path)
    contract = _contract(tmp_path, source)
    evidence = _evidence(tmp_path, contract)
    evidence_raw = json.loads(evidence.read_text(encoding="utf-8"))
    evidence_raw["contract_sha256"] = "0" * 64
    _write(evidence, evidence_raw)
    with pytest.raises(RevenueForgeError, match="exact native-surface contract"):
        verify_native_surface(
            tmp_path,
            candidate,
            contract,
            evidence,
            Path(".factory/appforge/native-surface.json"),
        )
    _evidence(tmp_path, contract)
    assert (
        main(
            [
                "revenue",
                "appforge-native-surface",
                "--root",
                str(tmp_path),
                "--candidate",
                "candidate.json",
                "--contract",
                "contract.json",
                "--evidence",
                "evidence.json",
                "--out",
                ".factory/appforge/cli-native-surface.json",
                "--json",
            ]
        )
        == 0
    )
    assert (
        json.loads(capsys.readouterr().out)["marker"] == "APPFORGE_NATIVE_SURFACE_READY"
    )


def test_native_surface_projection_excludes_tampered_receipt(tmp_path: Path) -> None:
    directory = tmp_path / ".factory" / "appforge"
    directory.mkdir(parents=True)
    (directory / "native-surface.json").write_text(
        json.dumps(
            {
                "schema": "factory.appforge.native-surface-receipt.v1",
                "receipt_sha256": "0" * 64,
            }
        ),
        encoding="utf-8",
    )
    projection = native_surface_projection(tmp_path)
    assert projection["current_count"] == 0
    assert projection["invalid_count"] == 1


CANDIDATE_appforge_submission_assurance = {
    "bundle_identifier": "com.example.assured",
    "version": "2.0.0",
    "build_number": "200",
    "source_commit": "b" * 40,
}


def _dossier_binding(root, path):
    return {
        "path": path.relative_to(root).as_posix(),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def _dossier_input(root, candidate, *, proof_path=None, previous=None):
    binaries = {"android": "e" * 64}
    lanes = {
        name: {
            "state": "missing",
            "candidate": candidate,
            "binaries": binaries,
            "artifact": None,
        }
        for name in assurance_module._DOSSIER_LANES
    }
    if proof_path:
        lanes["first_proof"].update(
            state="ready", artifact=_dossier_binding(root, proof_path)
        )
    return {
        "schema": assurance_module.DOSSIER_INPUT_SCHEMA,
        "candidate": candidate,
        "binaries": binaries,
        "lanes": lanes,
        "previous": _dossier_binding(root, previous) if previous else None,
    }


def test_dossier_rechecks_trusted_root_and_tracks_prior_ready_regression(
    tmp_path, capsys
):
    from factoryline import compat_sha

    proof = {
        "schema": "factory.first-proof.native.v1",
        "status": "CAUGHT",
        "candidate": CANDIDATE_appforge_submission_assurance,
    }
    proof_path = _write_appforge_submission_assurance(
        tmp_path / "proof.json", {**proof, "receipt_sha256": compat_sha(proof)}
    )
    old_input = _write_appforge_submission_assurance(
        tmp_path / "previous-input.json",
        _dossier_input(
            tmp_path, CANDIDATE_appforge_submission_assurance, proof_path=proof_path
        ),
    )
    old = tmp_path / "previous.json"
    initial = assurance_module.appforge_dossier(tmp_path, old_input, out=old)
    assert initial["lanes"]["first_proof"]["state"] == "ready"
    candidate = {
        **CANDIDATE_appforge_submission_assurance,
        "version": "2.1.0",
        "build_number": "201",
    }
    current_input = _write_appforge_submission_assurance(
        tmp_path / "dossier-input.json",
        _dossier_input(tmp_path, candidate, previous=old),
    )
    current = tmp_path / "dossier.json"
    sealed = assurance_module.appforge_dossier(tmp_path, current_input, out=current)
    assert sealed["previous_root_sha256"] == initial["root_sha256"]
    assert sealed["regressions"] == ["first_proof"]
    assert (
        main(
            [
                "appforge",
                "dossier",
                str(current),
                "--root",
                str(tmp_path),
                "--expected-root",
                sealed["root_sha256"],
                "--json",
            ]
        )
        == 1
    )
    replay = json.loads(capsys.readouterr().out)
    assert replay["marker"] == "APPFORGE_DOSSIER_REVIEW_REQUIRED"
    assert replay["verification"] == "trusted_merkle_root"
    with pytest.raises(RevenueForgeError, match="independently trusted Merkle root"):
        assurance_module.appforge_dossier(tmp_path, current, expected_root="0" * 64)
    with pytest.raises(RevenueForgeError, match="verified Sigstore signature"):
        assurance_module.appforge_dossier(
            tmp_path,
            current,
            cert_identity="release@example.invalid",
            cert_oidc_issuer="https://issuer.example.invalid",
        )
    _write_appforge_submission_assurance(old, {"unexpected": "changed"})
    with pytest.raises(RevenueForgeError, match="committed bytes"):
        assurance_module.appforge_dossier(
            tmp_path, current, expected_root=sealed["root_sha256"]
        )


def test_ready_dossier_verifies_after_relocation(tmp_path, capsys):
    import shutil

    from factoryline import compat_sha
    from factoryline.appforge_mobile_evidence import verify_mobile_evidence
    from factoryline.cli_studio import _run_decisions
    from factoryline.release_contract import _sha as policy_sha
    from factoryline.specforge_promotion import _sha as spec_sha
    from factoryline.studio import _decisions_in_force
    from test_appforge_mobile_evidence import (
        CANDIDATE as MOBILE,
        _mobile_release_workflow_fixture,
    )
    from test_continuation import _release_contract_fixture

    if shutil.which("hsf") is None:
        pytest.skip("native HSF is required to compile the dossier fixture")
    root = tmp_path / "publisher"
    root.mkdir()
    candidate, contract, evidence, _ = _mobile_release_workflow_fixture(root)
    mobile = Path(".factory/appforge/mobile-evidence.json")
    assert verify_mobile_evidence(root, candidate, contract, evidence, mobile)["ok"]
    policy, raw = _release_contract_fixture(
        root, "mobile-release", ["appforge:mobile-evidence"]
    )
    raw.pop("policy_digest")
    raw.update(
        candidate={
            "source_commit": MOBILE["source_commit"],
            "source_version": MOBILE["version"],
        },
        evidence={"appforge:mobile-evidence": mobile.as_posix()},
    )
    _write_appforge_submission_assurance(
        policy, {**raw, "policy_digest": policy_sha(raw)}
    )
    demo = Path(__file__).resolve().parents[1] / "examples/decision-tables"
    shutil.copytree(demo, root / "examples/decision-tables")
    assert _run_decisions(root, None) == 0
    capsys.readouterr()
    hsf = _decisions_in_force(root)[0]
    spec = json.loads((root / "spec.json").read_bytes())
    proof = {"schema": "factory.first-proof.native.v1", "status": "CAUGHT"}
    saas = {
        "schema": assurance_module.SAAS_PROOF_SCHEMA,
        "verdict": "verified",
        "release_candidate": MOBILE,
    }
    lane_paths = {
        "mobile": root / mobile,
        "release_contract": policy,
        "hsf": root / hsf["receipt"],
        "specline": root / "spec.json",
        "forgeline": _write_appforge_submission_assurance(
            root / "forge.json",
            {
                "schema": "factory.forgeline.delivery-state.v1",
                "state": "verified",
                "intent_sha256": spec_sha(spec["intent"]),
                "gates": dict.fromkeys(spec["required_gates"], True),
            },
        ),
        "first_proof": _write_appforge_submission_assurance(
            root / "proof.json", {**proof, "receipt_sha256": compat_sha(proof)}
        ),
        "saas": _write_appforge_submission_assurance(
            root / "saas.json", {**saas, "receipt_sha256": _receipt_sha(saas)}
        ),
        "prestige": _write_appforge_submission_assurance(
            root / "design.json",
            {
                "schema": "factory.prestige-workflow.v1",
                "passed": True,
                "findings": [],
                "source_challenge": {"passed": True},
            },
        ),
        "factoryline_sarif": _write_appforge_submission_assurance(
            root / "audit.sarif",
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Code Factory"}},
                        "properties": {"state": "PASS", "verdict": "PASS"},
                        "invocations": [{"executionSuccessful": True}],
                        "results": [],
                    }
                ],
            },
        ),
    }
    binaries = {"android": _dossier_binding(root, root / "release.apk")["sha256"]}
    draft = _dossier_input(root, MOBILE)
    draft.update(
        binaries=binaries,
        lanes={
            name: {
                "candidate": MOBILE,
                "binaries": binaries,
                "state": "ready",
                "artifact": _dossier_binding(root, path),
            }
            for name, path in lane_paths.items()
        },
    )
    _write_appforge_submission_assurance(root / "input.json", draft)
    sealed = assurance_module.appforge_dossier(
        root, Path("input.json"), out=Path("dossier.json")
    )
    assert not sealed["ok"]
    assert sealed["lanes"]["prestige"]["state"] == "blocked"
    relocated = tmp_path / "recipient"
    shutil.copytree(root, relocated)
    checked = assurance_module.appforge_dossier(
        relocated, Path("dossier.json"), expected_root=sealed["root_sha256"]
    )
    assert checked["marker"] == "APPFORGE_DOSSIER_REVIEW_REQUIRED"
    (relocated / "release.apk").write_bytes(b"tampered")
    with pytest.raises(RevenueForgeError, match="evidence or continuity differs"):
        assurance_module.appforge_dossier(
            relocated, Path("dossier.json"), expected_root=sealed["root_sha256"]
        )


def _prestige_packet_inputs(root, binaries):
    design = _write_appforge_submission_assurance(
        root / "compiled-design.json",
        {
            "schema": "factory.appforge.design-director.v1",
            "marker": "APPFORGE_DESIGN_CONTRACT_COMPILED",
            "brief_sha256": "e" * 64,
            "prestige_selected_rules": ["reduce-motion"],
        },
    )
    binding = {
        "candidate": CANDIDATE_appforge_submission_assurance,
        "binaries": binaries,
        "design_contract_sha256": _sha_appforge_submission_assurance(design),
    }
    capture = _write_appforge_submission_assurance(
        root / "native-motion-export.json", {"event": "reduce motion enabled"}
    )
    observation = _write_appforge_submission_assurance(
        root / "motion.json",
        {
            "schema": assurance_module.MOBILE_PRESTIGE_OBSERVATION_SCHEMA,
            **binding,
            "rule": "reduce-motion",
            "status": "Pass",
            "artifact": _dossier_binding(root, capture),
        },
    )
    report = {
        "schema": assurance_module.MOBILE_PRESTIGE_SCHEMA,
        **binding,
        "user_design_input_sha256": "e" * 64,
        "selected_rules": ["reduce-motion"],
        "rules": {
            "reduce-motion": {
                "status": "Pass",
                "evidence": _dossier_binding(root, observation),
            }
        },
    }
    return design, observation, report


def test_submission_packet_replays_store_quality_privacy_and_matrix(
    tmp_path, monkeypatch
):
    from factoryline import appforge_device_reality, appforge_mobile_evidence

    _, _, audit = _journey_case(tmp_path)
    assert audit()["ok"]
    _media(tmp_path)
    binaries = {"ios": "a" * 64, "android": "b" * 64}
    for name in ("media-contract.json", "media-evidence.json"):
        path = tmp_path / name
        _write_appforge_submission_assurance(
            path, {**json.loads(path.read_bytes()), "intent_sha256": "e" * 64}
        )
    for name in ("media-evidence.json", "quality-evidence.json"):
        path = tmp_path / name
        _write_appforge_submission_assurance(
            path, {**json.loads(path.read_bytes()), "binaries": binaries}
        )
    design, _, report = _prestige_packet_inputs(tmp_path, binaries)
    prestige = _write_appforge_submission_assurance(tmp_path / "prestige.json", report)
    privacy = _write_appforge_submission_assurance(
        tmp_path / "mobile.json",
        {
            "receipt_sha256": "c" * 64,
            "reports": [
                {
                    "platforms": [name],
                    "binary_sha256": pin,
                    "artifact_binding": "VERIFIED_ARTIFACT_BINDING",
                }
                for name, pin in binaries.items()
            ],
        },
    )
    matrix = _write_appforge_submission_assurance(
        tmp_path / "matrix.json", {"test": "matrix fixture"}
    )
    monkeypatch.setattr(
        appforge_mobile_evidence,
        "_bound_contract",
        lambda *_: {
            "candidate_reports_required": True,
            "user_design_input_sha256": "e" * 64,
        },
    )
    monkeypatch.setattr(
        appforge_mobile_evidence,
        "verify_mobile_evidence_receipt",
        lambda *_: {
            "ok": True,
            "candidate": CANDIDATE_appforge_submission_assurance,
            "receipt_sha256": "c" * 64,
        },
    )
    matrix_result = {
        "ok": True,
        "candidate": CANDIDATE_appforge_submission_assurance,
        "matrix_sha256": _sha_appforge_submission_assurance(matrix),
        "receipt_sha256": "d" * 64,
        "platforms": {name: {"artifact_sha256": pin} for name, pin in binaries.items()},
    }
    monkeypatch.setattr(
        appforge_device_reality,
        "verify_physical_release_matrix",
        lambda *_, **__: matrix_result,
    )
    paths = {
        "design": design,
        "prestige": prestige,
        "privacy": privacy,
        "matrix": matrix,
        "store_contract": tmp_path / "media-contract.json",
        "store_evidence": tmp_path / "media-evidence.json",
        "quality_contract": tmp_path / "quality-contract.json",
        "quality_evidence": tmp_path / "quality-evidence.json",
    }
    manifest = _write_appforge_submission_assurance(
        tmp_path / "packet-input.json",
        {
            "schema": assurance_module.SUBMISSION_PACKET_INPUT_SCHEMA,
            "candidate": CANDIDATE_appforge_submission_assurance,
            "binaries": binaries,
            "billing_policy_sha256": None,
            "evidence": {
                name: _dossier_binding(tmp_path, path) for name, path in paths.items()
            },
        },
    )
    out = Path("packet.json")
    seal = assurance_module.appforge_submission_packet(tmp_path, manifest, out=out)
    assert seal["design_sha256"] == _sha_appforge_submission_assurance(design)
    assert seal["authority"]["submission"] is False
    pin = seal["root_sha256"]
    original = (tmp_path / out).read_bytes()
    verified = assurance_module.appforge_submission_packet(
        tmp_path, out, expected_root=pin
    )
    assert verified["marker"] == "APPFORGE_SUBMISSION_PACKET_VERIFIED"
    assert (tmp_path / out).read_bytes() == original
    with pytest.raises(RevenueForgeError, match="independently trusted"):
        assurance_module.appforge_submission_packet(tmp_path, out)
    draft = _dossier_input(tmp_path, CANDIDATE_appforge_submission_assurance)
    draft["binaries"] = binaries
    for lane in draft["lanes"].values():
        lane["binaries"] = binaries
    draft["lanes"]["prestige"].update(
        state="ready", artifact=_dossier_binding(tmp_path, prestige)
    )
    draft["submission_packet"] = {
        **_dossier_binding(tmp_path, tmp_path / out),
        "expected_root": pin,
    }
    dossier_input = _write_appforge_submission_assurance(
        tmp_path / "dossier-input.json", draft
    )
    dossier_path = Path("dossier.json")
    dossier = assurance_module.appforge_dossier(
        tmp_path, dossier_input, out=dossier_path
    )
    assert not dossier["ok"] and dossier["lanes"]["prestige"]["state"] == "ready"
    replay = assurance_module.appforge_dossier(
        tmp_path, dossier_path, expected_root=dossier["root_sha256"]
    )
    assert replay["lanes"]["prestige"]["state"] == "ready"
    trace_path = paths["quality_evidence"]
    trace_bytes = trace_path.read_bytes()
    changed = json.loads(trace_bytes)
    changed["onboarding"][4]["interaction_count"] = 4
    _write_appforge_submission_assurance(trace_path, changed)
    with pytest.raises(RevenueForgeError):
        assurance_module.appforge_submission_packet(tmp_path, out, expected_root=pin)
    trace_path.write_bytes(trace_bytes)
    matrix_result["platforms"]["ios"]["artifact_sha256"] = "f" * 64
    with pytest.raises(RevenueForgeError, match="exact platform binaries"):
        assurance_module.appforge_submission_packet(tmp_path, out, expected_root=pin)
    matrix_result["platforms"]["ios"]["artifact_sha256"] = binaries["ios"]
    quality_artifact = next((tmp_path / "quality-artifacts").iterdir())
    content = quality_artifact.read_bytes()
    quality_artifact.write_bytes(b"stale")
    with pytest.raises(RevenueForgeError, match="quality gate did not pass"):
        assurance_module.appforge_submission_packet(tmp_path, out, expected_root=pin)
    quality_artifact.write_bytes(content)
    (tmp_path / "media" / "launch.png").write_bytes(b"stale")
    with pytest.raises(RevenueForgeError, match="store gate did not pass"):
        assurance_module.appforge_submission_packet(tmp_path, out, expected_root=pin)


def test_mobile_prestige_rejects_empty_capture_with_matching_hash(tmp_path):
    binaries = {"ios": "a" * 64, "android": "b" * 64}
    design, observation, report = _prestige_packet_inputs(tmp_path, binaries)
    capture = tmp_path / "native-motion-export.json"
    capture.write_bytes(b"")
    row = json.loads(observation.read_bytes())
    row["artifact"] = _dossier_binding(tmp_path, capture)
    _write_appforge_submission_assurance(observation, row)
    report["rules"]["reduce-motion"]["evidence"] = _dossier_binding(
        tmp_path, observation
    )
    with pytest.raises(RevenueForgeError, match="empty"):
        assurance_module._verify_mobile_prestige(
            tmp_path,
            report,
            json.loads(design.read_bytes()),
            _sha_appforge_submission_assurance(design),
            CANDIDATE_appforge_submission_assurance,
            binaries,
            None,
        )


def test_mobile_prestige_requires_passing_observation_or_current_trusted_waiver(
    tmp_path,
):
    from factoryline.enterprise_receipts import generate_key_material, sign_payload

    pytest.importorskip("cryptography")
    binaries = {"ios": "a" * 64, "android": "b" * 64}
    design, observation, report = _prestige_packet_inputs(tmp_path, binaries)
    compiled = json.loads(design.read_bytes())
    verify = assurance_module._verify_mobile_prestige
    rule = report["rules"]["reduce-motion"]
    original = json.loads(observation.read_bytes())
    _write_appforge_submission_assurance(observation, {**original, "status": "Fail"})
    rule["evidence"] = _dossier_binding(tmp_path, observation)
    with pytest.raises(RevenueForgeError, match="observation does not pass"):
        verify(
            tmp_path,
            report,
            compiled,
            _sha_appforge_submission_assurance(design),
            CANDIDATE_appforge_submission_assurance,
            binaries,
            None,
        )
    keys = tmp_path / "keys"
    generate_key_material(
        out_dir=keys, keyid="approver", identity="qa", issuer="offline"
    )
    trust_path = keys / "trust-root.json"
    trust = json.loads(trust_path.read_bytes())
    trust["keys"][0]["roles"] = ["prestige_waiver_approver"]
    _write_appforge_submission_assurance(trust_path, trust)
    report["waiver_trust_root"] = _dossier_binding(tmp_path, trust_path)
    waiver = {
        "schema": assurance_module.PRESTIGE_WAIVER_SCHEMA,
        "candidate": CANDIDATE_appforge_submission_assurance,
        "binaries": binaries,
        "design_contract_sha256": _sha_appforge_submission_assurance(design),
        "rule": "reduce-motion",
        "evidence": rule["evidence"],
        "issued_at": "2020-01-01T00:00:00Z",
        "expires_at": "2099-01-01T00:00:00Z",
        "reason": "Approved for the fixed demonstration build.",
    }
    rule["status"] = "Waived"
    for expiry, rejection in (
        (waiver["expires_at"], None),
        (waiver["issued_at"], "current"),
    ):
        signed = sign_payload(
            {**waiver, "expires_at": expiry},
            payload_type=assurance_module.PRESTIGE_WAIVER_TYPE,
            private_key_path=keys / "approver.private.pem",
            keyid="approver",
            identity="qa",
            issuer="offline",
        )
        rule["waiver"] = _dossier_binding(
            tmp_path,
            _write_appforge_submission_assurance(tmp_path / "waiver.json", signed),
        )
        with pytest.raises(RevenueForgeError, match="independently pinned"):
            verify(
                tmp_path,
                report,
                compiled,
                _sha_appforge_submission_assurance(design),
                CANDIDATE_appforge_submission_assurance,
                binaries,
                "0" * 64,
            )
        if rejection:
            with pytest.raises(RevenueForgeError, match=rejection):
                verify(
                    tmp_path,
                    report,
                    compiled,
                    _sha_appforge_submission_assurance(design),
                    CANDIDATE_appforge_submission_assurance,
                    binaries,
                    _sha_appforge_submission_assurance(trust_path),
                )
        else:
            audit = verify(
                tmp_path,
                report,
                compiled,
                _sha_appforge_submission_assurance(design),
                CANDIDATE_appforge_submission_assurance,
                binaries,
                _sha_appforge_submission_assurance(trust_path),
            )
            assert audit["reduce-motion"] == {
                "signer": "qa",
                "issuer": "offline",
                "reason": waiver["reason"],
                "issued_at": waiver["issued_at"],
                "expires_at": expiry,
                "payload_sha256": signed["payload_sha256"],
            }


def test_appforge_outcomes_retain_unobserved_rows_and_rejection_misses(tmp_path):
    positive, missed, pending = "a" * 64, "b" * 64, "c" * 64
    plan = _write_appforge_submission_assurance(
        tmp_path / "plan.json",
        {
            "schema": assurance_module.OUTCOME_PLAN_SCHEMA,
            "predictions": {positive: True, missed: False, pending: True},
        },
    )
    digest = _dossier_binding(tmp_path, plan)["sha256"]
    labels = _write_appforge_submission_assurance(
        tmp_path / "labels.json",
        {
            "schema": assurance_module.OUTCOME_LABELS_SCHEMA,
            "plan_sha256": digest,
            "outcomes": {
                key: {"consent": True, "outcome": "rejected", "guidelines": ["2.1"]}
                for key in (positive, missed)
            },
        },
    )
    result = assurance_module.evaluate_appforge_outcomes(tmp_path, plan, labels, digest)
    assert result["registered"] == 3 and result["unobserved"] == 1
    assert result["recall"] == {"numerator": 1, "denominator": 2}
    assert result["missed_dossier_roots"] == [missed]
    with pytest.raises(RevenueForgeError, match="preregistered bytes"):
        assurance_module.evaluate_appforge_outcomes(tmp_path, plan, labels, "0" * 64)


AGENT = {
    "schema": "factory.agent-identity.v1",
    "subject": "assurance-owner",
    "provider": "local",
    "model": "declared-model",
}


def _write_appforge_submission_assurance(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _png(
    path: Path, width: int, height: int, *, color_type: int = 2, seed: bytes = b"\x00"
) -> Path:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    channels = 4 if color_type == 6 else 3
    raw = b"\x00" + (seed * width * channels)
    value = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value)
    return path


def _sha_appforge_submission_assurance(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_submission_assurance_core_imports_without_pdf_extra() -> None:
    script = """
import builtins
original = builtins.__import__
def guarded(name, *args, **kwargs):
    if name == 'reportlab' or name.startswith('reportlab.'):
        raise ImportError('blocked optional dependency')
    return original(name, *args, **kwargs)
builtins.__import__ = guarded
import factoryline.appforge_submission_assurance
"""
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr


def test_pdf_generation_reports_actionable_missing_extra(
    tmp_path: Path, monkeypatch
) -> None:
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name == "reportlab" or name.startswith("reportlab."):
            raise ImportError("blocked optional dependency")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    with pytest.raises(RevenueForgeError) as error:
        _pdf(tmp_path / "dossier.pdf", {})
    assert error.value.code == "APPFORGE_ASSURANCE_PDF_DEPENDENCY_MISSING"
    assert "factoryline-code-factory[pdf]" in str(error.value)


def _app_review(tmp_path: Path) -> Path:
    conditional = [key for key, _, mode, _, _ in RULES if mode == "conditional"]
    applicability = {
        key: {
            "status": "required",
            "reviewed_by": "Release Owner",
            "rationale": "This capability is present in the reviewed candidate.",
        }
        for key in conditional
    }
    contract = _write_appforge_submission_assurance(
        tmp_path / "review-contract.json",
        {
            "candidate": CANDIDATE_appforge_submission_assurance,
            "applicability": applicability,
        },
    )
    evidence = _write_appforge_submission_assurance(
        tmp_path / "review-evidence.json",
        {
            "candidate": CANDIDATE_appforge_submission_assurance,
            "checks": {key: True for key, _, _, _, _ in RULES},
        },
    )
    verify_app_review_readiness(
        tmp_path, contract, evidence, Path(".factory/appforge/app-review.json")
    )
    return tmp_path / ".factory/appforge/app-review.json"


def _media(tmp_path: Path) -> Path:
    first, second = (
        _png(tmp_path / "media" / "launch.png", 10, 20),
        _png(tmp_path / "media" / "value.png", 10, 20, seed=b"\x01"),
    )
    intent = "a" * 64
    contract = _write_appforge_submission_assurance(
        tmp_path / "media-contract.json",
        {
            "schema": "factory.appforge.store-media-contract.v1",
            "candidate": CANDIDATE_appforge_submission_assurance,
            "intent_sha256": intent,
            "require_no_alpha": True,
            "media_sets": [
                {
                    "id": "iphone",
                    "min_count": 2,
                    "max_count": 2,
                    "accepted_dimensions": [{"width": 10, "height": 20}],
                    "required_journeys": ["launch", "value"],
                    "allowed_capture_sources": ["physical_device"],
                }
            ],
        },
    )
    evidence = _write_appforge_submission_assurance(
        tmp_path / "media-evidence.json",
        {
            "schema": "factory.appforge.store-media-evidence.v1",
            "candidate": CANDIDATE_appforge_submission_assurance,
            "intent_sha256": intent,
            "review": {
                "representative_confirmed_by": "Design Owner",
                "storyboard_confirmed_by": "Product Owner",
                "confirmed_at": "2026-08-31T12:00:00Z",
            },
            "captures": [
                {
                    "id": "launch",
                    "set_id": "iphone",
                    "path": "media/launch.png",
                    "sha256": _sha_appforge_submission_assurance(first),
                    "route": "/",
                    "journey": "launch",
                    "capture_source": "physical_device",
                },
                {
                    "id": "value",
                    "set_id": "iphone",
                    "path": "media/value.png",
                    "sha256": _sha_appforge_submission_assurance(second),
                    "route": "/value",
                    "journey": "value",
                    "capture_source": "physical_device",
                },
            ],
        },
    )
    verify_store_media(
        tmp_path, contract, evidence, Path(".factory/appforge/store-media.json")
    )
    return tmp_path / ".factory/appforge/store-media.json"


def test_completed_fastlane_return_replays_exact_store_media(tmp_path):
    from factoryline.appforge_eas import PROVIDER_RETURN_SCHEMA, verify_provider_return
    from factoryline.appforge_evidence_kit import CANDIDATE_SCHEMA
    from factoryline.appforge_fastlane_capture import create_fastlane_capture_contract
    from factoryline.revenueforge import RevenueForgeError
    from test_appforge_design import (
        _contract as capture_contract,
        _fastlane_sources,
        _receipts as capture_receipts,
        _sha as capture_hash,
    )

    _media(tmp_path)
    candidate = _write_appforge_submission_assurance(
        tmp_path / "candidate.json",
        {
            "schema": CANDIDATE_SCHEMA,
            "candidate": CANDIDATE_appforge_submission_assurance,
        },
    )
    matrix, story, _ = capture_receipts(
        tmp_path, CANDIDATE_appforge_submission_assurance
    )
    scenes = [
        {"set_id": "iphone", "capture_id": name, "journey": name}
        for name in ("launch", "value")
    ]
    story_content = json.loads(story.read_bytes())
    story_content["scenes"] = scenes
    story_content.pop("receipt_sha256")
    _write_appforge_submission_assurance(
        story, {**story_content, "receipt_sha256": capture_hash(story_content)}
    )
    _fastlane_sources(tmp_path, ["01-Launch", "02-Value"])
    sealed = tmp_path / "fastlane-return-preflight.json"
    preflight = create_fastlane_capture_contract(
        tmp_path,
        candidate,
        matrix,
        story,
        capture_contract(
            tmp_path, CANDIDATE_appforge_submission_assurance, matrix, story, scenes
        ),
        sealed,
    )
    binary = tmp_path / "app.ipa"
    binary.write_bytes(b"fixture build")

    def ref(path):
        return {
            "path": path.relative_to(tmp_path).as_posix(),
            "sha256": _sha_appforge_submission_assurance(path),
        }

    returned = _write_appforge_submission_assurance(
        tmp_path / "return.json",
        {
            "schema": PROVIDER_RETURN_SCHEMA,
            "candidate": CANDIDATE_appforge_submission_assurance,
            "provider": "fastlane",
            "platform": "ios",
            "status": "completed",
            "run_id": "fixture-fastlane",
            "preflight_sha256": _sha_appforge_submission_assurance(sealed),
            "identity": {"capture_mode": preflight["capture_mode"]},
            "binary": ref(binary),
            "artifacts": {
                "media_contract": ref(tmp_path / "media-contract.json"),
                "media_evidence": ref(tmp_path / "media-evidence.json"),
            },
        },
    )

    def check():
        return verify_provider_return(
            tmp_path,
            CANDIDATE_appforge_submission_assurance,
            "fastlane:ios",
            ref(sealed),
            ref(returned),
            verified={},
            binaries={"ios": _sha_appforge_submission_assurance(binary)},
        )

    assert check()["state"] == "BOUND"
    (tmp_path / "media/value.png").write_bytes(b"changed")
    with pytest.raises(RevenueForgeError, match="exact Fastlane scene set"):
        check()


def _saas(tmp_path: Path) -> Path:
    types = [
        "auth_success",
        "authorization_bound",
        "checkout_completed",
        "webhook_verified",
        "entitlement_granted",
        "feature_access",
    ]
    events = [
        {
            "id": f"e{index}",
            "provider_event_id": f"provider-{index}",
            "sequence": index,
            "type": event_type,
            "subject": "user",
            "tenant": "tenant",
            "role": "member",
            "sku": "pro",
            "entitlement": "pro",
            "verified": True,
            "issuer": "https://issuer.example"
            if event_type == "auth_success"
            else None,
            "audience": "app" if event_type == "auth_success" else None,
            "token_active": True if event_type == "auth_success" else None,
        }
        for index, event_type in enumerate(types, 1)
    ]
    contract = _write_appforge_submission_assurance(
        tmp_path / "saas-contract.json",
        {
            "schema": "factory.saas-proof.contract.v1",
            "app_id": "assured",
            "release_candidate": CANDIDATE_appforge_submission_assurance,
            "provider": {
                "name": "oidc",
                "protocol": "oidc",
                "flow": "authorization_code_pkce",
                "issuer": "https://issuer.example",
                "audience": "app",
                "pkce_required": True,
                "claims": {"subject": "sub", "tenant": "tenant", "roles": "roles"},
            },
            "promises": [{"id": "pro", "sku": "pro", "entitlement": "pro"}],
        },
    )
    evidence = _write_appforge_submission_assurance(
        tmp_path / "saas-evidence.json",
        {
            "schema": "factory.saas-proof.evidence.v1",
            "app_id": "assured",
            "build_id": "200",
            "release_candidate": CANDIDATE_appforge_submission_assurance,
            "events": events,
        },
    )
    verify_saas_proof(
        tmp_path, contract, evidence, Path(".factory/saas-proof/latest.json")
    )
    return tmp_path / ".factory/saas-proof/latest.json"


def _assurance_contract(tmp_path: Path) -> Path:
    authority = _oracle_authority(tmp_path)
    return _write_appforge_submission_assurance(
        tmp_path / "assurance-contract.json",
        {
            "schema": "factory.appforge.submission-assurance-contract.v1",
            "candidate": CANDIDATE_appforge_submission_assurance,
            "reviewer_packet": {
                "support_url": "https://example.com/support",
                "privacy_url": "https://example.com/privacy",
                "review_notes_sha256": "c" * 64,
                "reviewer_access_instructions_sha256": "d" * 64,
                "approved_by": "Release Owner",
                "approved_at": "2026-08-31T12:00:00Z",
            },
            "oracle_authority": {
                "required": True,
                "path": authority.relative_to(tmp_path).as_posix(),
            },
        },
    )


def _oracle_authority(tmp_path: Path) -> Path:
    intent = tmp_path / "original-intent.md"
    policy = tmp_path / "sources" / "apple-policy.md"
    intent.write_text(
        "The app must restore eligible subscriptions safely.", encoding="utf-8"
    )
    policy.parent.mkdir(parents=True, exist_ok=True)
    policy.write_text("Trusted policy snapshot.", encoding="utf-8")
    handoff = capture_intent_handoff(
        tmp_path,
        intent,
        AGENT,
        "appforge-assurance",
        Path(".factory/oracles/handoffs/appforge-assurance.json"),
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

    contract = _write_appforge_submission_assurance(
        tmp_path / "oracle-contract-input.json",
        {
            "schema": "factory.oracle-contract-input.v1",
            "id": "appforge-assurance",
            "version": 1,
            "approved_by": "Release Owner",
            "approval_rationale": "The owner reviewed policy, intent, and the submission candidate.",
            "scope_paths": ["."],
            "handoff": handoff["path"],
            "sources": [
                {
                    "id": "apple-policy",
                    "origin": "trusted_source",
                    "path": "sources/apple-policy.md",
                }
            ],
            "requirements": [rule("restore", "Restore works for an eligible user.")],
            "forbidden_behaviors": [
                rule("double-charge", "Restore does not create another charge.")
            ],
            "gates": [
                rule(
                    "accessibility",
                    "Accessibility review is complete.",
                    comparison="present",
                    value=True,
                )
            ],
            "exceptions": [
                {
                    "id": "offline",
                    "statement": "Offline recovery needs future review.",
                    "origin": "human_confirmed",
                    "effect": "advisory",
                    "source_id": "original-intent",
                    "critical": False,
                }
            ],
            "negative_cases": [rule("expired", "Expired access cannot restore.")],
            "invariants": [rule("candidate", "Evidence stays candidate-bound.")],
            "tests": [
                rule(
                    "restore-test",
                    "Restore test fails if expired access is accepted.",
                    path="tests/test_restore.py",
                )
            ],
        },
    )
    sealed = seal_oracle_contract(
        tmp_path, contract, Path(".factory/oracles/contracts/appforge-assurance.json")
    )
    return _write_appforge_submission_assurance(
        tmp_path / "oracle-authority.json",
        {
            "schema": "factory.appforge.oracle-authority.v1",
            "contract_path": sealed["path"],
            "candidate": CANDIDATE_appforge_submission_assurance,
            "policy_sources": [{"source_id": "apple-policy"}],
            "human_reviewer": "Release Owner",
        },
    )


def _quality(tmp_path: Path) -> Path:
    intent = "e" * 64
    contract = _write_appforge_submission_assurance(
        tmp_path / "quality-contract.json",
        {
            "schema": "factory.appforge.quality-audit-contract.v1",
            "candidate": CANDIDATE_appforge_submission_assurance,
            "user_design_input_sha256": intent,
            "conditional": {
                check: {
                    "status": "required",
                    "reviewed_by": "Release Owner",
                    "rationale": "The reviewed candidate includes subscriptions and restoration.",
                }
                for check in CONDITIONAL_CHECKS
            },
        },
    )
    checks = []
    for index, check_id in enumerate(
        (*DESIGN_CHECKS, *STACK_CHECKS, *CONDITIONAL_CHECKS)
    ):
        artifact = tmp_path / "quality-artifacts" / f"{index:02d}-{check_id}.txt"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text(f"passed {check_id}\n", encoding="utf-8")
        checks.append(
            {
                "id": check_id,
                "status": "passed",
                "artifact_path": artifact.relative_to(tmp_path).as_posix(),
                "artifact_sha256": _sha_appforge_submission_assurance(artifact),
                "performed_by": "Release Owner",
                "performed_at": "2026-08-31T12:00:00Z",
            }
        )
    evidence = _write_appforge_submission_assurance(
        tmp_path / "quality-evidence.json",
        {
            "schema": "factory.appforge.quality-audit-evidence.v1",
            "candidate": CANDIDATE_appforge_submission_assurance,
            "user_design_input_sha256": intent,
            "design_review": {
                "reviewed_by": "Design Owner",
                "reviewed_at": "2026-08-31T12:00:00Z",
                "user_design_input_considered": True,
                "storyboard_sha256": "f" * 64,
            },
            "checks": checks,
        },
    )
    verify_quality_audit(
        tmp_path, contract, evidence, Path(".factory/appforge/quality-audit.json")
    )
    return tmp_path / ".factory/appforge/quality-audit.json"


def _disable_hard_links(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(*_args: object) -> None:
        raise OSError(errno.ENOTSUP, "hard links are unavailable")

    monkeypatch.setattr(contract.os, "link", unavailable)


@pytest.mark.parametrize("hard_links", [True, False])
def test_submission_dossier_only_emits_markdown_and_pdf_after_all_build_bound_gates_pass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    hard_links: bool,
) -> None:
    if not hard_links:
        _disable_hard_links(monkeypatch)
    receipt = verify_submission_assurance(
        tmp_path,
        _assurance_contract(tmp_path),
        _app_review(tmp_path),
        _media(tmp_path),
        _saas(tmp_path),
        _quality(tmp_path),
        Path(".factory/appforge/submission-assurance.json"),
        Path(".factory/appforge/reports"),
    )
    assert receipt["marker"] == "APPFORGE_SUBMISSION_DOSSIER_READY"
    assert receipt["ok"] is True
    assert len(receipt["audit"]) == 5
    markdown = tmp_path / receipt["reports"]["markdown"]
    pdf = tmp_path / receipt["reports"]["pdf"]
    assert "Audited and passed" in markdown.read_text(encoding="utf-8")
    assert CANDIDATE_appforge_submission_assurance[
        "bundle_identifier"
    ] in markdown.read_text(encoding="utf-8")
    assert pdf.read_bytes().startswith(b"%PDF-")
    saved = json.loads((tmp_path / receipt["path"]).read_bytes())
    assurance_module.verify_current_submission_assurance(
        tmp_path, saved, CANDIDATE_appforge_submission_assurance
    )


def test_report_failure_cannot_unlock_rehearsal_and_can_retry_same_paths(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from factoryline.appforge_evidence_kit import CANDIDATE_SCHEMA

    dossier = Path(".factory/appforge/submission-assurance.json")
    reports = Path(".factory/appforge/reports")
    quality = _quality(tmp_path)
    candidate = _write_appforge_submission_assurance(
        tmp_path / "candidate.json",
        {
            "schema": CANDIDATE_SCHEMA,
            "candidate": CANDIDATE_appforge_submission_assurance,
        },
    )
    profile = _profile(tmp_path, CANDIDATE_appforge_submission_assurance)
    assure = [
        "revenue",
        "submission-assurance",
        "--root",
        str(tmp_path),
        "--contract",
        str(_assurance_contract(tmp_path)),
        "--app-review",
        str(_app_review(tmp_path)),
        "--store-media",
        str(_media(tmp_path)),
        "--saas-proof",
        str(_saas(tmp_path)),
        "--quality-audit",
        str(quality),
        "--out",
        str(dossier),
        "--report-dir",
        str(reports),
        "--json",
    ]
    rehearse = [
        "revenue",
        "appforge-rehearse",
        "--root",
        str(tmp_path),
        "--candidate",
        str(candidate),
        "--submission-assurance",
        str(dossier),
        "--profile",
        str(profile),
        "--json",
    ]
    status = ["revenue", "appforge-status", "--root", str(tmp_path), "--json"]

    def fail_pdf(path: Path, _receipt: dict) -> None:
        path.write_bytes(b"interrupted")
        raise OSError("simulated PDF render failure")

    with monkeypatch.context() as patch:
        patch.setattr(assurance_module, "_pdf", fail_pdf)
        assert main(assure) == 2
        assert "simulated PDF render failure" in capsys.readouterr().err
    assert not (tmp_path / dossier).exists()
    assert not list((tmp_path / reports).glob("*"))
    assert main(rehearse) == 2
    capsys.readouterr()

    assert main(assure) == 0
    ready = json.loads(capsys.readouterr().out)
    assert ready["marker"] == "APPFORGE_SUBMISSION_DOSSIER_READY"
    assert len(ready["reports"]) == 2
    assert main(status) == 0
    assert json.loads(capsys.readouterr().out)["submission_assurance"]["latest"]["ok"]

    original = quality.read_bytes()
    failed = json.loads(original)
    failed.update(marker="APPFORGE_QUALITY_AUDIT_BLOCKED", ok=False)
    failed.pop("receipt_sha256")
    _write_appforge_submission_assurance(
        quality, {**failed, "receipt_sha256": _receipt_sha(failed)}
    )
    assert main(rehearse) == 2
    error = json.loads(capsys.readouterr().err)
    assert "UX, accessibility, and full-stack audit" in error["message"]
    assert "submission-assurance" in error["message"]
    assert main(status) == 0
    stale = json.loads(capsys.readouterr().out)["submission_assurance"]
    assert stale["latest"] is None
    assert (
        "UX, accessibility, and full-stack audit"
        in stale["blockers"][str(dossier.as_posix())]
    )

    quality.write_bytes(original)
    assert main(rehearse) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["external_ready_count"] == 0
    assert result["authority"]["execution"] is False
    assert main(status) == 0
    assert (
        json.loads(capsys.readouterr().out)["release_rehearsal"]["current_count"] == 1
    )

    (tmp_path / ready["reports"]["pdf"]).unlink()
    assert main(status) == 0
    projections = json.loads(capsys.readouterr().out)
    assert (
        "PDF report"
        in projections["submission_assurance"]["blockers"][dossier.as_posix()]
    )
    assert projections["release_rehearsal"]["current_count"] == 0
    assert main(rehearse) == 2
    assert "PDF report" in json.loads(capsys.readouterr().err)["message"]

    replacement = dossier.with_name("submission-assurance-retry.json")
    assure[assure.index("--out") + 1] = str(replacement)
    assure[assure.index("--report-dir") + 1] = str(reports / "retry")
    assert main(assure) == 0
    capsys.readouterr()
    assert main(status) == 0
    assert (
        json.loads(capsys.readouterr().out)["submission_assurance"]["latest"]["path"]
        == replacement.as_posix()
    )


@pytest.mark.parametrize("hard_links", [True, False])
def test_submission_dossier_blocks_candidate_mismatch_without_emitting_final_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    hard_links: bool,
) -> None:
    if not hard_links:
        _disable_hard_links(monkeypatch)
    saas = _saas(tmp_path)
    value = json.loads(saas.read_text(encoding="utf-8"))
    value["release_candidate"]["build_number"] = "wrong"
    value["receipt_sha256"] = _receipt_sha(
        {key: item for key, item in value.items() if key != "receipt_sha256"}
    )
    saas.write_text(json.dumps(value), encoding="utf-8")
    receipt = verify_submission_assurance(
        tmp_path,
        _assurance_contract(tmp_path),
        _app_review(tmp_path),
        _media(tmp_path),
        saas,
        _quality(tmp_path),
        Path(".factory/appforge/submission-assurance.json"),
        Path(".factory/appforge/reports"),
    )
    assert receipt["marker"] == "APPFORGE_SUBMISSION_DOSSIER_BLOCKED"
    assert receipt["ok"] is False
    assert any(
        item["code"] == "APPFORGE_ASSURANCE_CANDIDATE_MISMATCH"
        for item in receipt["findings"]
    )
    assert not (tmp_path / ".factory/appforge/reports").exists()


def test_portable_publication_does_not_replace_an_existing_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _disable_hard_links(monkeypatch)
    target = tmp_path / "receipt.json"
    target.write_bytes(b"existing dossier")
    with pytest.raises(RevenueForgeError) as error:
        assurance_module._atomic_json(target, {"ok": True}, exclusive=True)
    assert error.value.code == "APPFORGE_ASSURANCE_OUTPUT_EXISTS"
    assert target.read_bytes() == b"existing dossier"
    assert list(tmp_path.iterdir()) == [target]


def test_submission_dossier_fails_closed_when_the_contract_requires_oracle_authority(
    tmp_path: Path,
) -> None:
    contract = _assurance_contract(tmp_path)
    payload = json.loads(contract.read_text(encoding="utf-8"))
    payload["oracle_authority"] = {
        "required": True,
        "path": "missing-oracle-authority.json",
    }
    contract.write_text(json.dumps(payload), encoding="utf-8")

    receipt = verify_submission_assurance(
        tmp_path,
        contract,
        _app_review(tmp_path),
        _media(tmp_path),
        _saas(tmp_path),
        _quality(tmp_path),
        Path(".factory/appforge/submission-assurance.json"),
        Path(".factory/appforge/reports"),
    )

    assert receipt["ok"] is False
    assert receipt["marker"] == "APPFORGE_SUBMISSION_DOSSIER_BLOCKED"
    assert any(item["gate"] == "Oracle authority" for item in receipt["findings"])
    assert any(
        item["code"] == "APPFORGE_ORACLE_INPUT_UNAVAILABLE"
        for item in receipt["findings"]
    )


def test_submission_dossier_binds_each_audit_digest_to_its_referenced_receipt(
    tmp_path: Path,
) -> None:
    contract = _assurance_contract(tmp_path)
    payload = json.loads(contract.read_text(encoding="utf-8"))
    contract.write_text(json.dumps(payload), encoding="utf-8")

    receipt = verify_submission_assurance(
        tmp_path,
        contract,
        _app_review(tmp_path),
        _media(tmp_path),
        _saas(tmp_path),
        _quality(tmp_path),
        Path(".factory/appforge/submission-assurance.json"),
        Path(".factory/appforge/reports"),
    )

    assert receipt["ok"] is True
    for item in receipt["audit"]:
        evidence = json.loads(
            (tmp_path / item["receipt_path"]).read_text(encoding="utf-8")
        )
        assert evidence["receipt_sha256"] == item["receipt_sha256"]
    oracle = receipt["oracle_authority"]
    oracle_audit = next(
        item for item in receipt["audit"] if item["name"] == "Oracle authority"
    )
    assert oracle_audit["receipt_path"] == oracle["path"]
    assert oracle_audit["receipt_sha256"] == oracle["receipt_sha256"]
    assert oracle["path"] != oracle["source_path"]
    assert (
        oracle["source_sha256"]
        == hashlib.sha256((tmp_path / oracle["source_path"]).read_bytes()).hexdigest()
    )


def test_store_media_rejects_truncated_or_alpha_pngs(tmp_path: Path) -> None:
    valid = _media(tmp_path)
    assert json.loads(valid.read_text(encoding="utf-8"))["ok"] is True
    alpha = _png(tmp_path / "media" / "alpha.png", 10, 20, color_type=6)
    evidence = json.loads(
        (tmp_path / "media-evidence.json").read_text(encoding="utf-8")
    )
    evidence["captures"][0].update(
        {"path": "media/alpha.png", "sha256": _sha_appforge_submission_assurance(alpha)}
    )
    _write_appforge_submission_assurance(tmp_path / "alpha-evidence.json", evidence)
    receipt = verify_store_media(
        tmp_path,
        tmp_path / "media-contract.json",
        tmp_path / "alpha-evidence.json",
        Path(".factory/appforge/alpha.json"),
    )
    assert receipt["ok"] is False
    assert any(
        item["code"] == "APPFORGE_MEDIA_ALPHA_REJECTED" for item in receipt["findings"]
    )


def test_store_media_hash_and_metadata_share_one_bounded_file_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from factoryline import appforge_store_media

    _media(tmp_path)
    reads: list[Path] = []
    original = Path.open

    def count_reads(path, mode="r", *args, **kwargs):
        if path.suffix == ".png" and mode == "rb":
            reads.append(path)
        return original(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", count_reads)
    contract = tmp_path / "media-contract.json"
    evidence = tmp_path / "media-evidence.json"
    ready = verify_store_media(
        tmp_path, contract, evidence, Path("verified-media.json")
    )
    assert ready["ok"] is True
    assert len(reads) == len(set(reads)) == 2

    monkeypatch.setattr(appforge_store_media, "MAX_MEDIA_BYTES", 8)
    blocked = verify_store_media(
        tmp_path, contract, evidence, Path("oversize-media.json")
    )
    assert blocked["ok"] is False
    assert any(
        item["code"] == "APPFORGE_MEDIA_FILE_TOO_LARGE" for item in blocked["findings"]
    )


def _journey_case(tmp_path):
    _quality(tmp_path)
    contract_path = tmp_path / "quality-contract.json"
    evidence_path = tmp_path / "quality-evidence.json"
    policy = json.loads(contract_path.read_bytes())
    evidence = json.loads(evidence_path.read_bytes())
    offer = dict(
        sku="monthly", currency="USD", price_minor=899, trial_days=5, period="month"
    )
    steps = [
        "install",
        "OB1_hook_viewed",
        "OB2_problem_selected",
        "OB3_solution_experienced",
        "first_true_action",
        "signup_completed",
        "OB4_socialproof_viewed",
        "OB5_paywall_presented",
        "free_trial_start",
        "purchase",
        "OB6_referral_prompted",
    ]
    policy["onboarding"] = dict(steps=steps, max_interactions=3, offer=offer)
    events = [dict(event=name, at_ms=i * 800) for i, name in enumerate(steps)]
    events[3]["completed_success"] = True
    events[4]["interaction_count"] = 3
    events[9]["at_ms"] = events[8]["at_ms"] + 5 * 86_400_000
    events[10]["at_ms"] = events[9]["at_ms"] + 800
    for i in (7, 8, 9):
        events[i]["offer"] = offer.copy()
    evidence["onboarding"] = events

    def audit():
        _write_appforge_submission_assurance(contract_path, policy)
        _write_appforge_submission_assurance(evidence_path, evidence)
        return verify_quality_audit(tmp_path, contract_path, evidence_path, None)

    return policy, evidence, audit


def test_onboarding_trace_binds_value_timing_and_offer(tmp_path):
    policy, evidence, audit = _journey_case(tmp_path)
    ready = audit()
    assert ready["ok"] and ready["onboarding"]["time_to_value_ms"] == 3200
    assert ready["onboarding"]["interactions"] == 3
    assert ready["onboarding"]["milestones"] == 11
    assert ready == audit()
    evidence["onboarding"][4]["at_ms"] += 1
    assert audit()["receipt_sha256"] != ready["receipt_sha256"]
    policy["onboarding"]["steps"] = policy["onboarding"]["steps"][:5]
    del policy["onboarding"]["offer"]
    evidence["onboarding"] = evidence["onboarding"][:5]
    assert audit()["ok"]
    del evidence["onboarding"]
    assert not audit()["ok"]
    del policy["onboarding"]
    legacy = audit()
    assert legacy["ok"] and "onboarding" not in legacy


@pytest.mark.parametrize(
    "index,field,value",
    [
        (0, "at_ms", True),
        (1, "at_ms", -1),
        (1, "at_ms", 0),
        (2, "event", "install"),
        (3, "completed_success", 1),
        (4, "interaction_count", 4),
        (4, "interaction_count", False),
        (4, "at_ms", 2000),
        (5, "event", "purchase"),
        (5, "email", "private@example.invalid"),
        (7, "offer", None),
        (8, "trial_days", 6),
        (9, "at_ms", 6400 + 5 * 86_400_000 - 1),
        (9, "price_minor", 899.0),
        (9, "currency", "GBP"),
        (9, "transaction_id", "private-transaction"),
        (10, "event", []),
    ],
)
def test_onboarding_invalid_events_block_without_disclosure(
    tmp_path, index, field, value
):
    _, evidence, audit = _journey_case(tmp_path)
    row = evidence["onboarding"][index]
    if field in {"trial_days", "price_minor", "currency"}:
        row = row["offer"]
    row[field] = value
    report = audit()
    assert not report["ok"] and "onboarding" not in report
    assert report["findings"][0]["code"] == "APPFORGE_ONBOARDING_INVALID"
    assert "private-" not in json.dumps(report) and "private@" not in json.dumps(report)


def test_onboarding_policy_cannot_authorize_bad_sequence_or_skip_purchase_proof(
    tmp_path,
):
    policy, evidence, audit = _journey_case(tmp_path)
    trace = evidence["onboarding"]
    steps = policy["onboarding"]["steps"]
    steps[4], steps[5] = steps[5], steps[4]
    trace[4], trace[5] = trace[5], trace[4]
    trace[4]["at_ms"], trace[5]["at_ms"] = 3200, 4000
    assert not audit()["ok"]
    policy, evidence, audit = _journey_case(tmp_path)
    policy["conditional"]["purchase_and_restore"]["status"] = "not_applicable"
    evidence["checks"] = [
        x for x in evidence["checks"] if x["id"] != "purchase_and_restore"
    ]
    assert not audit()["ok"]
    del policy["onboarding"]
    assert not audit()["ok"]


def test_onboarding_trial_and_purchase_require_observed_terms(tmp_path):
    policy, evidence, audit = _journey_case(tmp_path)
    del policy["onboarding"]["steps"][9:]
    del evidence["onboarding"][9:]
    receipt = audit()
    assert receipt["ok"] and "purchase" not in receipt["onboarding"]["observed_steps"]
    policy["onboarding"]["steps"].pop()
    evidence["onboarding"].pop()
    assert not audit()["ok"]
    policy, evidence, audit = _journey_case(tmp_path)
    del policy["onboarding"]["steps"][8]
    del evidence["onboarding"][8]
    assert not audit()["ok"]
    policy["onboarding"]["offer"]["trial_days"] = 0
    for event in evidence["onboarding"]:
        if "offer" in event:
            event["offer"]["trial_days"] = 0
    assert audit()["ok"]


def test_onboarding_checks_stay_bound_to_the_validated_bytes(tmp_path, monkeypatch):
    from factoryline import appforge_quality_audit as quality

    _, _, audit = _journey_case(tmp_path)
    expected = audit()
    original = quality._collect_check_evidence

    def replace_after_read(*args):
        for filename in ("quality-contract.json", "quality-evidence.json"):
            (tmp_path / filename).write_bytes(b"{}")
        return original(*args)

    monkeypatch.setattr(quality, "_collect_check_evidence", replace_after_read)
    assert audit() == expected
    assert expected["evidence_sha256"] != hashlib.sha256(b"{}").hexdigest()


def test_onboarding_trace_bound_before_row_validation(tmp_path, monkeypatch):
    from factoryline import appforge_device_reality as device

    _, evidence, audit = _journey_case(tmp_path)
    evidence["onboarding"].append({"event": "purchase"})

    def unexpected(*args):
        pytest.fail("Oversized trace reached per-event validation")

    monkeypatch.setattr(device, "_journey_step", unexpected)
    assert not audit()["ok"]


def test_onboarding_offline_replay_no_external_authority(tmp_path):
    _, _, audit = _journey_case(tmp_path)
    result = audit()
    assert result["ok"] and all(flag is False for flag in result["authority"].values())
    assert result["onboarding"]["observed_steps"][-1] == "OB6_referral_prompted"
    assert "sku" not in json.dumps(result["onboarding"])


def test_onboarding_cli_rejects_then_recovers_without_network(
    tmp_path, capsys, monkeypatch
):
    import socket

    def unexpected(*args, **kwargs):
        pytest.fail("Unexpected outbound connection")

    monkeypatch.setattr(socket.socket, "connect", unexpected)
    policy, evidence, audit = _journey_case(tmp_path)
    args = [
        "appforge",
        "quality-audit",
        "--root",
        str(tmp_path),
        "--contract",
        "quality-contract.json",
        "--evidence",
        "quality-evidence.json",
        "--json",
    ]
    policy["onboarding"]["max_interactions"] = 2
    assert not audit()["ok"]
    assert main(args) == 1
    failed = json.loads(capsys.readouterr().out)
    assert failed["marker"] == "APPFORGE_QUALITY_AUDIT_BLOCKED"
    evidence["onboarding"][4]["interaction_count"] = 2
    assert audit()["ok"]
    assert main(args) == 0
    saved = json.loads(capsys.readouterr().out)
    assert saved["onboarding"]["interactions"] == 2
    assert saved["authority"]["app_review_submit"] is False
    assert saved["receipt_sha256"] != failed["receipt_sha256"]
    assert main(args[:-1]) == 0
    assert "First value in 3200 ms after 2 interactions" in capsys.readouterr().out


def test_onboarding_never_replaces_accessibility_or_build_checks(tmp_path):
    _, evidence, audit = _journey_case(tmp_path)
    original = evidence["candidate"]["build_number"]
    evidence["candidate"]["build_number"] = "8888"
    assert not audit()["ok"]
    evidence["candidate"]["build_number"] = original
    evidence["checks"] = [
        check
        for check in evidence["checks"]
        if check["id"] != "accessibility_common_task_matrix"
    ]
    blocked = audit()
    assert not blocked["ok"] and "onboarding" not in blocked


def test_quality_audit_rejects_missing_user_design_confirmation_and_unbound_artifact(
    tmp_path: Path,
) -> None:
    _quality(tmp_path)
    evidence_path = tmp_path / "quality-evidence.json"
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    evidence["design_review"]["user_design_input_considered"] = False
    evidence["checks"][0]["artifact_sha256"] = "0" * 64
    _write_appforge_submission_assurance(
        tmp_path / "quality-invalid-evidence.json", evidence
    )
    receipt = verify_quality_audit(
        tmp_path,
        tmp_path / "quality-contract.json",
        tmp_path / "quality-invalid-evidence.json",
        Path(".factory/appforge/quality-invalid.json"),
    )
    destination = tmp_path / ".factory/appforge/quality-invalid.json"
    assert destination.is_file()
    assert receipt["path"] == destination.relative_to(tmp_path).as_posix()
    saved = json.loads(destination.read_text(encoding="utf-8"))
    assert {**saved, "path": receipt["path"]} == receipt
    assert (
        verify_quality_audit(
            tmp_path,
            tmp_path / "quality-contract.json",
            tmp_path / "quality-invalid-evidence.json",
            None,
        )
        == saved
    )
    assert receipt["marker"] == "APPFORGE_QUALITY_AUDIT_BLOCKED"
    assert {item["code"] for item in receipt["findings"]} == {
        "APPFORGE_QUALITY_USER_DESIGN_UNCONFIRMED",
        "APPFORGE_QUALITY_ARTIFACT_HASH_MISMATCH",
    }
    policy, journey, audit = _journey_case(tmp_path)
    assert audit()["ok"]
    del journey["onboarding"]
    missing = audit()
    assert not missing["ok"]
    assert [f["code"] for f in missing["findings"]] == ["APPFORGE_ONBOARDING_INVALID"]
    del policy["onboarding"]
    assert audit()["ok"]


def test_submission_projection_fails_closed_on_non_object_receipt(
    tmp_path: Path,
) -> None:
    path = tmp_path / ".factory" / "appforge" / "submission-assurance-malformed.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("[]", encoding="utf-8")

    projection = submission_assurance_projection(tmp_path)

    assert projection["latest"] is None
    assert projection["invalid_count"] == 1
    assert projection["marker"] == "APPFORGE_SUBMISSION_ASSURANCE_REVIEW_REQUIRED"


def test_surface_matrix_expands_the_exact_ready_native_surface_receipt(
    tmp_path: Path, capsys
) -> None:
    candidate = _candidate(tmp_path)
    source = _source(tmp_path)
    contract = _contract(tmp_path, source)
    evidence = _evidence(tmp_path, contract)
    verify_native_surface(
        tmp_path,
        candidate,
        contract,
        evidence,
        Path(".factory/appforge/native-surface.json"),
    )

    receipt = create_surface_matrix(
        tmp_path,
        candidate,
        Path(".factory/appforge/native-surface.json"),
        Path(".factory/appforge/surface-matrix.json"),
    )

    assert receipt["marker"] == "APPFORGE_SURFACE_MATRIX_WRITTEN"
    assert {item["configuration"] for item in receipt["scenarios"]} >= {
        "Split View / compact width",
        "Dynamic Type accessibility size",
        "VoiceOver",
    }
    assert all(
        item["required_evidence"] == "supervised physical-device capture"
        for item in receipt["scenarios"]
    )
    assert receipt["authority"]["device_access"] is False
    assert surface_matrix_projection(tmp_path)["current_count"] == 1
    assert (
        main(
            [
                "revenue",
                "appforge-surface-matrix",
                "--root",
                str(tmp_path),
                "--candidate",
                "candidate.json",
                "--native-surface",
                ".factory/appforge/native-surface.json",
                "--out",
                ".factory/appforge/cli-surface-matrix.json",
                "--json",
            ]
        )
        == 0
    )
    assert "APPFORGE_SURFACE_MATRIX_WRITTEN" in capsys.readouterr().out


def test_surface_matrix_rejects_unsealed_or_mismatched_native_surface(
    tmp_path: Path,
) -> None:
    candidate = _candidate(tmp_path)
    bad = tmp_path / "native.json"
    bad.write_text(
        json.dumps(
            {
                "schema": "factory.appforge.native-surface-receipt.v1",
                "marker": "APPFORGE_NATIVE_SURFACE_READY",
                "candidate": {},
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(RevenueForgeError, match="hash-valid, ready"):
        create_surface_matrix(
            tmp_path, candidate, bad, Path(".factory/appforge/surface-matrix.json")
        )


def test_surface_matrix_projection_excludes_tampered_receipt(tmp_path: Path) -> None:
    directory = tmp_path / ".factory" / "appforge"
    directory.mkdir(parents=True)
    (directory / "surface-matrix.json").write_text(
        json.dumps(
            {
                "schema": "factory.appforge.surface-matrix-receipt.v1",
                "receipt_sha256": "0" * 64,
            }
        ),
        encoding="utf-8",
    )
    projection = surface_matrix_projection(tmp_path)
    assert projection["current_count"] == 0
    assert projection["invalid_count"] == 1


# Consolidated tests from tests/test_appforge_submission_assurance.py

AGENT_appforge_oracle = {
    "schema": "factory.agent-identity.v1",
    "subject": "builder-alpha",
    "provider": "local",
    "model": "model-a",
}
CANDIDATE_appforge_oracle = {
    "bundle_identifier": "app.example.calm",
    "version": "1.0",
    "build_number": "42",
    "source_commit": "a" * 40,
}


@pytest.mark.parametrize("value", [[], None, 7, "receipt", True])
def test_projection_rejects_non_objects(tmp_path, value):
    _write_appforge_oracle(
        tmp_path / ".factory/appforge/bad-oracle-authority.json", value
    )
    result = appforge_oracle_projection(tmp_path)
    assert result["invalid_count"] == 1 and result["current_count"] == 0


@pytest.mark.parametrize("source", ["authority.json", "sources/apple-policy.md"])
def test_projection_rejects_changed_authority_sources(tmp_path, source):
    authority = _authority(tmp_path, _contract_appforge_oracle(tmp_path))
    verify_appforge_oracle_authority(
        tmp_path, authority, out=Path(".factory/appforge/oracle-authority.json")
    )
    (tmp_path / source).write_text("changed", encoding="utf-8")
    assert appforge_oracle_projection(tmp_path)["invalid_count"] == 1


def test_projection_rejects_oversized_receipt(tmp_path):
    path = tmp_path / ".factory/appforge/large-oracle-authority.json"
    path.parent.mkdir(parents=True)
    path.write_text(" " * 1_048_577)
    assert appforge_oracle_projection(tmp_path)["invalid_count"] == 1


def _write_appforge_oracle(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def _contract_appforge_oracle(root: Path) -> Path:
    original = root / "original.md"
    policy = root / "sources/apple-policy.md"
    original.write_text(
        "The app must make subscription restore clear and safe.", encoding="utf-8"
    )
    policy.parent.mkdir(parents=True, exist_ok=True)
    policy.write_text("Source-backed review policy snapshot.", encoding="utf-8")
    handoff = capture_intent_handoff(
        root,
        original,
        AGENT_appforge_oracle,
        "appforge-intake",
        Path(".factory/oracles/handoffs/appforge.json"),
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

    source = _write_appforge_oracle(
        root / "oracle-input.json",
        {
            "schema": "factory.oracle-contract-input.v1",
            "id": "appforge-review",
            "version": 1,
            "approved_by": "Release Owner",
            "approval_rationale": "The release owner checked user intent, policy source, and the candidate review gates.",
            "scope_paths": ["."],
            "handoff": handoff["path"],
            "sources": [
                {
                    "id": "apple-policy",
                    "origin": "trusted_source",
                    "path": "sources/apple-policy.md",
                }
            ],
            "requirements": [rule("restore", "Restore works for an entitled user.")],
            "forbidden_behaviors": [
                rule("double-charge", "Restore does not create a charge.")
            ],
            "gates": [
                rule(
                    "accessibility",
                    "Accessibility review is complete.",
                    comparison="present",
                    value=True,
                )
            ],
            "exceptions": [
                {
                    "id": "offline-note",
                    "statement": "Offline recovery needs a named future review.",
                    "origin": "human_confirmed",
                    "effect": "advisory",
                    "source_id": "original-intent",
                    "critical": False,
                }
            ],
            "negative_cases": [
                rule("expired", "Expired entitlements cannot restore access.")
            ],
            "invariants": [
                rule("candidate", "Evidence stays bound to the exact candidate.")
            ],
            "tests": [
                rule(
                    "restore-test",
                    "Restore test must fail when expired access is accepted.",
                    path="tests/test_restore.py",
                )
            ],
        },
    )
    return (
        root
        / seal_oracle_contract(
            root, source, Path(".factory/oracles/contracts/appforge.json")
        )["path"]
    )


def _authority(
    root: Path, contract: Path, candidate: dict[str, str] = CANDIDATE_appforge_oracle
) -> Path:
    return _write_appforge_oracle(
        root / "authority.json",
        {
            "schema": "factory.appforge.oracle-authority.v1",
            "contract_path": contract.relative_to(root).as_posix(),
            "candidate": candidate,
            "policy_sources": [{"source_id": "apple-policy"}],
            "human_reviewer": "Release Owner",
        },
    )


def test_appforge_authority_binds_candidate_and_named_policy_source(
    tmp_path: Path,
) -> None:
    receipt = verify_appforge_oracle_authority(
        tmp_path,
        _authority(tmp_path, _contract_appforge_oracle(tmp_path)),
        candidate=CANDIDATE_appforge_oracle,
        out=Path(".factory/appforge/oracle-authority.json"),
    )

    assert receipt["ok"] is True
    assert receipt["marker"] == "APPFORGE_ORACLE_AUTHORITY_READY"
    assert receipt["policy_sources"][0]["source_id"] == "apple-policy"
    assert appforge_oracle_projection(tmp_path)["current_count"] == 1


def test_appforge_authority_fails_closed_when_candidate_or_policy_authority_changes(
    tmp_path: Path,
) -> None:
    contract = _contract_appforge_oracle(tmp_path)
    receipt = verify_appforge_oracle_authority(
        tmp_path,
        _authority(tmp_path, contract),
        candidate={**CANDIDATE_appforge_oracle, "build_number": "43"},
    )

    assert receipt["ok"] is False
    assert receipt["marker"] == "APPFORGE_ORACLE_AUTHORITY_BLOCKED"
    assert any(
        item["code"] == "APPFORGE_ORACLE_CANDIDATE_MISMATCH"
        for item in receipt["findings"]
    )


def test_capture_reconciliation_accepts_complete_current_file_mapping(
    tmp_path: Path,
) -> None:
    candidate_path, candidate = _candidate_appforge_oracle(tmp_path)
    contract = _submission_contract(candidate)
    verify_submission_integrity(
        tmp_path,
        candidate_path,
        _submission_write(tmp_path / "contract.json", contract),
        Path("integrity.json"),
    )
    captures = []
    for row in contract["requirements"]:
        data = row["id"].encode()
        name = row["id"] + ".png"
        (tmp_path / name).write_bytes(data)
        captures.append(
            {
                "requirement_id": row["id"],
                "device": row["device"],
                "evidence_class": "native_signed_build",
                "path": name,
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    result = reconcile_capture_evidence(
        tmp_path,
        Path("integrity.json"),
        _submission_write(
            tmp_path / "evidence.json", {"candidate": candidate, "captures": captures}
        ),
        Path("out.json"),
    )
    assert result["ok"] is True
    assert result["finding_count"] == 0


@pytest.mark.parametrize(
    "change", ["empty", "duplicate", "source_changed", "source_missing"]
)
def test_capture_reconciliation_revalidates_original_requirements(
    tmp_path: Path, change: str
) -> None:
    candidate_path, candidate = _candidate_appforge_oracle(tmp_path)
    contract = _submission_write(
        tmp_path / "contract.json", _submission_contract(candidate)
    )
    result = verify_submission_integrity(
        tmp_path, candidate_path, contract, Path("integrity.json")
    )
    receipt = json.loads((tmp_path / "integrity.json").read_text())
    if change == "empty":
        receipt["requirements"] = []
    elif change == "duplicate":
        receipt["requirements"][1] = receipt["requirements"][0]
    elif change == "source_changed":
        value = _submission_contract(candidate)
        value["requirements"][0]["state"] = "different state"
        _submission_write(contract, value)
    else:
        contract.unlink()
    receipt.pop("receipt_sha256")
    receipt["receipt_sha256"] = _sha(receipt)
    _submission_write(tmp_path / result["path"], receipt)
    with pytest.raises(RevenueForgeError, match="candidate and contract"):
        reconcile_capture_evidence(
            tmp_path,
            Path("integrity.json"),
            _submission_write(
                tmp_path / "evidence.json", {"candidate": candidate, "captures": []}
            ),
            Path("out.json"),
        )
    assert not (tmp_path / "out.json").exists()


def _submission_write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _candidate_appforge_oracle(root: Path) -> tuple[Path, dict[str, str]]:
    candidate = {
        "bundle_identifier": "com.example.proof",
        "version": "1.0",
        "build_number": "7",
        "source_commit": "a" * 40,
    }
    return _submission_write(
        root / "candidate.json",
        {"schema": "factory.appforge.release-candidate.v1", "candidate": candidate},
    ), candidate


def _submission_contract(candidate: dict[str, str]) -> dict[str, object]:
    rows = []
    for device, count in (("iphone", 10), ("ipad_13", 3)):
        for n in range(count):
            rows.append(
                {
                    "id": f"{device}-{n + 1}",
                    "device": device,
                    "journey": "onboard",
                    "state": f"state-{n + 1}",
                    "entrypoint": "launch",
                    "steps": ["launch", "continue"],
                    "evidence_class": "native_signed_build",
                    "layout_assertions": ["desktop_class_layout"]
                    if device == "ipad_13"
                    else [],
                }
            )
    return {
        "schema": CONTRACT_SCHEMA_appforge_oracle,
        "candidate": candidate,
        "requirements": rows,
        "approval": {
            "origin": "human_confirmed",
            "source": "approved screenshot brief",
        },
    }


def test_submission_integrity_requires_explicit_native_candidate_bound_10_plus_3(
    tmp_path: Path,
) -> None:
    candidate_path, candidate = _candidate_appforge_oracle(tmp_path)
    contract = _submission_write(
        tmp_path / "contract.json", _submission_contract(candidate)
    )
    receipt = verify_submission_integrity(
        tmp_path,
        candidate_path,
        contract,
        Path(".factory/appforge/submission-integrity.json"),
    )
    assert (
        receipt["ok"] is True
        and receipt["coverage"]["iphone"]["actual"] == 10
        and receipt["coverage"]["ipad_13"]["actual"] == 3
    )
    assert submission_integrity_projection(tmp_path)["current_count"] == 1


def test_submission_integrity_projection_skips_non_object_json(tmp_path: Path) -> None:
    path = tmp_path / ".factory" / "appforge" / "bad-submission-integrity.json"
    path.parent.mkdir(parents=True)
    path.write_text("[]", encoding="utf-8")
    projection = submission_integrity_projection(tmp_path)
    assert projection["current_count"] == 0 and projection["invalid_count"] == 1


def test_submission_integrity_blocks_loose_or_collateral_requirements_with_repairs(
    tmp_path: Path,
) -> None:
    candidate_path, candidate = _candidate_appforge_oracle(tmp_path)
    value = _submission_contract(candidate)
    value["requirements"] = value["requirements"][:-1]
    value["requirements"][0]["steps"] = []
    value["requirements"][1]["evidence_class"] = "web_preview"
    receipt = verify_submission_integrity(
        tmp_path,
        candidate_path,
        _submission_write(tmp_path / "loose.json", value),
        Path(".factory/appforge/blocked-submission-integrity.json"),
    )
    assert receipt["ok"] is False
    assert {item["code"] for item in receipt["findings"]} >= {
        "E_REQUIREMENT_LOOSE",
        "E_COLLATERAL_EVIDENCE_REJECTED",
        "E_CAPTURE_COVERAGE_MISSING",
    }
    assert receipt["repair_plan"]


def test_submission_integrity_requires_human_or_trusted_approval(
    tmp_path: Path,
) -> None:
    candidate_path, candidate = _candidate_appforge_oracle(tmp_path)
    value = _submission_contract(candidate)
    value["approval"] = {"origin": "agent_proposed", "source": "guess"}
    with pytest.raises(RevenueForgeError, match="human_confirmed"):
        verify_submission_integrity(
            tmp_path,
            candidate_path,
            _submission_write(tmp_path / "bad.json", value),
            Path(".factory/appforge/no.json"),
        )


def test_capture_reconciliation_blocks_missing_or_collateral_files(
    tmp_path: Path,
) -> None:
    candidate_path, candidate = _candidate_appforge_oracle(tmp_path)
    integrity = verify_submission_integrity(
        tmp_path,
        candidate_path,
        _submission_write(tmp_path / "contract.json", _submission_contract(candidate)),
        Path(".factory/appforge/integrity.json"),
    )
    image = tmp_path / "capture.png"
    image.write_bytes(b"native-candidate-capture")
    evidence = {
        "candidate": candidate,
        "captures": [
            {
                "requirement_id": "iphone-1",
                "device": "iphone",
                "evidence_class": "web_preview",
                "path": "capture.png",
                "sha256": "0" * 64,
            }
        ],
    }
    receipt = reconcile_capture_evidence(
        tmp_path,
        Path(integrity["path"]),
        _submission_write(tmp_path / "evidence.json", evidence),
        Path(".factory/appforge/reconciled.json"),
    )
    assert receipt["ok"] is False and {
        item["code"] for item in receipt["findings"]
    } >= {"E_CAPTURE_EVIDENCE_MISMATCH", "E_CAPTURE_EVIDENCE_MISSING"}


# Consolidated tests from tests/test_appforge_submission_assurance.py


def _sha_appforge_release_rehearsal(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()


def _write_appforge_release_rehearsal(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _candidate_appforge_release_rehearsal(root: Path) -> tuple[dict[str, str], Path]:
    candidate = CANDIDATE_appforge_submission_assurance.copy()
    return candidate, _write_appforge_release_rehearsal(
        root / "candidate.json", {"schema": CANDIDATE_SCHEMA, "candidate": candidate}
    )


def _assurance(root: Path, candidate: dict[str, str]) -> Path:
    assert candidate == CANDIDATE_appforge_submission_assurance
    path = root / "assurance.json"
    if not path.exists():
        receipt = verify_submission_assurance(
            root,
            _assurance_contract(root),
            _app_review(root),
            _media(root),
            _saas(root),
            _quality(root),
            path,
            Path("reports"),
        )
        assert receipt["ok"]
    return path


def _profile(
    root: Path,
    candidate: dict[str, str],
    *,
    provider: str = "asc_cli",
    channel: str = "testflight_external",
) -> Path:
    if provider == "asc_cli":
        config = {"app_store_connect_app_id": "123456789"}
    elif provider == "fastlane":
        config = {"lane": "beta_release"}
    elif provider == "cider":
        _write_appforge_release_rehearsal(
            root / "Cider.yml", "release:\n  track: app_store\n"
        )
        config = {"manifest_path": "Cider.yml"}
    elif provider == "swiftlane":
        _write_appforge_release_rehearsal(
            root / "Release.swift",
            "import Swiftlane\nlet workflow = Workflow()\nlet build = Build()\nlet test = Test()\nlet archive = Archive()\nlet export = ExportArchive()\n",
        )
        config = {"workflow_path": "Release.swift"}
    else:
        _write_appforge_release_rehearsal(
            root / "beta-distribution.json",
            {
                "schema": ZEALOT_MANIFEST_SCHEMA,
                "candidate": candidate,
                "platform": "ios",
                "artifact": {"sha256": "b" * 64},
                "distribution": {"channel": "internal-qa", "audience_ref": "ios-qa"},
            },
        )
        config = {"manifest_path": "beta-distribution.json"}
    return _write_appforge_release_rehearsal(
        root / "profile.json",
        {
            "schema": PROFILE_SCHEMA,
            "candidate": candidate,
            "provider": provider,
            "release_channel": channel,
            "provider_config": config,
        },
    )


def test_release_rehearsal_seals_exact_candidate_and_preserves_external_state_boundaries(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_release_rehearsal(tmp_path)
    receipt = create_release_rehearsal(
        tmp_path,
        candidate_path,
        _assurance(tmp_path, candidate),
        _profile(tmp_path, candidate),
        Path(".factory/appforge/release-rehearsal.json"),
    )
    assert receipt["marker"] == "APPFORGE_RELEASE_REHEARSAL_READY"
    assert receipt["stage_count"] == 9
    states = {item["stage"]: item["status"] for item in receipt["state_matrix"]}
    assert states["local_readiness"] == "ready"
    assert states["upload"] == "not_attempted"
    assert states["provider_processing"] == "not_attempted"
    assert states["tester_group_assignment"] == "not_attempted"
    assert states["app_review_submission"] == "not_applicable"
    assert receipt["authority"]["execution"] is False
    assert (
        release_rehearsal_projection(tmp_path)["latest"]["receipt_sha256"]
        == receipt["receipt_sha256"]
    )


def test_release_rehearsal_cli_writes_only_the_local_sealed_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    candidate, candidate_path = _candidate_appforge_release_rehearsal(tmp_path)
    output = tmp_path / ".factory" / "appforge" / "cli-release-rehearsal.json"
    assert (
        main(
            [
                "revenue",
                "appforge-rehearse",
                "--root",
                str(tmp_path),
                "--candidate",
                str(candidate_path),
                "--submission-assurance",
                str(_assurance(tmp_path, candidate)),
                "--profile",
                str(_profile(tmp_path, candidate)),
                "--out",
                str(output.relative_to(tmp_path)),
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["marker"] == "APPFORGE_RELEASE_REHEARSAL_READY"
    assert output.is_file()


def test_release_rehearsal_status_reports_stale_and_ready_receipts(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    candidate, candidate_path = _candidate_appforge_release_rehearsal(tmp_path)
    assurance = _assurance(tmp_path, candidate)
    profile = _profile(tmp_path, candidate)
    second_profile = tmp_path / "second-profile.json"
    second_profile.write_bytes(profile.read_bytes())
    ready = Path(".factory/appforge/release-rehearsal-41.json")
    stale = Path(".factory/appforge/release-rehearsal-42.json")
    create_release_rehearsal(tmp_path, candidate_path, assurance, profile, ready)
    create_release_rehearsal(tmp_path, candidate_path, assurance, second_profile, stale)
    second_profile.unlink()

    assert (
        main(
            [
                "revenue",
                "appforge-status",
                "--root",
                str(tmp_path),
                "--stage",
                "release-rehearsal",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    assert f"Stale or invalid receipt {stale.as_posix()}" in output
    assert f"APPFORGE_RELEASE_REHEARSAL_READY  {ready.as_posix()}" in output


@pytest.mark.parametrize(
    ("channel", "not_applicable"),
    [
        (
            "testflight_internal",
            {
                "external_beta_review_submission",
                "app_review_submission",
                "app_review_decision",
            },
        ),
        ("testflight_external", {"app_review_submission", "app_review_decision"}),
        (
            "app_store",
            {
                "tester_group_assignment",
                "tester_invitation_readback",
                "external_beta_review_submission",
            },
        ),
        (
            "beta_distribution",
            {
                "external_beta_review_submission",
                "app_review_submission",
                "app_review_decision",
            },
        ),
    ],
)
def test_release_rehearsal_keeps_channel_specific_external_states_not_applicable(
    tmp_path: Path, channel: str, not_applicable: set[str]
) -> None:
    candidate, candidate_path = _candidate_appforge_release_rehearsal(tmp_path)
    receipt = create_release_rehearsal(
        tmp_path,
        candidate_path,
        _assurance(tmp_path, candidate),
        _profile(tmp_path, candidate, provider="fastlane", channel=channel),
        Path(f".factory/appforge/{channel}-release-rehearsal.json"),
    )
    states = {item["stage"]: item["status"] for item in receipt["state_matrix"]}
    assert {
        stage for stage, status in states.items() if status == "not_applicable"
    } == not_applicable
    assert receipt["provider"]["lane"] == "beta_release"


def test_release_rehearsal_binds_a_credential_free_cider_manifest_without_parsing_or_running_it(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_release_rehearsal(tmp_path)
    receipt = create_release_rehearsal(
        tmp_path,
        candidate_path,
        _assurance(tmp_path, candidate),
        _profile(tmp_path, candidate, provider="cider", channel="app_store"),
        Path(".factory/appforge/cider-release-rehearsal.json"),
    )
    assert receipt["provider"]["provider"] == "cider"
    assert receipt["provider"]["manifest_path"] == "Cider.yml"
    assert len(receipt["provider"]["manifest_sha256"]) == 64
    assert receipt["authority"]["execution"] is False
    manifest = tmp_path / "Cider.yml"
    manifest.write_text("api_token: unsafe\n", encoding="utf-8")
    profile = _profile(tmp_path, candidate, provider="cider", channel="app_store")
    manifest.write_text("api_token: unsafe\n", encoding="utf-8")
    with pytest.raises(RevenueForgeError) as raised:
        create_release_rehearsal(
            tmp_path,
            candidate_path,
            _assurance(tmp_path, candidate),
            profile,
            Path(".factory/appforge/cider-secret.json"),
        )
    assert raised.value.code == "APPFORGE_REHEARSAL_SECRET_IN_PROFILE"


def test_release_rehearsal_binds_a_complete_swiftlane_source_workflow_without_executing_it(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_release_rehearsal(tmp_path)
    receipt = create_release_rehearsal(
        tmp_path,
        candidate_path,
        _assurance(tmp_path, candidate),
        _profile(tmp_path, candidate, provider="swiftlane", channel="app_store"),
        Path(".factory/appforge/swiftlane-release-rehearsal.json"),
    )
    assert receipt["provider"]["provider"] == "swiftlane"
    assert receipt["provider"]["declared_source_steps"] == {
        "build": True,
        "test": True,
        "archive": True,
        "export_archive": True,
    }
    workflow = tmp_path / "Release.swift"
    workflow.write_text(
        "import Swiftlane\nlet workflow = Workflow()\nlet build = Build()\nlet archive = Archive()\nlet export = ExportArchive()\n",
        encoding="utf-8",
    )
    profile = _profile(tmp_path, candidate, provider="swiftlane", channel="app_store")
    workflow.write_text(
        "import Swiftlane\nlet workflow = Workflow()\nlet build = Build()\nlet archive = Archive()\nlet export = ExportArchive()\n",
        encoding="utf-8",
    )
    with pytest.raises(RevenueForgeError) as raised:
        create_release_rehearsal(
            tmp_path,
            candidate_path,
            _assurance(tmp_path, candidate),
            profile,
            Path(".factory/appforge/swiftlane-incomplete.json"),
        )
    assert raised.value.code == "APPFORGE_REHEARSAL_PROVIDER_INVALID"


def test_release_rehearsal_binds_zealot_style_artifact_channel_and_audience_without_claiming_delivery(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_release_rehearsal(tmp_path)
    receipt = create_release_rehearsal(
        tmp_path,
        candidate_path,
        _assurance(tmp_path, candidate),
        _profile(tmp_path, candidate, provider="zealot", channel="beta_distribution"),
        Path(".factory/appforge/zealot-release-rehearsal.json"),
    )
    assert receipt["provider"]["provider"] == "zealot"
    assert receipt["provider"]["artifact_sha256"] == "b" * 64
    assert receipt["provider"]["distribution_channel"] == "internal-qa"
    states = {item["stage"]: item["status"] for item in receipt["state_matrix"]}
    assert states["tester_group_assignment"] == "not_attempted"
    assert states["app_review_submission"] == "not_applicable"
    with pytest.raises(RevenueForgeError) as raised:
        create_release_rehearsal(
            tmp_path,
            candidate_path,
            _assurance(tmp_path, candidate),
            _profile(tmp_path, candidate, provider="zealot", channel="app_store"),
            Path(".factory/appforge/zealot-channel-invalid.json"),
        )
    assert raised.value.code == "APPFORGE_REHEARSAL_CHANNEL_INVALID"


def test_release_rehearsal_rejects_any_future_matrix_that_promotes_or_blurs_external_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    candidate, candidate_path = _candidate_appforge_release_rehearsal(tmp_path)
    matrix = rehearsal_module._matrix("testflight_external")
    matrix[2]["status"] = "ready"
    monkeypatch.setattr(rehearsal_module, "_matrix", lambda _: matrix)
    with pytest.raises(RevenueForgeError) as raised:
        create_release_rehearsal(
            tmp_path,
            candidate_path,
            _assurance(tmp_path, candidate),
            _profile(tmp_path, candidate),
            Path(".factory/appforge/invalid.json"),
        )
    assert raised.value.code == "APPFORGE_REHEARSAL_STATE_INVALID"
    assert not (tmp_path / ".factory" / "appforge" / "invalid.json").exists()


def test_release_rehearsal_rejects_tampered_assurance_and_credential_like_profile(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_release_rehearsal(tmp_path)
    value = json.loads(_assurance(tmp_path, candidate).read_text(encoding="utf-8"))
    value["ok"] = False
    tampered = _write_appforge_release_rehearsal(
        tmp_path / "tampered-assurance.json", value
    )
    with pytest.raises(RevenueForgeError) as assurance_error:
        create_release_rehearsal(
            tmp_path,
            candidate_path,
            tampered,
            _profile(tmp_path, candidate),
            Path(".factory/appforge/a.json"),
        )
    assert assurance_error.value.code == "APPFORGE_REHEARSAL_ASSURANCE_TAMPERED"
    profile = _profile(tmp_path, candidate)
    value = json.loads(profile.read_text(encoding="utf-8"))
    value["provider_config"]["api_token"] = "do-not-store"
    _write_appforge_release_rehearsal(profile, value)
    with pytest.raises(RevenueForgeError) as profile_error:
        create_release_rehearsal(
            tmp_path,
            candidate_path,
            _assurance(tmp_path, candidate),
            profile,
            Path(".factory/appforge/b.json"),
        )
    assert profile_error.value.code == "APPFORGE_REHEARSAL_SECRET_IN_PROFILE"
    profile = _profile(tmp_path, candidate)
    value = json.loads(profile.read_text(encoding="utf-8"))
    value["provider_config"]["skip_submission"] = True
    _write_appforge_release_rehearsal(profile, value)
    with pytest.raises(RevenueForgeError) as unsupported_error:
        create_release_rehearsal(
            tmp_path,
            candidate_path,
            _assurance(tmp_path, candidate),
            profile,
            Path(".factory/appforge/c.json"),
        )
    assert unsupported_error.value.code == "APPFORGE_REHEARSAL_PROVIDER_INVALID"


def test_release_rehearsal_rejects_provider_and_candidate_scope_drift(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_release_rehearsal(tmp_path)
    profile = _profile(tmp_path, candidate, provider="fastlane")
    value = json.loads(profile.read_text(encoding="utf-8"))
    value["provider_config"]["lane"] = "release-lane"
    _write_appforge_release_rehearsal(profile, value)
    with pytest.raises(RevenueForgeError) as provider_error:
        create_release_rehearsal(
            tmp_path,
            candidate_path,
            _assurance(tmp_path, candidate),
            profile,
            Path(".factory/appforge/a.json"),
        )
    assert provider_error.value.code == "APPFORGE_REHEARSAL_PROVIDER_INVALID"
    profile = _profile(tmp_path, candidate)
    value = json.loads(profile.read_text(encoding="utf-8"))
    value["candidate"]["version"] = "9.9.9"
    _write_appforge_release_rehearsal(profile, value)
    with pytest.raises(RevenueForgeError) as candidate_error:
        create_release_rehearsal(
            tmp_path,
            candidate_path,
            _assurance(tmp_path, candidate),
            profile,
            Path(".factory/appforge/b.json"),
        )
    assert candidate_error.value.code == "APPFORGE_REHEARSAL_CANDIDATE_MISMATCH"


# --- Merged from test_release_integrity.py; test definitions and fixtures retained ---


ROOT = Path(__file__).parents[1]


def test_core_0481_exception_is_explicit_and_protected() -> None:
    import yaml

    workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text())
    triggers = workflow.get("on", workflow.get(True))
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert set(inputs) == {
        "release_tag",
        "approved_source_sha",
        "validated_run_id",
        "core_only",
        "cadence_exception_tag",
    }
    option = inputs["cadence_exception_tag"]
    assert option["type"] == "string" and option["default"] == ""
    prepare = workflow["jobs"]["prepare_release"]
    assert workflow["jobs"]["publish_pypi"]["environment"] == "pypi"
    guard = next(
        step
        for step in workflow["jobs"]["guard"]["steps"]
        if step.get("name", "").startswith("Enforce cadence")
    )
    assert '"v0.48.1": "cooldown"' in guard["run"]
    assert 'exception != os.environ["RELEASE_TAG"]' in guard["run"]
    assert 'os.environ["GITHUB_ACTOR"] != "zrk222"' in guard["run"]
    assert 'len(recent) >= policy["max_releases_30d"]' in guard["run"]
    preflight = next(
        step
        for step in prepare["steps"]
        if step.get("name", "").startswith("Require sealed")
    )
    assert "timedelta(hours=1)" in preflight["run"]
    assert (
        "--cadence-exception .factory/core-cadence-exception.json" in preflight["run"]
    )
    assert '"${exception_args[@]}"' in preflight["run"]


def _run_workflow_python(code: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run an embedded workflow script the way the runner does: python with stdin."""
    return subprocess.run(
        [sys.executable, "-"],
        input=code,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.parametrize(
    ("enabled", "tag", "actor", "admitted"),
    [
        ("false", "v0.48.1", "zrk222", False),
        ("true", "v0.48.1", "zrk222", True),
        ("true", "v0.49.0", "zrk222", False),
        ("true", "v0.48.1", "other", False),
    ],
)
def test_actual_cadence_workflow_rejects_unapproved_dispatch(
    tmp_path: Path, monkeypatch, enabled, tag, actor, admitted
) -> None:
    import yaml
    from datetime import datetime, timezone

    workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text())
    step = next(
        s
        for s in workflow["jobs"]["guard"]["steps"]
        if s.get("name", "").startswith("Enforce cadence")
    )
    code = step["run"].split("<<'PY'\n", 1)[1].split("\nPY", 1)[0]
    shutil.copy(ROOT / "release-train.json", tmp_path / "release-train.json")
    stamp = datetime.now(timezone.utc).isoformat()
    (tmp_path / "release-history.json").write_text(
        json.dumps([[{"draft": False, "published_at": stamp}]])
    )
    monkeypatch.chdir(tmp_path)
    for key, value in {
        "RUNNER_TEMP": str(tmp_path),
        "CADENCE_EXCEPTION_TAG": "v0.48.1" if enabled == "true" else "",
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "RELEASE_TAG": tag,
        "GITHUB_ACTOR": actor,
    }.items():
        monkeypatch.setenv(key, value)
    assert (_run_workflow_python(code, tmp_path).returncode == 0) is admitted


def _passing_reassessment() -> dict[str, object]:
    passed_unit = {
        "unit": "qa_audit:factoryline/release_integrity.py:review",
        "stage": "qa_audit",
        "passed": True,
        "evidence": "metrics within thresholds",
        "failure_class": None,
    }
    return {
        "grade": "A",
        "passed": True,
        "metrics": {
            "coverage_intent": 1.0,
            "max_complexity": 10,
            "security_score": 100,
            "doc_ratio": 1.0,
            "composite": 95.0,
            "complexity_policy": "hard",
            "coverage_assessment": "measured",
            "behavioral_proof_status": "available",
            "scope": {"kind": "repo_wide", "code_files": ["factoryline/a.py"]},
            "skipped_paths": [],
        },
        "findings": [],
        "attribution": {
            "stage": "qa_audit",
            "n_checked": 1,
            "n_passed": 1,
            "rate": 1.0,
            "units": [passed_unit],
        },
    }


def _reassessment_envelope(report: dict[str, object]) -> dict[str, object]:
    return {
        "schema": REASSESSMENT_SCHEMA,
        "tool": {
            "package": "code-factory-2-forge",
            "version": FORGELINE_REASSESSMENT_VERSION,
            "identity_complete": True,
        },
        "source_sha256": "a" * 64,
        "report": report,
    }


def test_static_only_forgeline_report_remains_invalid_for_release() -> None:
    metrics = _passing_reassessment()["metrics"]
    assert _valid_reassessment_metrics(metrics) is True

    static_only = {
        **metrics,
        "coverage_assessment": "static_name_match",
        "behavioral_proof_status": "not_measured_static_only",
    }

    assert _valid_reassessment_metrics(static_only) is False


def test_source_snapshot_digest_binds_audited_code_and_policy(tmp_path: Path) -> None:
    source = tmp_path / "factoryline" / "a.py"
    source.parent.mkdir()
    source.write_text("def check(): return True\n", encoding="utf-8")
    for relative in (
        "architecture-policy.json",
        "architecture-boundaries.json",
        ".factory/repository-scope.json",
        "pyproject.toml",
        "CONTRIBUTING.md",
        "docs/RELEASE_CHANNELS.md",
    ):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(relative, encoding="utf-8")

    first = _source_snapshot_digest(tmp_path, ["factoryline/a.py"])
    assert first is not None
    source.write_bytes(b"def check(): return True\r\n")
    assert _source_snapshot_digest(tmp_path, ["factoryline/a.py"]) == first
    source.write_bytes(b"def check(): return True\n")
    assert _source_snapshot_digest(tmp_path, ["factoryline/a.py"]) == first
    source.write_text("def check(): return False\n", encoding="utf-8")
    second = _source_snapshot_digest(tmp_path, ["factoryline/a.py"])
    assert second is not None and second != first
    assert _source_snapshot_digest(tmp_path, ["../outside.py"]) is None


def test_container_publish_targets_exist_in_this_repository() -> None:
    workflow = ROOT / ".github/workflows/github-packages.yml"
    source = workflow.read_text(encoding="utf-8")

    contexts = re.findall(r"^\s+context:\s*(\S+)\s*$", source, re.MULTILINE)
    dockerfiles = re.findall(r"^\s+file:\s*(\S+)\s*$", source, re.MULTILINE)

    assert contexts
    assert len(contexts) == len(dockerfiles)
    assert all((ROOT / context).is_dir() for context in contexts)
    assert all((ROOT / dockerfile).is_file() for dockerfile in dockerfiles)


def test_container_publish_requires_the_canonical_release_and_verifies_digest() -> None:
    source = (ROOT / ".github/workflows/github-packages.yml").read_text(
        encoding="utf-8"
    )

    assert "workflow_dispatch:" in source
    assert not re.search(r"^  push:", source, re.MULTILINE)
    assert '[[ "$GITHUB_REF" == refs/heads/main ]]' in source
    assert "actions/workflows/publish.yml/runs" in source
    assert 'head_sha=$commit&per_page=100" > "$runs_file"' in source
    assert 'python - "$runs_file" "$commit"' in source
    assert 'with open(sys.argv[1], encoding="utf-8") as response:' in source
    assert 'run.get("head_sha")==sys.argv[2]' in source
    assert "steps.build.outputs.digest" in source
    assert 'docker buildx imagetools inspect "$IMAGE:$VERSION"' in source
    assert "registry inspection must return exactly one manifest digest" in source
    assert '[[ "$actual" == "$EXPECTED_DIGEST" ]]' in source


def test_review_regression_audit_catches_devin_failure_classes(tmp_path: Path) -> None:
    for args in (
        ["init", "-q"],
        ["config", "user.name", "Audit Test"],
        ["config", "user.email", "audit@example.invalid"],
    ):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    evidence = tmp_path / "evidence" / "self-audit" / "quality-2026-09-25.json"
    evidence.parent.mkdir(parents=True)
    evidence.write_text('{"grade":"F"}\n', encoding="utf-8")
    channels = tmp_path / "docs" / "RELEASE_CHANNELS.md"
    channels.parent.mkdir()
    channels.write_text(
        "The owner selected a specialty AI reviewer.\n", encoding="utf-8"
    )
    contributing = tmp_path / "CONTRIBUTING.md"
    contributing.write_text("A specialty AI agent reviews source.\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-qm", "baseline"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    assert review_regression_audit(tmp_path, "HEAD")["state"] == "CLEAN"
    evidence.write_text('{"grade":"A"}\n', encoding="utf-8")
    history = review_regression_audit(tmp_path, "HEAD")
    assert history["state"] == "BLOCKED"
    assert history["findings"][0]["code"] == "HISTORICAL_EVIDENCE_MUTATED"
    evidence.write_text('{"grade":"F"}\n', encoding="utf-8")
    contributing.write_text(
        "Every public release requires approval by a human other than the initiator.\n",
        encoding="utf-8",
    )
    channels.write_text(
        "PyPI and Hugging Face no longer require a second human.\n", encoding="utf-8"
    )
    conflict = review_regression_audit(tmp_path, "HEAD")
    assert conflict["state"] == "BLOCKED"
    assert conflict["findings"][0]["code"] == "RELEASE_REVIEW_POLICY_CONFLICT"
    assert review_regression_audit(tmp_path, "missing-ref")["state"] == "INCOMPLETE"
    assert (
        review_regression_audit(tmp_path, "--output=unexpected")["state"]
        == "INCOMPLETE"
    )


def test_review_regression_audit_accepts_only_hash_verified_evidence_retirement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for args in (
        ["init", "-q"],
        ["config", "user.name", "Audit Test"],
        ["config", "user.email", "audit@example.invalid"],
    ):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    old_relative = "evidence/self-audit/quality-2026-09-25.json"
    old_evidence = tmp_path / old_relative
    old_evidence.parent.mkdir(parents=True)
    old_evidence.write_text('{"grade":"F"}\n', encoding="utf-8")
    channels = tmp_path / "docs" / "RELEASE_CHANNELS.md"
    channels.parent.mkdir()
    channels.write_text(
        "The owner selected a specialty AI reviewer.\n", encoding="utf-8"
    )
    contributing = tmp_path / "CONTRIBUTING.md"
    contributing.write_text("A specialty AI agent reviews source.\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-qm", "baseline"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    digest = hashlib.sha256(
        subprocess.check_output(["git", "show", f"HEAD:{old_relative}"], cwd=tmp_path)
    ).hexdigest()
    old_evidence.unlink()
    manifest = tmp_path / ".factory" / "evidence-retirement.json"
    manifest.parent.mkdir()
    entry = {
        "path": old_relative,
        "sha256": digest,
        "reason": "Superseded inventory replaced by a fresh dated reassessment.",
    }
    manifest.write_text(
        json.dumps(
            {"schema": "factory.evidence_retirement.v1", "retirements": [entry]}
        ),
        encoding="utf-8",
    )

    missing = review_regression_audit(tmp_path, "HEAD")
    assert missing["state"] == "BLOCKED"
    assert missing["findings"][0]["code"] == "EVIDENCE_RETIREMENT_WITHOUT_REASSESSMENT"

    fresh = tmp_path / "evidence" / "self-audit" / "quality-2026-09-26.json"
    report = _passing_reassessment()
    envelope = _reassessment_envelope(report)
    fresh.write_text(json.dumps(envelope), encoding="utf-8")
    monkeypatch.setattr(
        "factoryline.release_integrity._run_forgeline_reassessment",
        lambda _root: report,
    )
    monkeypatch.setattr(
        "factoryline.release_integrity._source_snapshot_digest",
        lambda _root, _files: "a" * 64,
    )
    subprocess.run(
        ["git", "add", str(fresh.relative_to(tmp_path))],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    result = review_regression_audit(tmp_path, "HEAD")
    assert result["state"] == "CLEAN", result
    assert result["findings"] == []
    assert result["retired_evidence"] == [{"path": old_relative, "sha256": digest}]

    entry["sha256"] = "0" * 64
    manifest.write_text(
        json.dumps(
            {"schema": "factory.evidence_retirement.v1", "retirements": [entry]}
        ),
        encoding="utf-8",
    )
    rejected = review_regression_audit(tmp_path, "HEAD")
    assert rejected["state"] == "BLOCKED"
    assert rejected["findings"][0]["code"] == "EVIDENCE_RETIREMENT_DIGEST_MISMATCH"


def test_fresh_reassessment_requires_valid_date_and_matching_forgeline_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    invalid_date = "evidence/self-audit/fake-9999-99-99.json"
    path = tmp_path / invalid_date
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(_passing_reassessment()), encoding="utf-8")
    assert _fresh_reassessment_date(tmp_path, invalid_date) is None
    future_date = "evidence/self-audit/quality-2099-01-01.json"
    future_path = tmp_path / future_date
    future_path.write_text(
        json.dumps(_reassessment_envelope(_passing_reassessment())), encoding="utf-8"
    )
    assert _fresh_reassessment_date(tmp_path, future_date) is None

    shallow = "evidence/self-audit/quality-2026-09-26.json"
    path = tmp_path / shallow
    path.write_text(
        json.dumps(
            {
                "grade": "A",
                "passed": True,
                "metrics": {},
                "findings": [],
                "attribution": {},
            }
        ),
        encoding="utf-8",
    )
    assert _fresh_reassessment_date(tmp_path, shallow) is None

    report = _passing_reassessment()
    envelope = _reassessment_envelope(report)
    path.write_text(json.dumps(envelope), encoding="utf-8")
    monkeypatch.setattr(
        "factoryline.release_integrity._run_forgeline_reassessment",
        lambda _root: {**report, "metrics": {**report["metrics"], "composite": 100.0}},
    )
    monkeypatch.setattr(
        "factoryline.release_integrity._source_snapshot_digest",
        lambda _root, _files: "a" * 64,
    )
    assert _fresh_reassessment_date(tmp_path, shallow) is None

    monkeypatch.setattr(
        "factoryline.release_integrity._run_forgeline_reassessment",
        lambda _root: report,
    )
    assert _fresh_reassessment_date(tmp_path, shallow) == "2026-09-26"

    envelope["source_sha256"] = "b" * 64
    path.write_text(json.dumps(envelope), encoding="utf-8")
    assert _fresh_reassessment_date(tmp_path, shallow) is None


def test_forgeline_reassessment_requires_pinned_runtime_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from factoryline.release_integrity import _run_forgeline_reassessment

    calls: list[list[str]] = []
    report = _passing_reassessment()

    def run(command: list[str], **_kwargs: object) -> object:
        calls.append(command)
        if command == ["forge", "--version", "--json"]:
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps(
                    {
                        "package": "code-factory-2-forge",
                        "version": FORGELINE_REASSESSMENT_VERSION,
                        "identity_complete": True,
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(command, 0, json.dumps(report), "")

    monkeypatch.setattr("factoryline.release_integrity.subprocess.run", run)
    assert _run_forgeline_reassessment(tmp_path) == report
    assert calls == [
        ["forge", "--version", "--json"],
        ["forge", "qa", "--repo-wide", "--root", str(tmp_path), "--strict"],
    ]

    calls.clear()

    def wrong_version(command: list[str], **_kwargs: object) -> object:
        calls.append(command)
        return subprocess.CompletedProcess(
            command,
            0,
            json.dumps(
                {
                    "package": "code-factory-2-forge",
                    "version": "0.10.7",
                    "identity_complete": True,
                }
            ),
            "",
        )

    monkeypatch.setattr("factoryline.release_integrity.subprocess.run", wrong_version)
    assert _run_forgeline_reassessment(tmp_path) is None
    assert calls == [["forge", "--version", "--json"]]


WORKFLOWS = (
    "publish.yml",
    "release.yml",
    "openvsx.yml",
    "vscode-marketplace.yml",
    "jetbrains-marketplace.yml",
    "intellij-plugin.yml",
    "huggingface-space.yml",
)
INTELLIJ_FILES = (
    "editors/intellij/src/main/kotlin/app/factoryline/intellij/FactoryLineActions.kt",
    "editors/intellij/settings.gradle.kts",
    "editors/intellij/build.gradle.kts",
)
HUGGINGFACE_FILES = ("deploy/huggingface/README.md",)
PACKAGE_FILES = ("pyproject.toml",)


def _workflow_copy(tmp_path: Path) -> Path:
    destination = tmp_path / ".github" / "workflows"
    destination.mkdir(parents=True)
    for name in WORKFLOWS:
        shutil.copy2(ROOT / ".github" / "workflows" / name, destination / name)
    for relative in INTELLIJ_FILES:
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    for relative in HUGGINGFACE_FILES:
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    for relative in PACKAGE_FILES:
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    return tmp_path


def test_release_integrity_reports_exact_read_only_happy_path() -> None:
    before = {
        name: (ROOT / ".github" / "workflows" / name).read_bytes() for name in WORKFLOWS
    }

    result = release_integrity(ROOT)

    assert result["schema"] == "factory.release_integrity.v1"
    assert result["marker"] == "RELEASE_INTEGRITY_READ_ONLY"
    assert result["ok"] is True
    assert [item["id"] for item in result["checks"]] == [
        "RELEASE_FAN_IN_EXACT",
        "RELEASE_CANDIDATE_PREFLIGHT_REQUIRED",
        "RELEASE_VALIDATION_PARTITIONED",
        "OPENVSX_AUTHORIZATION_EARLY",
        "VSCODE_MARKETPLACE_AUTHORIZATION_EARLY",
        "VSCODE_MARKETPLACE_CANDIDATE_SEALED",
        "JETBRAINS_MARKETPLACE_AUTHORIZATION_EARLY",
        "JETBRAINS_JDK21_EXACT",
        "HUGGINGFACE_AUTHORIZATION_EARLY",
        "PYPI_TRUSTED_PUBLISHING",
        "JETBRAINS_APPROVAL_GUARD",
        "INTELLIJ_COMPATIBILITY_DECLARED",
        "HUGGINGFACE_METADATA_PREFLIGHT",
        "PYTHON_PACKAGE_DATA_EXPLICIT",
    ]
    assert all(item["passed"] for item in result["checks"])
    assert not any(result["authority"].values())
    assert (
        "JetBrains publication still requires JETBRAINS_MARKETPLACE_TOKEN in the protected jetbrains-marketplace environment."
        in result["external_requirements"]
    )
    assert (
        "Hugging Face Space publication still requires the configured HF_TOKEN GitHub Actions secret."
        in result["external_requirements"]
    )
    assert {
        name: (ROOT / ".github" / "workflows" / name).read_bytes() for name in WORKFLOWS
    } == before


def test_release_route_checks_expose_the_huggingface_admission_boundary() -> None:
    checks = {item["id"]: item for item in release_route_checks(ROOT)}

    assert checks["HUGGINGFACE_AUTHORIZATION_EARLY"] == {
        "id": "HUGGINGFACE_AUTHORIZATION_EARLY",
        "passed": True,
        "evidence": "Hugging Face credential admission is declared before Space candidate work",
    }


def test_release_integrity_rejects_missing_artifact_fan_in(tmp_path: Path) -> None:
    root = _workflow_copy(tmp_path)
    publish = root / ".github" / "workflows" / "publish.yml"
    publish.write_text(
        publish.read_text(encoding="utf-8").replace(
            "needs: [guard, validate_python, validate_vscode, validate_intellij, validate_recall]",
            "needs: validate_python",
        ),
        encoding="utf-8",
    )

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["marker"] == "RELEASE_INTEGRITY_FAILURE"
    assert result["failed_check_ids"] == ["RELEASE_FAN_IN_EXACT"]
    assert result["next_action"]["action"] == "repair_release_workflow"


def test_release_integrity_rejects_unverified_python_checkout(tmp_path: Path) -> None:
    root = _workflow_copy(tmp_path)
    publish = root / ".github" / "workflows" / "publish.yml"
    original = publish.read_text(encoding="utf-8")
    ancestry = 'git merge-base --is-ancestor "$CANDIDATE_COMMIT" HEAD'
    assert original.count(ancestry) == 1
    publish.write_text(original.replace(ancestry, "true"), encoding="utf-8")
    assert release_integrity(root)["failed_check_ids"] == ["RELEASE_FAN_IN_EXACT"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('[[ "$is_draft" == "true" ]]', '[[ "$is_draft" == "false" ]]'),
        (
            '[[ "$GITHUB_REF" == "refs/heads/main" ]]',
            '[[ "$GITHUB_REF" == "refs/heads/feature" ]]',
        ),
        ("needs: [guard, intel_dependency]", "needs: [guard]"),
        ("needs.validate_recall.result == 'success'", "always()"),
        (
            "candidate_sha: ${{ needs.guard.outputs.candidate_commit }}",
            "candidate_sha: ${{ github.sha }}",
        ),
        (
            "  validate_recall:\n    needs:",
            "  validate_recall:\n    if: false\n    needs:",
        ),
        (
            "needs.intel_dependency.result == 'success'",
            "needs.intel_dependency.result != 'success'",
        ),
        ("needs.guard.outputs.release_tag }}", "inputs.release_tag }}"),
        ("--draft=false", "--draft=true"),
        ('== "$EXPECTED_COMMIT"', '!= "$EXPECTED_COMMIT"'),
        ("workflow_dispatch:", "release:\n    types: [published]"),
        (
            "ref: ${{ needs.guard.outputs.candidate_commit }}",
            "ref: ${{ github.event.release.tag_name }}",
        ),
        ('git merge-base --is-ancestor "$candidate_commit" origin/main', "true"),
        ('item["published_at"]', 'item["created_at"]'),
        ("group: publish-release-train", "group: publish-${{ inputs.release_tag }}"),
        ('git fetch --no-tags origin "refs/tags/${RELEASE_TAG}"', "true"),
        (
            "needs: [guard, validate_python, validate_vscode, validate_intellij, validate_recall]",
            "needs: [validate_python, validate_vscode, validate_intellij]",
        ),
    ],
)
def test_release_integrity_rejects_unsafe_or_unbound_publish_topology(
    tmp_path: Path, old: str, new: str
) -> None:
    root = _workflow_copy(tmp_path)
    publish = root / ".github" / "workflows" / "publish.yml"
    original = publish.read_text(encoding="utf-8")
    assert old in original
    publish.write_text(original.replace(old, new, 1), encoding="utf-8")

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["RELEASE_FAN_IN_EXACT"]


@pytest.mark.parametrize(
    ("name", "old", "new"),
    [
        ("publish.yml", "needs.verify_clean_room.result == 'success'", "always()"),
        ("publish.yml", "needs.sign_release.result == 'success'", "always()"),
        ("publish.yml", "needs.publish_pypi.result == 'success'", "always()"),
        (
            "publish.yml",
            "artifact_id: ${{ needs.prepare_release.outputs.package_id }}",
            "artifact_id: wrong",
        ),
        ("release.yml", "sha256sum --check --strict SHA256SUMS.txt", "true"),
        (
            "release.yml",
            "/smoke/bin/factory check --help",
            "/smoke/bin/python --version",
        ),
    ],
)
def test_release_integrity_rejects_bypassed_clean_room(
    tmp_path: Path, name: str, old: str, new: str
) -> None:
    root = _workflow_copy(tmp_path)
    path = root / ".github" / "workflows" / name
    content = path.read_text(encoding="utf-8")
    assert old in content
    path.write_text(content.replace(old, new, 1), encoding="utf-8")
    assert release_integrity(root)["failed_check_ids"] == ["RELEASE_FAN_IN_EXACT"]


def test_release_integrity_rejects_late_openvsx_authorization(tmp_path: Path) -> None:
    root = _workflow_copy(tmp_path)
    workflow = root / ".github" / "workflows" / "openvsx.yml"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(
            "needs: [authorize, attested-source]\n", "needs: [attested-source]\n"
        ),
        encoding="utf-8",
    )

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["OPENVSX_AUTHORIZATION_EARLY"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            'echo "A cadence exception must name its exact version." >&2\n              exit 1',
            "true",
        ),
        (
            "version = version_opt_in\n",
            'version = version_opt_in or "1.1.4"\n',
        ),
        (
            'test "$PUBLISH" = true || { echo "A cadence exception is valid only for an explicitly publishing run." >&2; exit 1; }',
            "true",
        ),
        (
            "exception_args=(--cadence-exception .factory/release-cadence-exception.json)",
            "exception_args=()",
        ),
        ("GITHUB_RUN_ATTEMPT: ${{ github.run_attempt }}", "GITHUB_RUN_ATTEMPT: 1"),
    ],
)
def test_release_integrity_rejects_weakened_openvsx_cadence_exception(
    tmp_path: Path, old: str, new: str
) -> None:
    root = _workflow_copy(tmp_path)
    workflow = root / ".github" / "workflows" / "openvsx.yml"
    original = workflow.read_text(encoding="utf-8")
    assert old in original
    workflow.write_text(original.replace(old, new, 1), encoding="utf-8")

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["OPENVSX_AUTHORIZATION_EARLY"]


def test_release_integrity_rejects_vscode_candidate_validation_without_authorization(
    tmp_path: Path,
) -> None:
    root = _workflow_copy(tmp_path)
    workflow = root / ".github" / "workflows" / "vscode-marketplace.yml"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(
            "needs: [authorize, attested-source]\n", "needs: [attested-source]\n", 1
        ),
        encoding="utf-8",
    )

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["VSCODE_MARKETPLACE_AUTHORIZATION_EARLY"]
    assert result["next_action"]["action"] == "repair_release_workflow"


def test_release_integrity_rejects_publication_without_candidate_preflight(
    tmp_path: Path,
) -> None:
    root = _workflow_copy(tmp_path)
    publish = root / ".github" / "workflows" / "publish.yml"
    content = publish.read_text(encoding="utf-8")
    start = content.index("      - name: Require sealed release candidate preflight")
    end = content.index(
        "      - name: Retain the cadence exception and bound preflight", start
    )
    publish.write_text(content[:start] + content[end:], encoding="utf-8")

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["RELEASE_CANDIDATE_PREFLIGHT_REQUIRED"]


def test_release_integrity_rejects_unsealed_vscode_candidate_identity(
    tmp_path: Path,
) -> None:
    root = _workflow_copy(tmp_path)
    workflow = root / ".github" / "workflows" / "vscode-marketplace.yml"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(
            "grep -Fx 'publisher=zrk222' manifest.txt", "true"
        ),
        encoding="utf-8",
    )

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["VSCODE_MARKETPLACE_CANDIDATE_SEALED"]


@pytest.mark.parametrize(
    "before,after",
    [
        ("npm ci --no-audit --ignore-scripts", "npm ci --omit=dev"),
        ("npm run audit", "echo skipped"),
        ("working-directory: editors/vscode", "working-directory: elsewhere"),
        (
            "./editors/vscode/node_modules/.bin/vsce publish",
            "npx --yes @vscode/vsce publish",
        ),
    ],
)
def test_release_integrity_rejects_unaudited_locked_publisher(tmp_path, before, after):
    root = _workflow_copy(tmp_path)
    workflow = root / ".github/workflows/vscode-marketplace.yml"
    text = workflow.read_text(encoding="utf-8")
    start = text.index("  publish:")
    workflow.write_text(
        text[:start] + text[start:].replace(before, after), encoding="utf-8"
    )
    result = release_integrity(root)
    assert result["failed_check_ids"] == ["VSCODE_MARKETPLACE_CANDIDATE_SEALED"]


def test_release_integrity_rejects_java17_in_any_intellij_gradle_workflow(
    tmp_path: Path,
) -> None:
    root = _workflow_copy(tmp_path)
    workflow = root / ".github" / "workflows" / "intellij-plugin.yml"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(
            'java-version: "21"', 'java-version: "17"', 1
        ),
        encoding="utf-8",
    )

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["JETBRAINS_JDK21_EXACT"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("environment: jetbrains-marketplace", "environment: missing"),
        ('test -n "$PUBLISH_TOKEN"', "false"),
        ("needs: [authorize, attested-source]\n", "needs: [attested-source]\n"),
        (
            "needs: [authorize, validate, compatibility, attested-source]",
            "needs: [validate, compatibility, attested-source]",
        ),
    ],
)
def test_release_integrity_rejects_jetbrains_authorization_route_bypass(
    tmp_path: Path, old: str, new: str
) -> None:
    root = _workflow_copy(tmp_path)
    workflow = root / ".github" / "workflows" / "jetbrains-marketplace.yml"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(old, new), encoding="utf-8"
    )

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["JETBRAINS_MARKETPLACE_AUTHORIZATION_EARLY"]
    assert result["next_action"]["action"] == "repair_release_workflow"


def test_release_integrity_rejects_intellij_compatibility_configuration_regression(
    tmp_path: Path,
) -> None:
    root = _workflow_copy(tmp_path)
    settings = root / "editors" / "intellij" / "settings.gradle.kts"
    settings.write_text(
        settings.read_text(encoding="utf-8").replace(
            'version "2.4.10"', 'version "2.1.20"'
        ),
        encoding="utf-8",
    )

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["INTELLIJ_COMPATIBILITY_DECLARED"]


def test_release_integrity_rejects_missing_repair_scope_confirmation(
    tmp_path: Path,
) -> None:
    root = _workflow_copy(tmp_path)
    actions = (
        root
        / "editors"
        / "intellij"
        / "src"
        / "main"
        / "kotlin"
        / "app"
        / "factoryline"
        / "intellij"
        / "FactoryLineActions.kt"
    )
    actions.write_text(
        actions.read_text(encoding="utf-8").replace(
            'FactoryLineExecutionConfirmation.confirm(project, "Prepare Repair Scope")',
            "true",
        ),
        encoding="utf-8",
    )

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["INTELLIJ_COMPATIBILITY_DECLARED"]


def test_release_integrity_rejects_huggingface_metadata_that_would_fail_remotely(
    tmp_path: Path,
) -> None:
    root = _workflow_copy(tmp_path)
    readme = root / "deploy" / "huggingface" / "README.md"
    original = readme.read_text(encoding="utf-8")
    mutated, count = re.subn(
        r"(?m)^short_description: [^\r\n]+$",
        f"short_description: {'x' * 61}",
        original,
    )
    assert count == 1 and mutated != original
    readme.write_text(mutated, encoding="utf-8")

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["HUGGINGFACE_METADATA_PREFLIGHT"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('test -n "$HF_TOKEN"', "false"),
        ("HF_TOKEN: ${{ secrets.HF_TOKEN }}", "HF_TOKEN: missing"),
    ],
)
def test_release_integrity_rejects_missing_huggingface_authorization(
    tmp_path: Path, old: str, new: str
) -> None:
    root = _workflow_copy(tmp_path)
    workflow = root / ".github" / "workflows" / "huggingface-space.yml"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(old, new), encoding="utf-8"
    )

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["HUGGINGFACE_AUTHORIZATION_EARLY"]
    assert result["next_action"]["action"] == "repair_release_workflow"


def test_release_integrity_rejects_late_huggingface_authorization(
    tmp_path: Path,
) -> None:
    root = _workflow_copy(tmp_path)
    workflow = root / ".github" / "workflows" / "huggingface-space.yml"
    content = workflow.read_text(encoding="utf-8")
    authorizer = """      - name: Require Hugging Face token before candidate work
        shell: bash
        env:
          HF_TOKEN: ${{ secrets.HF_TOKEN }}
        run: |
          set -euo pipefail
          test -n \"$HF_TOKEN\" || {
            echo \"HF_TOKEN is required before Hugging Face Space candidate work.\" >&2
            exit 1
          }
"""
    assert authorizer in content
    workflow.write_text(
        content.replace(authorizer, "").replace(
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
            + authorizer,
            1,
        ),
        encoding="utf-8",
    )

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["HUGGINGFACE_AUTHORIZATION_EARLY"]


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        ("include-package-data = false\n", ""),
        ('"data/janitor/specs/janitor-rotation.yml"', '"data/**/*.yml"'),
        (', "studio_janitor.html"', ""),
        (', "studio_activity.html"', ""),
    ],
)
def test_release_integrity_rejects_unsafe_python_package_data(
    tmp_path: Path, original: str, replacement: str
) -> None:
    root = _workflow_copy(tmp_path)
    project = root / "pyproject.toml"
    source = project.read_text(encoding="utf-8")
    assert original in source
    project.write_text(source.replace(original, replacement), encoding="utf-8")

    result = release_integrity(root)

    assert result["ok"] is False
    assert result["failed_check_ids"] == ["PYTHON_PACKAGE_DATA_EXPLICIT"]


def test_release_integrity_cli_is_machine_readable(capsys) -> None:
    assert main(["release", "integrity", "--root", str(ROOT), "--json"]) == 0

    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is True
    assert result["next_action"]["action"] == "review_external_publish_gates"


def test_release_integrity_text_render_keeps_authority_boundary() -> None:
    text = render_release_integrity(release_integrity(ROOT))

    assert "release integrity: ready for external-gate review" in text
    assert "PASS RELEASE_FAN_IN_EXACT" in text
    assert (
        "authority: no execution, publication, credential, or approval authority"
        in text
    )


@pytest.mark.parametrize(
    "ages,draft,admitted",
    [
        ([9], False, True),
        ([1], False, False),
        ([9, 10, 11, 12], False, False),
        ([0], True, True),
    ],
)
def test_publication_guard_uses_published_timestamps(tmp_path, ages, draft, admitted):
    import os
    import subprocess
    import sys
    from datetime import datetime, timedelta, timezone
    import yaml

    workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text())
    step = next(
        item
        for item in workflow["jobs"]["guard"]["steps"]
        if item.get("name")
        == "Enforce cadence using actual GitHub publication timestamps"
    )
    script = step["run"].split("python - <<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    now = datetime.now(timezone.utc)
    (tmp_path / "release-train.json").write_text(
        json.dumps(
            {
                "cadence": {
                    "effective_at": (now - timedelta(days=60)).isoformat(),
                    "max_releases_30d": 4,
                    "minimum_days_between_releases": 7,
                }
            }
        )
    )
    history = [
        {
            "draft": draft,
            "created_at": "2000-01-01T00:00:00Z",
            "published_at": None if draft else (now - timedelta(days=age)).isoformat(),
        }
        for age in ages
    ]
    (tmp_path / "release-history.json").write_text(json.dumps([history]))
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env={**os.environ, "RUNNER_TEMP": str(tmp_path), "CADENCE_EXCEPTION_TAG": ""},
        capture_output=True,
        text=True,
    )
    assert (result.returncode == 0) is admitted, result.stderr


@pytest.mark.parametrize(
    "channel,tag,valid",
    [
        ("vscode", "vscode-v1.0.2+build.1", True),
        ("jetbrains", "jetbrains-v1.0.2+build.2", True),
        ("vscode", "vscode-v1.0.3+build.1", False),
        ("vscode", "vscode-v1.0.2+build.0", False),
        ("vscode", "vscode-v1.0.2+other.1", False),
        ("core", "v0.47.0+build.1", False),
    ],
)
def test_editor_build_revision_preserves_package_version(channel, tag, valid):
    source = {
        "version": "0.47.0",
        "platform_versions": {"vscode": "1.0.2", "intellij": "1.0.2"},
    }
    if valid:
        candidate._validate_channel_tag(source, channel, tag)
    else:
        with pytest.raises(ValueError, match="candidate tag must match"):
            candidate._validate_channel_tag(source, channel, tag)


@pytest.mark.parametrize(
    "version,tag,valid",
    [
        ("1.0.0rc1", "v1.0.0-rc1", True),
        ("1.0.0rc12", "v1.0.0-rc12", True),
        ("1.0.0", "v1.0.0", True),
        ("1.0.0rc1", "v1.0.0rc1", False),
        ("1.0.0rc1", "v1.0.0-rc2", False),
        ("1.0.0rc1", "v1.0.0-RC1", False),
        ("1.0.0rc0", "v1.0.0-rc0", False),
        ("1.0.0", "v1.0.0-rc1", False),
    ],
)
def test_core_prerelease_tag_maps_to_the_pep440_package_version(version, tag, valid):
    from factoryline.architecture_health import _candidate_tag_pattern

    source = {"version": version, "platform_versions": {}}
    if valid:
        candidate._validate_channel_tag(source, "core", tag)
        assert candidate.core_tag_version(tag) == version
        assert re.fullmatch(_candidate_tag_pattern("v", "core"), tag)
        wheel = f"factoryline_code_factory-{version}-py3-none-any.whl"
        assert candidate._artifact_version(wheel) == version
    else:
        with pytest.raises(ValueError, match="candidate tag must match"):
            candidate._validate_channel_tag(source, "core", tag)


def test_release_workflows_admit_the_same_core_prerelease_tags():
    root = Path(__file__).resolve().parents[1] / ".github" / "workflows"
    guards = {
        "publish.yml": r"RELEASE_TAG\" =~ (\^v\S+\$) \]\]",
        "attest-release.yml": r"RELEASE_TAG\" =~ (\^v\S+\$) \]\]",
        "publish-from-tag.yml": r"GITHUB_REF\" =~ \^refs/tags/(v\S+\$) \]\]",
    }
    for name, finder in guards.items():
        pattern = re.search(finder, (root / name).read_text(encoding="utf-8"))
        assert pattern, name
        guard = pattern.group(1).lstrip("^").rstrip("$")
        for tag in ("v1.0.0", "v1.0.0-rc1"):
            assert re.fullmatch(guard, tag), (name, tag)
        for tag in ("v1.0.0rc1", "v1.0.0-rc0", "v1.0.0-beta1"):
            assert not re.fullmatch(guard, tag), (name, tag)


def test_release_preflight_cli_writes_machine_receipt(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    source = tmp_path / "factoryline"
    source.mkdir()
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nversion = "0.46.3"\n', encoding="utf-8"
    )
    (source / "__init__.py").write_text('__version__ = "0.46.3"\n', encoding="utf-8")
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    monkeypatch.setattr(
        candidate,
        "release_cadence_status",
        lambda _root: {
            "available": True,
            "admission": True,
            "state": "eligible",
            "release_train_status": "valid",
            "reason": "fixture cadence admitted",
        },
    )
    monkeypatch.setattr(
        candidate,
        "evaluate_architecture_health",
        lambda _root, *, strict=False: {
            "decision": "HEALTHY",
            "regressions": [],
            "baseline_debt": [],
        },
    )
    contract = tmp_path / "contract.json"
    contract.write_text(
        json.dumps(
            {
                "schema": "factory.release-contract.v1",
                "feature": "release",
                "candidate": {"source_version": "0.46.3", "source_commit": "a" * 40},
            }
        ),
        encoding="utf-8",
    )
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    (artifacts / "factoryline_code_factory-0.46.3.tar.gz").write_bytes(b"candidate")
    out = tmp_path / ".factory" / "preflight.json"

    assert (
        main(
            [
                "release",
                "preflight",
                "--root",
                str(tmp_path),
                "--contract",
                str(contract),
                "--artifact-dir",
                str(artifacts),
                "--out",
                str(out),
                "--json",
            ]
        )
        == 0
    )
    emitted = json.loads(capsys.readouterr().out)
    written = json.loads(out.read_text(encoding="utf-8"))

    assert emitted["marker"] == "RELEASE_CANDIDATE_PREFLIGHT_WRITTEN"
    assert written["ok"] is True
    assert written["authority"]["publication"] is False
    assert len(written["receipt_sha256"]) == 64


def test_structured_ok_receipt_is_accepted(tmp_path):
    path = tmp_path / "release-preflight.json"
    path.write_text(
        json.dumps(
            {
                "ok": True,
                "schema": "factory.release-candidate-preflight.v1",
                "marker": "RELEASE_CANDIDATE_PREFLIGHT_WRITTEN",
            }
        ),
        encoding="utf-8",
    )
    assert verify_release_preflight(path)["ok"] is True
    assert verify_release_preflight_main([str(path)]) == 0


def test_failed_or_malformed_receipt_is_rejected(tmp_path):
    failed = tmp_path / "failed.json"
    failed.write_text(json.dumps({"ok": False}), encoding="utf-8")
    malformed = tmp_path / "malformed.json"
    malformed.write_text("[]", encoding="utf-8")
    assert verify_release_preflight_main([str(failed)]) == 1
    assert verify_release_preflight_main([str(malformed)]) == 1


@pytest.mark.parametrize(
    ("filename", "tag", "environment"),
    [
        ("openvsx.yml", "vscode-v1.3.6", "openvsx"),
        ("vscode-marketplace.yml", "vscode-v1.3.6", "vscode-marketplace"),
        ("jetbrains-marketplace.yml", "jetbrains-v1.3.6", "jetbrains-marketplace"),
    ],
)
def test_editor_exception_receipt_binds_protected_dispatch(
    tmp_path, monkeypatch, filename, tag, environment
):
    import yaml
    from datetime import datetime

    workflow = yaml.safe_load((ROOT / ".github/workflows" / filename).read_text())
    triggers = workflow.get("on", workflow.get(True))
    assert (
        triggers["workflow_dispatch"]["inputs"]["cadence_exception_reason"]["default"]
        == ""
    )
    step = next(
        s
        for s in workflow["jobs"]["validate"]["steps"]
        if s.get("name") == "Require the sealed candidate preflight"
    )
    assert any(
        f'test "$RELEASE_REF" = {tag}' in s.get("run", "")
        for s in workflow["jobs"]["validate"]["steps"]
    )
    assert any(
        'test "$GITHUB_ACTOR" = zrk222' in s.get("run", "")
        for s in workflow["jobs"]["validate"]["steps"]
    )
    assert '"${exception_args[@]}"' in step["run"]
    code = step["run"].split("<<'PY'\n", 1)[1].split("\nPY", 1)[0]
    prepare_step = next(
        s
        for s in workflow["jobs"]["validate"]["steps"]
        if s.get("name") == "Prepare source-bound release contract"
    )
    assert prepare_step["env"]["APPROVED_BY"] == "${{ github.actor }}"
    assert '--approved-by "$APPROVED_BY"' in prepare_step["run"]
    approved_by = prepare_step["env"]["APPROVED_BY"].replace(
        "${{ github.actor }}", "zrk222"
    )
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".factory").mkdir()
    # This fixture validates historical receipt identity, isolated from production policy.
    release_train = json.loads((ROOT / "release-train.json").read_text())
    release_train["cadence"]["exceptions_enabled"] = True
    (tmp_path / "release-train.json").write_text(json.dumps(release_train))
    contract = tmp_path / "contract.json"
    contract.write_text(json.dumps({"approved_by": approved_by}))
    for key, value in {
        "RELEASE_CONTRACT_PATH": str(contract),
        "RELEASE_REF": tag,
        "PUBLISH": "true",
        "EXCEPTION_REASON": "Owner authorized this one release",
        "EXCEPTION_VERSION": "1.3.6",
        "GITHUB_ACTOR": "zrk222",
        "GITHUB_ACTIONS": "true",
        "GITHUB_RUN_ID": "123",
        "GITHUB_RUN_ATTEMPT": "1",
    }.items():
        monkeypatch.setenv(key, value)
    for command in (
        ["init", "-q"],
        ["config", "user.name", "release"],
        ["config", "user.email", "release@example.invalid"],
        ["commit", "-q", "--allow-empty", "-m", "candidate"],
    ):
        subprocess.run(["git", *command], cwd=tmp_path, check=True)
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True
    ).strip()
    for blank in ("", "1.1.4"):
        with monkeypatch.context() as unnamed:
            unnamed.setenv("EXCEPTION_VERSION", blank)
            refused = _run_workflow_python(code, tmp_path)
        assert refused.returncode and "exact version" in refused.stderr
    assert not (tmp_path / ".factory/release-cadence-exception.json").exists()
    issued = _run_workflow_python(code, tmp_path)
    assert issued.returncode == 0, issued.stderr
    receipt = json.loads(
        (tmp_path / ".factory/release-cadence-exception.json").read_text()
    )
    assert receipt["candidate_tag"] == tag
    assert receipt["monthly_cap_exception"] is True
    assert receipt["source_commit"] == commit
    assert receipt["environment"] == environment
    assert receipt["publish_enabled"] and receipt["environment_authorized"]
    assert (
        datetime.fromisoformat(receipt["expires_at"].replace("Z", "+00:00"))
        - datetime.fromisoformat(receipt["issued_at"].replace("Z", "+00:00"))
    ).total_seconds() == 1800
    from factoryline.release_candidate import (
        _cadence_admission,
        _cadence_exception_payload,
    )

    validated = _cadence_exception_payload(
        tmp_path,
        Path(".factory/release-cadence-exception.json"),
        {
            "version": "0.48.1",
            "commit": commit,
            "platform_versions": {"vscode": "1.3.6", "intellij": "1.3.6"},
        },
        "vscode" if environment != "jetbrains-marketplace" else "jetbrains",
        tag,
        {"approved_by": approved_by},
    )
    admitted, _, _ = _cadence_admission(
        {
            "release_train_status": "valid",
            "available": True,
            "admission": False,
            "state": "rate_limited",
            "max_releases_30d": 4,
            "recent_count": 5,
            "reason": "Five existing tags exceed the four-tag cap.",
        },
        validated,
    )
    assert admitted is True
    if environment == "openvsx":
        with pytest.raises(ValueError, match="candidate identity"):
            _cadence_exception_payload(
                tmp_path,
                Path(".factory/release-cadence-exception.json"),
                {"commit": commit, "platform_versions": {"vscode": "1.3.6"}},
                "vscode",
                tag,
                {"approved_by": "other"},
            )
        return
    contract.write_text(json.dumps({"approved_by": "other"}))
    refused = _run_workflow_python(code, tmp_path)
    assert refused.returncode and "AssertionError" in refused.stderr


def test_vscode_defaults_to_protected_cli_and_keeps_website_upload_opt_in():
    import yaml

    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/vscode-marketplace.yml").read_text()
    )
    triggers = workflow.get("on", workflow.get(True))
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert inputs["publish"]["default"] is False
    assert inputs["web_upload"]["default"] is False
    assert "inputs.publish == true" in workflow["jobs"]["publish"]["if"]
    assert "inputs.web_upload != true" in workflow["jobs"]["publish"]["if"]
    assert workflow["jobs"]["authorize"]["environment"] == "vscode-marketplace"
    assert "needs.authorize.result == 'success'" in workflow["jobs"]["validate"]["if"]
    credential, website = workflow["jobs"]["authorize"]["steps"]
    assert credential["if"] == "inputs.web_upload != true"
    assert credential["env"]["VSCE_PAT"] == "${{ secrets.VSCE_PAT }}"
    assert 'test -n "$VSCE_PAT"' in credential["run"]
    assert "secrets.VSCE_PAT" not in credential["run"]
    assert website["if"] == "inputs.web_upload == true"
    assert "VSCE_PAT" not in website["run"]
    prepare = next(
        step
        for step in workflow["jobs"]["validate"]["steps"]
        if step.get("name") == "Prepare source-bound release contract"
    )
    assert '--feature "vscode-${RELEASE_REF//+/-}"' in prepare["run"]


def test_vscode_marketplace_token_is_passed_through_step_environment() -> None:
    workflow = (ROOT / ".github" / "workflows" / "vscode-marketplace.yml").read_text(
        encoding="utf-8"
    )
    authorize = workflow.split("  authorize:", 1)[1].split("  validate:", 1)[0]

    assert "VSCE_PAT: ${{ secrets.VSCE_PAT }}" in authorize
    assert 'test -n "$VSCE_PAT"' in authorize
    assert 'test -n "${{ secrets.VSCE_PAT }}"' not in authorize


def _mobile_cloud_project(root, platform="both", framework="native"):
    def git(*args):
        return subprocess.check_output(
            ["git", *args], cwd=root, text=True, timeout=10
        ).strip()

    git("init", "-q")
    (root / ".gitignore").write_text(".factory/\n", encoding="utf8")
    git("add", ".gitignore")
    git(
        "-c",
        "user.name=AppForge",
        "-c",
        "user.email=cf@example.test",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "mobile",
    )
    candidate = _write(
        root / ".factory/candidate.json",
        {
            "schema": "factory.appforge.release-candidate.v1",
            "candidate": CANDIDATE | {"source_commit": git("rev-parse", "HEAD")},
            "mobile_workflow": {"platform": platform, "framework": framework},
            "notes": "private-device-label",
        },
    )
    base = ["appforge", "cloud", "--root", str(root), "--json"]
    packet = root / ".factory/appforge/cloud.json"
    return candidate, packet, base


@pytest.mark.parametrize(
    ("platform", "framework", "targets"),
    [
        ("android", "native", ["android"]),
        ("ios", "expo", ["ios"]),
        ("both", "flutter", ["android", "ios"]),
        ("both", "kmp", ["android", "ios"]),
    ],
)
def test_mobile_cloud_handoff_round_trip(
    tmp_path, capsys, monkeypatch, platform, framework, targets
):
    import socket

    monkeypatch.setattr(
        socket.socket, "connect", lambda *_: pytest.fail("outbound connection")
    )
    candidate, packet, base = _mobile_cloud_project(tmp_path, platform, framework)
    args = base + ["--candidate", str(candidate), "--out", str(packet)]
    assert main(args) == 0
    prepared = json.loads(capsys.readouterr().out)
    digest = prepared["handoff_sha256"]
    raw = packet.read_text(encoding="utf8")
    assert sorted(json.loads(raw)["tasks"]) == targets
    assert digest in prepared["next_action"]
    for private in (
        "private-device-label",
        str(tmp_path),
        CANDIDATE["bundle_identifier"],
    ):
        assert private not in raw and private not in str(prepared)
    assert main(args) == 2
    capsys.readouterr()
    assert packet.read_text(encoding="utf8") == raw
    monkeypatch.setattr("shutil.which", lambda exe: "/tools/" + exe)
    monkeypatch.setattr(sys, "platform", "darwin")
    assert main(base + ["--verify", str(packet), "--sha256", digest]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["marker"] == "APPFORGE_CLOUD_PREFLIGHT_OK"
    assert result["ready"] == targets and not result["missing"]
    assert not any(result["authority"].values())
    assert not any(prepared["authority"].values())


def test_mobile_cloud_blocks_drift_and_invalid_content(tmp_path, capsys):
    from factoryline import compat_sha

    candidate, packet, base = _mobile_cloud_project(tmp_path)
    assert main(base + ["--candidate", str(candidate), "--out", str(packet)]) == 0
    digest = json.loads(capsys.readouterr().out)["handoff_sha256"]
    verify = base + ["--verify", str(packet), "--sha256"]
    data = json.loads(packet.read_text(encoding="utf8"))
    extra = data | {"instructions": "private-device-label"}
    _write(packet, extra)
    for supplied in (digest, compat_sha(extra)):
        assert main(verify + [supplied]) == 2
        assert "private-device-label" not in capsys.readouterr().err
    _write(packet, data)
    (tmp_path / "unsaved.py").write_text("pass\n")
    assert main(verify + [digest]) == 2
    assert "APPFORGE_CLOUD_DIRTY" in capsys.readouterr().err
    (tmp_path / "unsaved.py").unlink()
    _write(packet, data | {"source_commit": "0" * 40})
    assert main(verify + [compat_sha(data | {"source_commit": "0" * 40})]) == 2
    assert "APPFORGE_CLOUD_DRIFT" in capsys.readouterr().err


def test_mobile_cloud_partial_runner_never_claims_build(tmp_path, capsys, monkeypatch):
    candidate, packet, base = _mobile_cloud_project(tmp_path)
    assert main(base + ["--candidate", str(candidate), "--out", str(packet)]) == 0
    digest = json.loads(capsys.readouterr().out)["handoff_sha256"]
    monkeypatch.setattr(
        "shutil.which", lambda exe: exe if exe in {"java", "adb"} else None
    )
    monkeypatch.setattr(sys, "platform", "linux")
    verify = base + ["--verify", str(packet), "--sha256", digest]
    assert main(verify) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["ready"] == ["android"]
    assert result["missing"] == {"ios": ["xcodebuild", "xcrun", "macOS"]}
    assert result["authority"]["native_build"] is False
    assert main([a for a in verify if a != "--json"]) == 1
    assert "ios needs xcodebuild" in capsys.readouterr().out


@pytest.mark.parametrize("platform", ["windows", "android\nrun other", ["ios"]])
def test_mobile_cloud_rejects_untrusted_target(tmp_path, capsys, platform):
    candidate, packet, base = _mobile_cloud_project(tmp_path, platform)
    assert main(base + ["--candidate", str(candidate), "--out", str(packet)]) == 2
    assert "APPFORGE_CLOUD_INVALID" in capsys.readouterr().err
    assert not packet.exists()


def test_mobile_cloud_accepts_only_exact_untracked_packet(
    tmp_path, capsys, monkeypatch
):
    candidate, packet, base = _mobile_cloud_project(tmp_path, "android")
    assert main(base + ["--candidate", str(candidate), "--out", str(packet)]) == 0
    digest = json.loads(capsys.readouterr().out)["handoff_sha256"]
    receiver = tmp_path / "runner"
    receiver.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=receiver, check=True, timeout=10)
    (receiver / ".factory").mkdir()
    new_path = receiver / ".factory/cloud.json"
    new_path.write_bytes(packet.read_bytes())
    # Exercise the untracked input check without any allowlist in .gitignore.
    (receiver / "readme").write_text("mobile")
    subprocess.run(["git", "add", "readme"], cwd=receiver, check=True, timeout=10)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=CF",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "init",
        ],
        cwd=receiver,
        check=True,
        timeout=10,
    )
    verify = [
        "appforge",
        "cloud",
        "--root",
        str(receiver),
        "--verify",
        str(new_path),
        "--sha256",
        digest,
        "--json",
    ]
    assert main(verify) == 2
    assert "APPFORGE_CLOUD_DRIFT" in capsys.readouterr().err
    (receiver / ".factory/other").write_text("untracked")
    assert main(verify) == 2
    assert "APPFORGE_CLOUD_DIRTY" in capsys.readouterr().err


def test_onboarding_evidence_requires_independent_purchase_proof(tmp_path):
    from factoryline.appforge_device_reality import onboarding_evidence

    policy, evidence, _ = _journey_case(tmp_path)
    findings = []
    assert onboarding_evidence(policy, evidence, set(), findings) == {}
    assert "purchase and restore" in findings[0]["detail"]
    valid = onboarding_evidence(policy, evidence, {"purchase_and_restore"}, [])
    assert valid["onboarding"]["milestones"] == len(evidence["onboarding"])


@pytest.mark.parametrize("verify", [False, True])
def test_codex_cloud_handoff_rejects_ambiguous_direction(tmp_path, verify):
    from argparse import Namespace

    from factoryline.appforge_eas import codex_cloud_handoff
    from factoryline.appforge_evidence_kit import RevenueForgeError

    packet = tmp_path / "handoff.json"
    args = Namespace(verify=verify, out=packet, sha256="a" * 64)
    with pytest.raises(RevenueForgeError) as error:
        codex_cloud_handoff(tmp_path, args)
    assert error.value.code == "APPFORGE_CLOUD_INVALID"
    assert not packet.exists()
