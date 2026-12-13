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


CANDIDATE = {
    "bundle_identifier": "app.example.calm",
    "version": "1.0",
    "build_number": "42",
    "source_commit": "abc123",
}


def _sha(value: bytes) -> str:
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
            "contract_sha256": _sha(contract.read_bytes()),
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
        return {"path": path.name, "sha256": _sha(path.read_bytes())}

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
