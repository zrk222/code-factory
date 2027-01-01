from __future__ import annotations

import hashlib
import json
from pathlib import Path

import yaml
import pytest

from factoryline.cli import main
from factoryline.full_stack_ux_spec import (
    FullStackUXSpecError,
    validate_ux_harness_spec,
    verify_ux_harness_spec_receipt,
)


def _direct_spec(root: Path) -> Path:
    for path in (
        root / "storyboard.json",
        root / "screens" / "iphone.png",
        root / "screens" / "ipad.png",
        root / "fastlane.json",
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"evidence")
    digest = hashlib.sha256(b"evidence").hexdigest()
    value = {
        "apiVersion": "code-factory.io/v1alpha1",
        "kind": "FullStackUXHarness",
        "metadata": {
            "name": "demo",
            "targetAppId": "com.example.demo",
            "version": "1.2.3",
        },
        "harnessConfig": {
            "visualMedia": {
                "storyboardManifest": "storyboard.json",
                "screenshotPaths": ["screens/iphone.png", "screens/ipad.png"],
            },
            "privacyToListing": {
                "declaredPermissions": ["camera"],
                "appStorePrivacyLabelHash": digest,
            },
            "releaseChain": {
                "xcodeSigningVerified": True,
                "fastlaneReceiptPath": "fastlane.json",
            },
            "designSystem": {
                "designTokensHash": digest,
                "hierarchyRulesVerified": True,
            },
            "productionSignal": {
                "telemetryProvider": "local-export",
                "crashReportingVerified": True,
            },
            "androidParity": {
                "gradleBuildVariant": "release",
                "adbDeviceLogsHash": digest,
            },
        },
        "triageRules": [
            {
                "ruleId": "visual-001",
                "category": "visual_media",
                "severity": "BLOCKER",
                "failureMessage": "iPad media is missing",
            }
        ],
    }
    path = root / "full-stack-ux-harness-v1.ssat.yaml"
    path.write_text(yaml.safe_dump(value, sort_keys=False), encoding="utf-8")
    return path


def test_current_legacy_ssat_projects_to_all_six_mobile_categories(tmp_path: Path):
    source = tmp_path / "full-stack-ux-harness-v1.ssat.yaml"
    source.write_text(
        (
            Path(__file__).parents[1] / "specs/ssat/full-stack-ux-harness-v1.ssat.yaml"
        ).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    result = validate_ux_harness_spec(tmp_path, source, out=tmp_path / "receipt.json")
    assert result["ok"] is True
    assert result["marker"] == "FULL_STACK_UX_HARNESS_SPEC_VALIDATED"
    assert [item["category"] for item in result["mobile_categories"]] == [
        "visual_media",
        "privacy_to_listing",
        "release_chain",
        "design_system",
        "production_signal",
        "android_parity",
    ]
    assert result["normalized_spec"]["legacy"]["feature"] == "full-stack-ux-harness-v1"


@pytest.mark.parametrize(
    "mutation",
    [
        "partial",
        "module",
        "module_extra",
        "signature",
        "duplicate_function",
        "dependency",
        "dependency_extra",
    ],
)
def test_legacy_optional_forge_declarations_fail_closed(tmp_path, mutation):
    value = yaml.safe_load(
        (
            Path(__file__).parents[1] / "specs/ssat/full-stack-ux-harness-v1.ssat.yaml"
        ).read_text()
    )
    if mutation == "partial":
        del value["language"]
    elif mutation == "module":
        value["modules"][0]["path"] = "elsewhere.py"
    elif mutation == "module_extra":
        value["modules"][0]["approved"] = True
    elif mutation == "signature":
        value["modules"][0]["functions"][0]["args"] = ["not an identifier"]
    elif mutation == "duplicate_function":
        value["modules"][0]["functions"] *= 2
    elif mutation == "dependency":
        value["dependencies"][0]["from"] = "unrelated"
    else:
        value["dependencies"][0]["passed"] = True
    path = tmp_path / "legacy.yaml"
    path.write_text(yaml.safe_dump(value))
    result = validate_ux_harness_spec(tmp_path, path)
    assert result["ok"] is False
    assert result["findings"]


def test_legacy_without_any_forge_declaration_remains_compatible(tmp_path):
    value = yaml.safe_load(
        (
            Path(__file__).parents[1] / "specs/ssat/full-stack-ux-harness-v1.ssat.yaml"
        ).read_text()
    )
    for key in ("name", "language", "modules", "dependencies"):
        del value[key]
    path = tmp_path / "legacy.yaml"
    path.write_text(yaml.safe_dump(value))
    assert validate_ux_harness_spec(tmp_path, path)["ok"] is True


def test_direct_contract_validates_hashes_paths_and_replays(tmp_path: Path):
    source = _direct_spec(tmp_path)
    result = validate_ux_harness_spec(tmp_path, source)
    assert result["ok"] is True
    assert result["normalized_spec"]["metadata"]["specFile"] == source.name
    assert verify_ux_harness_spec_receipt(tmp_path, result["path"])["ok"] is True


def test_direct_contract_blocks_unknown_category_and_receipt_is_immutable(
    tmp_path: Path,
):
    source = _direct_spec(tmp_path)
    value = yaml.safe_load(source.read_text(encoding="utf-8"))
    value["triageRules"][0]["category"] = "unsupported"
    source.write_text(yaml.safe_dump(value, sort_keys=False), encoding="utf-8")
    result = validate_ux_harness_spec(tmp_path, source, out=tmp_path / "blocked.json")
    assert result["ok"] is False
    assert result["marker"] == "FULL_STACK_UX_HARNESS_SPEC_BLOCKED"
    assert result["findings"][0]["code"] == "E_UX_SPEC_SCHEMA"
    try:
        validate_ux_harness_spec(tmp_path, source, out=tmp_path / "blocked.json")
    except FullStackUXSpecError as error:
        assert error.code == "E_UX_SPEC_OUTPUT_EXISTS"
    else:
        raise AssertionError("expected immutable receipt refusal")


def test_duplicate_yaml_keys_fail_closed(tmp_path: Path):
    source = tmp_path / "duplicate.yaml"
    source.write_text(
        "feature: full-stack-ux-harness-v1\nfeature: other\n", encoding="utf-8"
    )
    try:
        validate_ux_harness_spec(tmp_path, source, out=tmp_path / "receipt.json")
    except FullStackUXSpecError as error:
        assert error.code == "E_UX_SPEC_DUPLICATE_KEY"
    else:
        raise AssertionError("expected duplicate-key refusal")


def test_cli_spec_validate_and_verify_are_read_only_replay_commands(
    tmp_path: Path, capsys
):
    source = _direct_spec(tmp_path)
    assert (
        main(
            [
                "quality-harness",
                "spec-validate",
                source.name,
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is True
    assert (
        main(
            [
                "quality-harness",
                "spec-verify",
                result["path"],
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    replay = json.loads(capsys.readouterr().out)
    assert replay["ok"] is True


def _nested_merges(levels):
    """Inline each level, so only the set constructor would ever expand the chain."""
    body = "&a0 {" + ", ".join(f"k{n}: 1" for n in range(9)) + "}"
    for level in range(1, levels + 1):
        aliases = ", ".join([f"*a{level - 1}"] * 8)
        body = f"&a{level} {{<<: [{body}, {aliases}]}}"
    return f"x: !!set\n  <<: {body}"


# Some libyaml builds refuse extreme nesting themselves, before the depth check.
_TOO_DEEP = "nested too deeply|while increasing flow level"


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        (_nested_merges(9), "could not determine a constructor"),
        ("- !!set {<<: {b: 1}}", "could not determine a constructor"),
        ("a: &x {k: 1}\nb: {<<: *x}", "could not determine a constructor"),
        ("a: {=: 1}", "could not determine a constructor"),
        ("[" * 101 + "]" * 101, "nested too deeply"),
        ("[" * 5000 + "]" * 5000, _TOO_DEEP),
        ("{a: " * 5000 + "1" + "}" * 5000, _TOO_DEEP),
    ],
)
def test_unique_yaml_refuses_hostile_structure_before_building_it(
    monkeypatch, source, reason
):
    from factoryline import full_stack_ux_spec

    def unreachable(*_):
        raise AssertionError("hostile YAML must be refused before it is built")

    constructor = full_stack_ux_spec._UniqueKeyConstructor
    monkeypatch.setattr(constructor, "construct_document", unreachable)
    with pytest.raises(yaml.YAMLError, match=reason):
        full_stack_ux_spec.read_unique_yaml(source)


def test_unique_yaml_still_reads_shared_values_and_empty_input():
    from factoryline.full_stack_ux_spec import read_unique_yaml

    shared = [1, {"b": "c"}]
    assert read_unique_yaml("a: &x [1, {b: c}]\nd: *x") == {"a": shared, "d": shared}
    assert read_unique_yaml("") is None
