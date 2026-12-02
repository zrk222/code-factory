"""CI gate: security_sensors triptych selftest + pack signature verification."""

import json
from pathlib import Path

import pytest

from factoryline.capability_packs import validate_pack
from factoryline.security_sensors import run_selftest

PACK_ROOT = (
    Path(__file__).resolve().parents[1]
    / "factoryline"
    / "builtin_packs"
    / "security-sensors"
)


def test_triptych_selftest_green():
    results = run_selftest()
    assert results["pass"] is True, json.dumps(results, indent=1)


def test_pack_manifest_house_schema():
    text = (PACK_ROOT / "pack.yaml").read_text(encoding="utf-8")
    assert "factory.capability_pack.v1" in text
    for marker in ("php", "ruby", "go", "typescript"):
        assert marker in text, marker


def test_security_sensors_pack_verifies_the_release_signature():
    receipt = validate_pack(PACK_ROOT)
    assert receipt["valid"], receipt["errors"]
    assert receipt["signature"]["verified"] is True
    assert receipt["signature"]["keyid"] == "code-factory-security-sensors-2026-12"
    assert receipt["mutations"]["rejected"] == receipt["mutations"]["attempted"] == 10


def test_rust_backend_optional_parity_smoke(tmp_path):
    import importlib.util

    if importlib.util.find_spec("factoryline.security_sensors.sensors_rs") is None:
        pytest.skip("rust wheel not built in this environment")
    from factoryline.security_sensors.core import scan_tree

    (tmp_path / "v.php").write_text("<?php eval($_GET['x']);", encoding="utf-8")
    r_rust = scan_tree(tmp_path, engine="rust")
    r_py = scan_tree(tmp_path, engine="python")
    assert r_rust["finding_count"] == r_py["finding_count"] >= 1
    assert {f["sha256"] for f in r_rust["findings"]} == {
        f["sha256"] for f in r_py["findings"]
    }
