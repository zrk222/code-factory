"""CI gate: security_sensors triptych selftest + pack seal integrity."""

import json
from pathlib import Path

import pytest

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


def test_pack_envelope_payload_hash_integrity_only():
    """Integrity check only: the envelope's payload hash matches its payload.
    The ed25519 signature (issuer "local-dev") is NOT verified here."""
    sig = PACK_ROOT / "pack.signature.json"
    if not sig.exists():
        pytest.skip("pack not sealed in this checkout")
    import base64
    import hashlib

    env = json.loads(sig.read_text(encoding="utf-8"))
    assert env["schema"] == "factory.dsse.envelope.v1"
    calc = hashlib.sha256(base64.b64decode(env["payload"])).hexdigest()
    assert calc == env["payload_sha256"]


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
