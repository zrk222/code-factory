"""Security sensor pack, signature and fast CLI checks."""

import json
from pathlib import Path

import pytest

import factoryline.adoption as adoption
from factoryline.cli import main
from factoryline.security_sensors import library_breaches as lb
from factoryline.security_sensors.fast_checks import (
    format_dependency_checks,
    format_fast_checks,
    run_fast_checks,
)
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


def test_scoreboard_paths_route_to_the_same_sensor_inventory(tmp_path):
    from factoryline.redteam_bridge import SENSOR_EXTENSIONS
    from factoryline.security_sensors.core import EXT_LANG, _by_language, scan_tree

    assert SENSOR_EXTENSIONS <= set(EXT_LANG)
    paths = [tmp_path / name for name in ("entry.cjs", "helper.CJS")]
    for path in paths:
        path.write_text("module.exports = 42;", encoding="utf8")
    assert scan_tree(tmp_path, files=paths)["files_scanned"] == 2
    assert _by_language([{"uri": path.name} for path in paths])["ts_js"] == 2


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

    (tmp_path / "v.php").write_text(
        "SELECT id FROM fixture WHERE ref matches $_GET\n", encoding="utf-8"
    )
    r_rust = scan_tree(tmp_path, engine="rust")
    r_py = scan_tree(tmp_path, engine="python")
    assert r_rust["finding_count"] == r_py["finding_count"] >= 1
    assert {f["sha256"] for f in r_rust["findings"]} == {
        f["sha256"] for f in r_py["findings"]
    }


FAKE_SCAN = {
    "schema": "factory.repo-scan.v1",
    "state": "INCOMPLETE",
    "verdict": "INCOMPLETE",
    "assessment": {},
    "static_security": {"state": "CLEAN", "findings": []},
    "deep_audit": None,
    "evidence_limits": [],
    "next_actions": [],
    "scan_sha256": "a" * 64,
    "run_receipt_sha256": "b" * 64,
}


@pytest.fixture
def _hermetic(monkeypatch):
    lb._CACHE.clear()
    monkeypatch.setattr(adoption, "run_repo_scan", lambda *a, **k: dict(FAKE_SCAN))
    calls = []

    def fetch(queries):
        calls.append(queries)
        return [
            {"vulns": [{"id": "GHSA-test-0001"}]}
            if q["package"]["name"] == "bad"
            else {}
            for q in queries
        ]

    monkeypatch.setattr(lb, "_http_fetch", fetch)
    fetch.calls = calls
    yield fetch
    lb._CACHE.clear()


@pytest.fixture
def project(tmp_path):
    (tmp_path / "a.php").write_text(
        "SELECT id FROM fixture WHERE ref matches $_GET\n", encoding="utf-8"
    )
    (tmp_path / "requirements.txt").write_text(
        "bad==1.0\ngood==2.0\nloose>=1\n", encoding="utf-8"
    )
    return tmp_path


def scan_json(project, capsys, *extra):
    code = main(["scan", "--root", str(project), "--json", *extra])
    return code, json.loads(capsys.readouterr().out)


def test_json_scan_includes_fast_checks_sorted_and_advisory(project, capsys, _hermetic):
    code, out = scan_json(project, capsys, "--check-deps")
    fc = out["fast_checks"]
    assert code == 0  # advisory: findings do not change the exit code
    assert out["state"] == "INCOMPLETE" and out["verdict"] == "INCOMPLETE"
    assert out["run_receipt_sha256"] == "b" * 64  # receipt untouched
    assert fc["authority"] == "advisory" and fc["receipt_bound"] is False
    assert fc["patterns"]["finding_count"] == 1
    d = fc["dependencies"]
    assert (d["checked_count"], d["breach_count"], d["unpinned_count"]) == (3, 1, 1)
    assert d["manifests"] == ["requirements.txt"]
    assert [r["source"] for r in fc["findings"]] == ["dependency", "pattern"]
    assert all(r["severity"] == "error" for r in fc["findings"])
    assert len(_hermetic.calls) == 1  # one batched OSV request


@pytest.mark.parametrize("options", [[], ["--no-deps"]])
def test_no_deps_skips_network(project, capsys, _hermetic, options):
    _, out = scan_json(project, capsys, *options)
    assert out["fast_checks"]["dependencies"]["state"] == "SKIPPED"
    assert out["fast_checks"]["patterns"]["finding_count"] == 1
    assert _hermetic.calls == []


def test_no_fast_checks_removes_key_and_network(project, capsys, _hermetic):
    _, out = scan_json(project, capsys, "--no-fast-checks")
    assert "fast_checks" not in out
    assert _hermetic.calls == []


def test_sarif_never_runs_fast_checks(project, capsys, _hermetic):
    main(["scan", "--root", str(project), "--sarif"])
    capsys.readouterr()
    assert _hermetic.calls == []


def test_no_manifest_means_no_network(tmp_path, capsys, _hermetic):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    _, out = scan_json(tmp_path, capsys, "--check-deps")
    assert out["fast_checks"]["dependencies"]["state"] == "NO_MANIFESTS"
    assert _hermetic.calls == []


@pytest.mark.usefixtures("_hermetic")
def test_text_output_lines(project, capsys):
    assert main(["scan", "--root", str(project), "--check-deps"]) == 0
    text = capsys.readouterr().out
    assert "fast     : 1 pattern leads" in text
    assert "deps     : 3 packages from 1 manifest(s): 1 with known advisories" in text
    assert "ERROR DEP-KNOWN-ADVISORY" in text and "ERROR PHP-SQLI-002 a.php:1" in text
    assert text.index("DEP-KNOWN-ADVISORY") < text.index("PHP-SQLI-002")
    assert "advisory only; does not change the exit code" in text


@pytest.mark.usefixtures("_hermetic")
def test_osv_outage_is_partial_not_failure(project, capsys, monkeypatch):
    def boom(_):
        raise OSError("offline")

    monkeypatch.setattr(lb, "_http_fetch", boom)
    code, out = scan_json(project, capsys, "--check-deps")
    d = out["fast_checks"]["dependencies"]
    assert code == 0 and d["state"] == "PARTIAL" and d["unknown_count"] == 2


@pytest.mark.usefixtures("_hermetic")
def test_section_errors_are_contained(project, monkeypatch):
    from factoryline.security_sensors import fast_checks

    monkeypatch.setattr(
        fast_checks, "_sensor_section", lambda r: (_ for _ in ()).throw(ValueError("x"))
    )
    fc = run_fast_checks(project, deps=False)
    assert fc["patterns"]["state"] == "ERROR"
    assert fc["dependencies"]["state"] == "SKIPPED"


@pytest.mark.usefixtures("_hermetic")
def test_format_fast_checks_keeps_failed_dependencies_and_truncation_visible():
    deps = {"state": "ERROR", "message": "offline"}
    assert format_dependency_checks(deps) == "deps     : check failed (offline)"
    report = {"dependencies": deps, "findings": [{"path": "app.php"}]}
    assert format_fast_checks(report, limit=0) == [
        "deps     : check failed (offline)",
        "  (+1 more; use --json for all)",
        "fast     : advisory only; does not change the exit code.",
    ]


@pytest.mark.usefixtures("_hermetic")
def test_error_scan_result_gets_no_fast_checks(project, capsys, monkeypatch):
    def fail(*a, **k):
        raise ValueError("bad root")

    monkeypatch.setattr(adoption, "run_repo_scan", fail)
    code, out = scan_json(project, capsys)
    assert code == 2 and "fast_checks" not in out
