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


def test_builtin_security_routes_files_and_preserves_evidence(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy
    import hashlib

    inputs = {
        "web.ts": b"const option = {rejectUnauthorized:\n false};",
        "native.go": b"client := Config{ InsecureSkipVerify: true }",
        "build.gradle.kts": b"isAllowInsecureProtocol = true",
        "server.rs": b"client.danger_accept_invalid_certs(true);",
        "package.json": b'{"security":{"strict-ssl":false}}',
        ".github/settings.yaml": b"release:\n  verify_ssl: false\n",
        "Cargo.toml": b"[net]\nverify_ssl = false",
        "AndroidManifest.xml": b'<manifest xmlns:android="urn:android"><application android:debuggable="true"/></manifest>',
        "README": b"ordinary notes",
        "unknown.bin": b"\x00\x01\x80",
        "app.zip": b"PK\x03\x04",
        "doc.something": "note \u202e".encode(),
        "test.py": b"pass",
    }
    for name, data in inputs.items():
        dest = tmp_path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    paths = [{"path": name, "bytes": len(data)} for name, data in inputs.items()]
    first = check_file_policy(tmp_path, paths, 50)
    assert first["schema"] == "factory.file-policy.v1"
    assert first["state"] == "INCOMPLETE" and first["independent_review"] is False
    assert first["total"] == len(inputs) == sum(first["counts"].values())
    assert {row["path"] for row in first["leads"]} == set(inputs) - {
        "README",
        "app.zip",
        "unknown.bin",
        "test.py",
    }
    assert all(row["status"] == "lead" for row in first["leads"])
    binding = {r["path"]: r for r in first["files"]}
    assert binding["unknown.bin"]["handling"] == "binary"
    assert binding["app.zip"]["handling"] == "archive"
    assert binding["test.py"]["handling"] == "python_lane"
    assert binding["web.ts"]["sha256"] == hashlib.sha256(inputs["web.ts"]).hexdigest()
    assert first == check_file_policy(tmp_path, list(reversed(paths)), 50)
    (tmp_path / "web.ts").write_bytes(inputs["web.ts"].replace(b"false", b"true "))
    after = check_file_policy(tmp_path, paths, 50)
    assert first["digest"] != after["digest"]
    assert "web.ts" not in {row["path"] for row in after["leads"]}


def test_builtin_security_bounded_and_no_false_credit(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    cases = {
        "a.cjs": b'// rejectUnauthorized: false\nconst description="rejectUnauthorized: false";',
        "b.tsx": b"/* InsecureSkipVerify: true */\nconst cfg = { rejectUnauthorized: true };",
        "c.yaml": b"verify_ssl: true\n",
        "d.json": b'{"note":"rejectUnauthorized: false"}',
        "e.xml": b"<!DOCTYPE root><root/>",
        "f.toml": b"[net",
        "g.json": b'{"x":false,"x":true}',
        "h.json": b'{"ok": true}',
        "i.jpg": b"\xff\xd8\xff",
        "j.fake": b"secret text not to be echoed",
    }
    for name, raw in cases.items():
        (tmp_path / name).write_bytes(raw)
    rows = [{"path": name, "bytes": len(raw)} for name, raw in cases.items()]
    rows.extend(
        [{"path": "missing.pyx", "bytes": 1}, {"path": "big.js", "bytes": 9_000_000}]
    )
    report = check_file_policy(tmp_path, rows, 100)
    assert report["counts"]["invalid"] == 3
    assert report["counts"]["unavailable"] == 1 and report["counts"]["oversize"] == 1
    assert not report["leads"] and "secret text" not in str(report)
    assert report["state"] == "INCOMPLETE"
    report = check_file_policy(tmp_path, rows, 1)
    assert report["counts"]["budget"] >= len(cases) - 1
    assert not report["leads"]


def test_file_policy_receipt_and_index_policy_explain_omissions(tmp_path, monkeypatch):
    from factoryline import compat_sha, runtime_audit_common
    from factoryline.security_sensors.fast_checks import (
        check_file_policy,
        policy_receipt,
        index_policy,
    )

    def deny(path, **kw):
        raise PermissionError("private operating system text")

    monkeypatch.setattr(runtime_audit_common, "_bounded_file", deny)
    first = check_file_policy(tmp_path, [{"path": "private.yml", "bytes": 1}], 5)
    assert first["files"][0]["reason_code"] == "permission"
    assert "private operating system text" not in str(first)
    reasons = ["linked", "deleted", "reserved", "index_size", "submodule", "nonregular"]
    omitted = [{"path": str(i), "reason_code": code} for i, code in enumerate(reasons)]
    combined = index_policy(tmp_path, first, [], omitted, 5)
    assert combined["total"] == combined["gaps"] == 7
    assert {f["reason_code"] for f in combined["files"]} == {"permission", *reasons}
    assert len({f["reason"] for f in combined["files"]}) == 7
    assert combined == policy_receipt(combined["files"], [])
    assert combined["digest"] == compat_sha(
        {k: v for k, v in combined.items() if k != "digest"}
    )
    assert combined["digest"] != policy_receipt(combined["files"][1:], [])["digest"]
    monkeypatch.undo()
    (tmp_path / "first.js").write_bytes(b"abc")
    (tmp_path / "next.js").write_bytes(b"xyz")
    base = check_file_policy(tmp_path, [{"path": "first.js", "bytes": 3}], 1)
    assert index_policy(tmp_path, base, [{"path": "first.js"}], [], 1) is base
    limited = index_policy(tmp_path, base, [{"path": "next.js"}], [], 1)
    assert limited["files"][-1]["reason_code"] == "budget"


def test_file_policy_workspace_and_cli_keep_native_approval_separate(tmp_path, capsys):
    (tmp_path / "policy.ts").write_text(
        "const options = {rejectUnauthorized: false};", encoding="utf8"
    )
    (tmp_path / "sample.dat").write_bytes(b"\0\x01")
    (tmp_path / "notes").write_text("not exported", encoding="utf8")
    (tmp_path / "bad.json").write_bytes(b'{"bad":}')
    root = ["scan", "--root", str(tmp_path)]
    assert main([*root, "--static-only", "--no-fast-checks", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    policy = result["file_policy"]
    assert policy["state"] == "INCOMPLETE" and len(policy["leads"]) == 1
    assert result["state"] != "PASS" and policy["leads"][0]["status"] == "lead"
    assert main([*root, "--static-only", "--sarif"]) == 0
    props = json.loads(capsys.readouterr().out)["runs"][0]["properties"]
    assert props["filePolicy"] == policy and props["releaseApproval"] is False
    assert main([*root, "--static-only"]) == 0
    output = capsys.readouterr().out
    assert "sample.dat" in output and "Binary content" in output
    assert "bad.json" in output and "syntax" in output
    assert "not exported" not in output
    deep = adoption.run_repo_scan(tmp_path, deep=True)
    native = next(
        r
        for r in deep["deep_audit"]["lanes"]
        if r["measurement_id"] == "non_python_security"
    )
    assert native["result"]["verification"] == "UNVERIFIED"
    assert deep["file_policy"]["leads"] == policy["leads"]
    assert deep["state"] != "PASS"


def test_file_policy_reasons_are_bound_to_index_and_python(tmp_path, capsys):
    import subprocess

    def git(*args):
        subprocess.run(
            ["git", "-C", str(tmp_path), *args], check=True, capture_output=True
        )

    git("init", "-q")
    for name, raw in (
        ("notes.csv", b"header\n"),
        ("broken.py", b"def broken("),
        ("info.bin", b"\0\0"),
        ("large.json", b" " * 2_000_001),
        ("settings.js", b"const settings={ rejectUnauthorized: false };"),
    ):
        (tmp_path / name).write_bytes(raw)
    git("add", ".")
    (tmp_path / "settings.js").write_text("normal", encoding="utf8")
    opts = ["--staged", "--root", str(tmp_path), "--json"]
    assert main(["scan", *opts]) == 2
    policy = json.loads(capsys.readouterr().out)["file_policy"]
    assert [lead["path"] for lead in policy["leads"]] == ["settings.js"]
    reasons = {
        row["path"]: row["reason_code"] for row in policy["files"] if row.get("reason")
    }
    assert reasons == {
        "broken.py": "python_syntax",
        "info.bin": "binary",
        "notes.csv": "text_integrity",
        "large.json": "index_size",
    }
    assert main(["check", *opts]) == 2
    daily = json.loads(capsys.readouterr().out)
    assert (
        next(lane["file_policy"] for lane in daily["lanes"] if lane["lane"] == "scan")
        == policy
    )
    skipped = []
    from factoryline.repo_coordination import _index_changes

    _index_changes(
        b":100644 000000 a 0 D\0removed\0:000000 120000 0 b A\0alias\0:000000 160000 0 c A\0sub\0",
        skipped=skipped,
    )
    assert [row["reason_code"] for row in skipped] == ["deleted", "linked", "submodule"]


def test_file_policy_rejects_unreadable_and_ambiguous_inputs(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy
    import plistlib

    content = {
        "Info.plist": plistlib.dumps(
            {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}
        ),
        "broken.plist": b"<?xml version='1.0'?><plist><dict>",
        "broken.yml": b"x: [",
        "bad.xml": b"<!DOCTYPE x><x/>",
        "ambiguous.yml": b"verify_ssl: true\nverify_ssl: false\n",
        "missing.ts": b"\x80",
        "signal.ts": b"rejectUnauthorized: false,\n" * 34,
        "other": b"text",
    }
    for name, raw in content.items():
        (tmp_path / name).write_bytes(raw)
    rows = [{"path": p, "bytes": len(raw)} for p, raw in content.items()]
    (tmp_path / "other").write_text("replaced", encoding="utf8")
    report = check_file_policy(tmp_path, rows, 32)
    assert len(report["leads"]) == 33
    assert {
        r["path"]: r["reason_code"] for r in report["files"] if r.get("reason")
    } == {
        "broken.plist": "syntax",
        "broken.yml": "syntax",
        "bad.xml": "doctype",
        "ambiguous.yml": "ambiguous",
        "missing.ts": "encoding",
        "signal.ts": "too_many",
        "other": "changed",
    }


@pytest.mark.parametrize(
    "suffix",
    [
        "ts",
        "js",
        "kt",
        "java",
        "go",
        "rs",
        "swift",
        "cs",
        "php",
        "rb",
        "ps1",
        "dart",
        "scala",
        "cpp",
    ],
)
def test_file_policy_explicit_controls_and_scope(tmp_path, suffix):
    from factoryline.security_sensors.fast_checks import check_file_policy

    # Exercise portable option tokens without executing any language runtime.
    path = tmp_path / ("unit." + suffix)
    text = b"// verify_ssl = false\nverify_ssl =\n true;\n"
    if suffix in {"js", "ts", "kt", "dart"}:
        text += (
            b"{ const option = false;\nverify_ssl = option;\n}\nverify_ssl = option;\n"
        )
    else:
        text += b"verify_ssl = false;\n"
    path.write_bytes(text)
    report = check_file_policy(tmp_path, [dict(path=path.name, bytes=len(text))], 5)
    assert report["counts"] == {"literal_policy": 1}
    assert len(report["leads"]) == 1
    assert report["leads"][0]["line"] == (
        5 if suffix in {"js", "ts", "kt", "dart"} else 4
    )
