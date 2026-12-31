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


def test_captured_patterns_reject_stale_bytes_and_count_exclusions(tmp_path):
    from factoryline import sha256_hex
    from factoryline.security_sensors.fast_checks import captured_patterns

    source = tmp_path / "fetch.sh"
    source.write_bytes(b"curl -k $URL")
    hashes = {source.name: sha256_hex(source.read_bytes())}
    review = captured_patterns(tmp_path, hashes, ["large.kt"])
    assert review["state"] == "INCOMPLETE" and review["omitted_count"] == 1
    assert review["lead_count"] == 1
    source.write_bytes(b"curl $URL")
    assert captured_patterns(tmp_path, hashes, [])["state"] == "INCOMPLETE"
    assert run_fast_checks(tmp_path, captured=hashes)["patterns"]["state"] == "ERROR"


def test_extensionless_patterns_match_captured_and_walked_sources(tmp_path):
    from factoryline import sha256_hex
    from factoryline.security_sensors.core import scan_tree
    from factoryline.security_sensors.fast_checks import captured_patterns

    files = {
        "gradlew": b"#!/bin/sh\ncurl -k $URL\n",
        "run": b"#!/usr/bin/env -S pwsh -NoProfile\niwr $URL -SkipCertificateCheck\n",
        "entry": b"#!/usr/bin/env bash\ncurl $URL\n",
        "LICENSE": b"curl -k $URL\n",
        "unknown": b"#!/not/a/shell-wrapper\ncurl -k $URL\n",
    }
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    pins = {name: sha256_hex(data) for name, data in files.items()}
    cache = tmp_path / "results.json"
    report = scan_tree(tmp_path, cache_path=cache)
    assert report["files_scanned"] == 3
    assert {f["rule_id"] for f in report["findings"]} == {"SH-CURL-001", "PS-CERT-001"}
    assert report["by_language"]["shell"] == report["by_language"]["powershell"] == 1
    assert scan_tree(tmp_path, cache_path=cache)["cache_hits"] == 3
    captured = run_fast_checks(tmp_path, captured=pins)["patterns"]
    assert captured["observer"] == report["observer"]
    assert captured_patterns(tmp_path, pins, [])["lead_count"] == 2
    (tmp_path / "gradlew").write_bytes(b"plain text\n")
    assert captured_patterns(tmp_path, pins, [])["state"] == "INCOMPLETE"
    assert run_fast_checks(tmp_path, captured=pins)["patterns"]["state"] == "ERROR"
    assert captured_patterns(tmp_path, {"gradlew": None}, [])["state"] == "INCOMPLETE"
    conflict = b"#!/usr/bin/env pwsh\nWrite-Output 1\n"
    (tmp_path / "wrong.sh").write_bytes(conflict)
    bad = captured_patterns(tmp_path, {"wrong.sh": sha256_hex(conflict)}, [])
    assert bad["state"] == "INCOMPLETE" and bad["files_scanned"] == 0


@pytest.mark.parametrize(
    "template",
    [
        "<idea-plugin-other>{}</idea-plugin-other>",
        "<idea-plugin><extension>{}</extension></idea-plugin>",
        "<idea-plugin><!-- {} --></idea-plugin>",
        "<idea-plugin>{}<change-notes>actual</change-notes></idea-plugin>",
        "<idea-plugin><change-notes><![CDATA[ ]]></change-notes></idea-plugin>",
    ],
)
def test_plugin_release_notes_must_be_unique_direct_and_nonempty(template):
    from factoryline.workflow_audit import _plugin_prose

    notes = "<change-notes><![CDATA[<p>Update</p>]]></change-notes>"
    with pytest.raises(ValueError):
        _plugin_prose(template.format(notes))


def test_triptych_selftest_green():
    results = run_selftest()
    assert results["pass"] is True, json.dumps(results, indent=1)
    assert results["taint.php"] == {"expect": 1, "got": 1, "ok": True}
    assert results["known-misses"]["undetected"] == []


def test_php_eval_assignment_requires_live_flow_and_keeps_exact_line(tmp_path):
    from factoryline.security_sensors.core import scan_tree

    source = tmp_path / "flow.php"
    source.write_text(
        "<?php\n$first = $_POST['payload']; // external value\n"
        "$copy = $first; $first = 'local';\n"
        "/* ignored */ EVAL( $copy );\n"
        "eval($first);\n"
        "$copy = 'reset'; eval($copy);\n"
        "/* $comment = $_REQUEST['x']; eval($comment); */\n"
        "$str = '$data = $_GET[0]; eval($data);';\n"
        "function a() { $v = $_GET['v']; }\n"
        "function b() { eval($v); }\n"
        "$param = $_COOKIE['key']; $param = intval($param); eval($param);\n"
        "$another = $_REQUEST[0]; eval($another);\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache.json"
    for _ in range(2):
        report = scan_tree(tmp_path, cache_path=cache)
        assert [(r["rule_id"], r["line"], r["level"]) for r in report["findings"]] == [
            ("PHP-EVAL-001", 4, "error"),
            ("PHP-EVAL-001", 12, "error"),
        ]
    source.write_text("<?php\n$first = 'safe'; eval($first);\n", encoding="utf-8")
    assert scan_tree(tmp_path, cache_path=cache)["findings"] == []


def test_php_eval_selftest_rejects_a_lost_alias(monkeypatch):
    from factoryline.security_sensors import selftest

    original = selftest.scan_tree

    def lose_alias(*args, **kwargs):
        report = original(*args, **kwargs)
        report["findings"] = [
            row for row in report["findings"] if row["uri"] != "taint.php"
        ]
        return report

    monkeypatch.setattr(selftest, "scan_tree", lose_alias)
    report = selftest.run_selftest()
    assert report["pass"] is False
    assert report["known-misses"]["undetected"] == ["taint.php"]


def test_observer_review_refuses_unregistered_or_unbound_sources(tmp_path, capsys):
    from factoryline import canonical_sha, sha256_hex
    from factoryline.security_sensors.__main__ import main as sensors, _EXPOSED

    name = "private.kt"
    code = b"WebView.setWebContentsDebuggingEnabled(true) // PRIVATE_SAMPLE"
    (tmp_path / name).write_bytes(code)
    source = dict(
        path=name,
        sha256=sha256_hex(code),
        sarif_sha256="7" * 64,
        side="old",
        state="pattern_capture",
    )
    pin = dict(advisory="fixture", input_sha256="2" * 64, evidence_sha256="3" * 64)
    evidence = dict(review_sources=[source, source.copy()])
    row = dict(
        **pin, evidence=evidence, observation_sha256=canonical_sha([pin, evidence])
    )
    report = dict(
        schema="factory.recall-observations.v1",
        manifest_sha256=_EXPOSED,
        pattern_context_sha256="4" * 64,
        source_score_sha256="5" * 64,
        review_coverage={"authority": "review_only"},
        observations=[row],
    )
    target = tmp_path / "observer.json"

    def review(status, digest=None):
        target.write_text(json.dumps(report), encoding="utf8")
        bound = digest or sha256_hex(target.read_bytes())
        assert sensors([str(tmp_path), "--observer", str(target), bound]) == status
        text = capsys.readouterr().out
        assert name not in text and "PRIVATE_SAMPLE" not in text
        return json.loads(text)

    assert review(0)["by_language"]["kotlin"] == {
        "eligible": 1,
        "checked": 1,
        "leads": 1,
    }
    assert review(2, "0" * 64)["state"] == "INCOMPLETE"
    report["manifest_sha256"] = "0" * 64
    assert review(2)["state"] == "INCOMPLETE"
    report["manifest_sha256"] = _EXPOSED
    source["side"] = "fixed"
    assert review(2)["state"] == "INCOMPLETE"
    source["side"] = "old"
    (tmp_path / name).unlink()
    assert review(2)["by_language"]["kotlin"]["checked"] == 0


def test_pack_manifest_house_schema():
    text = (PACK_ROOT / "pack.yaml").read_text(encoding="utf-8")
    assert "factory.capability_pack.v1" in text
    for marker in ("php", "ruby", "go", "typescript"):
        assert marker in text, marker


def test_scoreboard_paths_route_to_the_same_sensor_inventory(tmp_path):
    from factoryline.redteam_bridge import SENSOR_EXTENSIONS
    from factoryline.security_sensors.core import EXT_LANG, _by_language, scan_tree

    assert SENSOR_EXTENSIONS == set(EXT_LANG)
    paths = [tmp_path / name for name in ("entry.cjs", "helper.CJS")]
    for path in paths:
        path.write_text("module.exports = 42;", encoding="utf8")
    assert scan_tree(tmp_path, files=paths)["files_scanned"] == 2
    assert _by_language([{"uri": path.name} for path in paths])["ts_js"] == 2


@pytest.mark.parametrize(
    "expression,expected",
    [
        ("mark_safe(request.POST.get('body'))", True),
        ("Markup(request.POST['body'])", True),
        ("mark_safe(escape(request.POST['body']))", False),
        ("f\"<p>{request.args.get('name')}</p>\"", True),
        ("f\"<p>{escape(request.args.get('name'))}</p>\"", False),
        ("f\"Name: {request.args.get('name')}\"", False),
        ("'<p>{request.args.get(\\'name\\')}</p>'", False),
    ],
)
def test_python_html_rendering_requires_direct_unescaped_input(expression, expected):
    from factoryline.security_sensors.core import _scan_text

    source = f"@app.get('/')\ndef page():\n    return {expression}\n"
    findings = _scan_text(source, "python", "view.py")
    assert [(item.rule_id, item.line) for item in findings] == (
        [("PY-XSS-002", 3)] if expected else []
    )


def test_python_route_keeps_control_flow_and_isolates_nested_scopes(monkeypatch):
    from factoryline.security_sensors import core

    source = """@app.get('/')
def page():
    def example():
        return f"<p>{request.args['a']}</p>"
    if enabled:
        os.system(command)
        return f"<p>{request.args['b']}</p>"
"""
    calls, parse = [], core.ast.parse

    def recorded(*args, **kwargs):
        calls.append(1)
        return parse(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(core.ast, "parse", recorded)
        hits = core._python_hits(
            source, [(5, {"rule_id": "PY-CMD-003"})], core.RULES["python"], None
        )
    assert calls == [1]
    assert [(rule["rule_id"], index + 1) for index, rule in hits] == [
        ("PY-CMD-003", 6),
        ("PY-XSS-002", 7),
    ]


def test_python_html_example_outside_route_is_not_a_rendering_sink():
    from factoryline.security_sensors.core import _scan_text

    source = "def example():\n    return f\"<p>{request.args.get('name')}</p>\"\n"
    assert _scan_text(source, "python", "example.py") == []


def test_python_html_route_cold_and_warm_match(tmp_path):
    from factoryline.security_sensors.core import scan_tree

    for name, expression in (
        ("view", "request.args.get('name')"),
        ("escaped", "escape(request.args.get('name'))"),
    ):
        (tmp_path / f"{name}.py").write_text(
            f"@app.get('/')\ndef page():\n    return f\"<p>{{{expression}}}</p>\"\n",
            encoding="utf8",
        )
    cache = tmp_path / "results.json"
    cold = scan_tree(tmp_path, cache_path=cache, engine="python")
    warm = scan_tree(tmp_path, cache_path=cache, engine="python")
    assert (cold["cache_hits"], warm["cache_hits"]) == (0, 2)
    assert warm["findings"] == cold["findings"]
    assert [(f["uri"], f["rule_id"], f["line"]) for f in cold["findings"]] == [
        ("view.py", "PY-XSS-002", 3)
    ]


@pytest.mark.parametrize("switch", ["0", "false", " OFF ", "None"])
def test_cold_workspace_scan_avoids_pattern_cache(tmp_path, monkeypatch, switch):
    from factoryline.security_sensors.fast_checks import _sensor_section

    (tmp_path / ".factory").mkdir()
    (tmp_path / "app.js").write_text("eval(userInput);\n", encoding="utf8")
    cache = tmp_path / ".factory" / "cache" / "security-sensors.v1.json"
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", switch)
    cold, findings = _sensor_section(tmp_path)
    assert findings and cold["files_scanned"] == 1 and cold["cache_hits"] == 0
    assert not cache.exists()

    monkeypatch.delenv("FACTORY_SCAN_CACHE_DIR")
    assert _sensor_section(tmp_path) == (cold, findings)
    assert _sensor_section(tmp_path) == ({**cold, "cache_hits": 1}, findings)
    previous = cache.read_bytes()
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", switch)
    assert _sensor_section(tmp_path) == (cold, findings)
    (tmp_path / "app.js").write_text("const value = 1;\n", encoding="utf8")
    fresh, cleared = _sensor_section(tmp_path)
    assert fresh["cache_hits"] == 0 and fresh["files_scanned"] == 1 and not cleared
    assert cache.read_bytes() == previous


def test_scoreboard_routes_observed_extensionless_launcher(tmp_path):
    from factoryline.redteam_bridge import lane_sensors
    from factoryline.security_sensors.core import scan_tree

    (tmp_path / "launcher").write_bytes(b"#!/bin/sh\nexit 0\n")
    (tmp_path / "notes").write_bytes(b"ordinary text\n")
    report = scan_tree(tmp_path, engine="python")
    assert report["files_scanned"] == 1
    assert report["observer"]["files"][0]["language"] == "shell"
    assert lane_sensors(report, ["notes"])[0]["verdict"] == "skip"
    lane, findings = lane_sensors(report, ["launcher"])
    assert lane["verdict"] == "pass" and not findings


def test_handoff_includes_extensionless_launcher_but_not_plain_notes(tmp_path):
    from factoryline.app_builder import app_handoff

    (tmp_path / "notes").write_text('eval "$value"\n', encoding="utf8")
    (tmp_path / "launch").write_text('#!/bin/sh\neval "$value"\n', encoding="utf8")
    report = app_handoff(tmp_path)
    assert report["static_checks"]["shell"] == 1
    assert report["blockers"] >= 1
    assert "code security" in report["review"]


def test_sql_sensor_keeps_concatenation_inside_the_same_expression(tmp_path):
    from factoryline.security_sensors.core import scan_tree

    page = tmp_path / "status.js"
    page.write_text(
        'label = (ready ? "done" : "with preview") + " / " + count;\n'
        'status = "update now"; caption = "jobs " + jobs;\n'
        'db.query("SELECT name FROM items WHERE id = ?", [id]);\n'
        'db.query("SELECT name FROM items WHERE id = " + id);\n'
        'let first = "with preview"; db.query("DELETE FROM t WHERE n = " + n);\n'
        'db.query("SELECT " + "name FROM t WHERE n = " + n);\n'
        "db.query(`WITH t AS (SELECT ${id}) SELECT * FROM t`);\n"
        'db.query("SELECT \\"id\\" FROM t WHERE id = " + id);\n'
        'db.query("SELECT " + /* field */ "id FROM t WHERE n = " + n);\n'
        'db.query("SELECT " + "id FROM t WHERE n = " /* field */ + n);\n'
        'db.query("SELECT " + `id FROM t WHERE n = ${n}`);\n'
        'db.query("SELECT " + ' + '" " + ' * 9 + '"name FROM t WHERE id = " + id);\n',
        encoding="utf8",
    )
    report = scan_tree(tmp_path)
    assert report["files_scanned"] == 1 and not report["omitted"]
    assert [
        r["line"] for r in report["findings"] if r["rule_id"] == "TSJS-SQLI-007"
    ] == list(range(4, 13))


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
    for suffix in ("cjs", "mts", "cts", "gemspec", "phtml"):
        (tmp_path / f"source.{suffix}").write_bytes(b"ok")
    (tmp_path / "truncated.ts").write_bytes(b"\xff")
    r_rust = scan_tree(tmp_path, engine="rust")
    r_py = scan_tree(tmp_path, engine="python")
    assert r_rust["files_scanned"] == r_py["files_scanned"] == 6
    assert (
        r_rust["omitted"]
        == r_py["omitted"]
        == [{"path": "truncated.ts", "reason_code": "encoding"}]
    )
    assert r_rust["finding_count"] == r_py["finding_count"] >= 1
    assert {f["sha256"] for f in r_rust["findings"]} == {
        f["sha256"] for f in r_py["findings"]
    }
    from factoryline.security_sensors.selftest import FIXTURES

    paths = [tmp_path / "truncated.ts"]
    for name, text in {
        **FIXTURES,
        "one.go": "http.Server{ReadHeaderTimeout: 5}\nhttp.Server{Addr: addr}",
        "view.jsx": "dangerouslySetInnerHTML={{__html:html}}\neval(text); deepMerge(x, y);\neval('é');",
        "sample.kt": "WebView.setWebContentsDebuggingEnabled(true)",
        "client2.rs": ".danger_accept_invalid_hostnames(true)",
        "download.zsh": "wget --no-check-certificate $URL",
    }.items():
        path = tmp_path / name
        path.write_text(text, encoding="utf-8-sig")
        paths.append(path)
    rust = scan_tree(tmp_path, engine="rust", files=iter(paths))
    python = scan_tree(tmp_path, engine="python", files=iter(paths))
    assert rust["engine"] == "sensors-rs"
    assert {**rust, "engine": "python"} == python
    assert rust["files_scanned"] == len(paths) - 1
    assert all(row["uri"] != "v.php" for row in rust["findings"])
    assert all(row["source_sha256"] for row in rust["observer"]["files"])
    assert rust["observer"]["omitted_count"] == 1
    assert rust["observer"]["state"] == "INCOMPLETE"


def test_new_languages_cross_fast_checks_and_scoreboard(tmp_path):
    from factoryline.redteam_bridge import FIX_HINTS, lane_sensors
    from factoryline.security_sensors.core import scan_tree
    from factoryline.security_sensors.selftest import FIXTURES

    names = ["gradle.kts", "client.rs", "fetch.sh", "fetch.ps1"]
    for name in names:
        (tmp_path / name).write_text(FIXTURES[name], encoding="utf8")
    fast = run_fast_checks(tmp_path)
    assert fast["authority"] == "advisory" and not fast["receipt_bound"]
    assert fast["patterns"]["files_scanned"] == fast["patterns"]["finding_count"] == 4
    assert all(
        row["cwe"] in FIX_HINTS and "snippet" not in row for row in fast["findings"]
    )
    lane, rows = lane_sensors(scan_tree(tmp_path), names)
    assert len(rows) == 4
    assert lane["verdict"] == "fail"
    packet = fast["patterns"]["observer"]
    assert packet["authority"] == "review_only" and packet["state"] == "OK"
    assert {r["language"] for r in packet["files"]} == {
        "kotlin",
        "rust",
        "shell",
        "powershell",
    }
    assert all(
        set(r) == {"path_sha256", "source_sha256", "language", "leads"}
        for r in packet["files"]
    )
    assert all(
        set(lead) == {"rule_id", "line", "cwe"}
        for r in packet["files"]
        for lead in r["leads"]
    )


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


def test_json_scan_includes_sorted_patterns_and_advisory_dependencies(
    project, capsys, _hermetic
):
    code, out = scan_json(project, capsys, "--check-deps")
    fc = out["fast_checks"]
    assert code == 2
    assert [row["rule_id"] for row in out["gate"]["block"]] == ["PHP-SQLI-002"]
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


def test_scan_builtin_patterns_and_missing_language_lanes(tmp_path, capsys):
    from factoryline.cli_first_lap import _check_scan

    app = tmp_path / "app.js"
    app.write_text(
        "function run(code){return eval(code)}\n"
        'function load(id){return db.query("SELECT * FROM users WHERE id = " + id)}\n'
    )
    code, result = scan_json(tmp_path, capsys)
    assert code == 2 and result["coverage_gaps"] == []
    assert [(row["rule_id"], row["severity"]) for row in result["gate"]["block"]] == [
        ("TSJS-EVAL-001", "HIGH"),
        ("TSJS-SQLI-007", "HIGH"),
    ]
    review = _check_scan(result, staged=False)
    assert review["pattern_blocks"] == result["gate"]["block"]
    assert review["receipt_sha256"] == result.get(
        "observation_receipt_sha256", result["run_receipt_sha256"]
    )
    app.rename(tmp_path / "app.test.js")
    code, result = scan_json(tmp_path, capsys, "--fail-on", "low")
    assert code == 4 and result["state"] == result["verdict"] == "INCOMPLETE"
    assert result["gate"]["block"] == []
    assert [row["severity"] for row in result["gate"]["advisory"]] == [
        "MEDIUM",
        "MEDIUM",
    ]
    app.write_text('db.query("SELECT * FROM users WHERE id = ?", [id])\n')
    (tmp_path / "app.test.js").unlink()
    code, result = scan_json(tmp_path, capsys)
    assert code == 4 and not result["fast_checks"]["findings"]
    app.unlink()
    (tmp_path / "app.swift").write_text("func ready() -> Bool { true }\n")
    code, result = scan_json(tmp_path, capsys)
    assert code == 4 and result["coverage_gaps"] == []
    assert result["fast_checks"]["patterns"]["files_scanned"] == 1
    assert main(["scan", str(tmp_path), "--strict"]) == 2
    assert "swift · built-in patterns checked 1 file(s)" in capsys.readouterr().out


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


@pytest.mark.parametrize("flags", [[], ["--static-only"]])
def test_python_only_scan_explains_pattern_scope_and_sql_limits(
    tmp_path, capsys, flags
):
    (tmp_path / "app.py").write_text(
        "def total(x):\n    return x + 1\n", encoding="utf8"
    )
    code = main(["scan", "--root", str(tmp_path), "--explain", *flags])
    assert code == (0 if flags else 4)
    text = capsys.readouterr().out
    assert "Python audited 1/1" in text
    assert "python · built-in patterns checked 1 file(s)" in text
    assert "0 pattern leads in 1 files" in text
    assert "0 pattern leads in 0 files" not in text
    assert "SQL injection" in text and "unresolved" in text.lower()


@pytest.mark.usefixtures("_hermetic")
def test_text_output_lines(project, capsys):
    assert main(["scan", "--root", str(project), "--check-deps"]) == 2
    text = capsys.readouterr().out
    assert "fast     : 1 pattern leads" in text
    assert "deps     : 3 packages from 1 manifest(s): 1 with known advisories" in text
    assert "ERROR DEP-KNOWN-ADVISORY" in text and "HIGH PHP-SQLI-002 a.php:1" in text
    assert text.index("DEP-KNOWN-ADVISORY") < text.index("PHP-SQLI-002")
    assert "pattern findings feed the gate" in text


@pytest.mark.usefixtures("_hermetic")
def test_osv_outage_is_partial_not_failure(project, capsys, monkeypatch):
    def boom(_):
        raise OSError("offline")

    monkeypatch.setattr(lb, "_http_fetch", boom)
    code, out = scan_json(project, capsys, "--check-deps")
    d = out["fast_checks"]["dependencies"]
    assert code == 2 and d["state"] == "PARTIAL" and d["unknown_count"] == 2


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


def _policy_repo(root, files, tracked=()):
    import subprocess

    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    if tracked is not None:
        for argv in (["init", "-q"], ["add", "-f", "--", *tracked]):
            subprocess.run(["git", *argv], cwd=root, check=True, capture_output=True)
    return [{"path": name, "bytes": len(data)} for name, data in files.items()]


@pytest.mark.parametrize("tracked", [False, True])
def test_document_receipt_separates_excluded_cache_from_checked_files(
    tmp_path, tracked
):
    from factoryline.adoption import _local_input_evidence
    from factoryline.security_sensors.fast_checks import check_file_policy

    cache = ".pytest_cache/README.md"
    files = {"README.md": b"# Project\n", cache: b"\x97", "bad.md": b"\x97"}
    rows = _policy_repo(
        tmp_path, files, ["README.md", cache] if tracked else ["README.md"]
    )
    policy = check_file_policy(tmp_path, rows, 10, static={})
    scan = {
        "file_policy": policy,
        "assessment": {"file_types": {"docs": 3}},
        "deep_audit": {"lanes": []},
    }
    doc = _local_input_evidence(scan)["documentation"]
    assert doc["checked_paths"] == ["README.md"]
    assert doc["excluded_paths"] == ([] if tracked else [cache])
    assert doc["missing"] == (2 if tracked else 1)
    assert doc["discovered"] == doc["checked"] + doc["missing"] + len(
        doc["excluded_paths"]
    )
    duplicate = check_file_policy(tmp_path, rows + [rows[1]], 10, static={})
    repeated = _local_input_evidence({**scan, "file_policy": duplicate})[
        "documentation"
    ]
    assert repeated["excluded_paths"] == [] and repeated["missing"] == 2
    policy["files"].clear()
    invalid = _local_input_evidence(scan)["documentation"]
    assert invalid["missing"] == 3 and invalid["excluded_paths"] == []


def test_untracked_tool_caches_do_not_use_the_file_limit(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    caches = {
        ".forge/qa-cache/a.json": b"{}",
        ".mypy_cache/b.json": b"{}",
        ".ruff_cache/CACHEDIR.TAG": b"Signature",
        ".pytest_cache/v/lastfailed": b"{}",
    }
    # Only these exact root folders qualify. Look-alikes stay in scope.
    kept = {
        "a.json": b'{"ok": true}',
        ".forge/state.json": b"{}",
        "pkg/.mypy_cache/c.json": b"{}",
        ".mypy_cache_notes/d.json": b"{}",
    }
    rows = _policy_repo(tmp_path, {**caches, **kept}, ["a.json"])
    report = check_file_policy(tmp_path, rows, len(kept), static={})
    found = {row["path"]: row for row in report["files"]}
    assert {found[name]["handling"] for name in kept} == {"json"}
    assert {found[name]["handling"] for name in caches} == {"excluded"}
    assert {found[name]["reason_code"] for name in caches} == {"tool_cache"}
    assert report["total"] == len(rows) and report["gaps"] == 0
    assert report["state"] == "OBSERVED"
    listed = set(report["scope_exclusions"]) - {".factory", ".git"}
    assert listed == {
        ".forge/qa-cache",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
    }


@pytest.mark.parametrize("git", ["tracked", "case", "absent", "nested", "failed"])
def test_tool_cache_exclusion_never_drops_a_tracked_file(tmp_path, monkeypatch, git):
    from factoryline.security_sensors import fast_checks

    files = {
        ".mypy_cache/kept.json": b'{"verify_ssl": false}',
        ".mypy_cache/other.json": b"{}",
    }
    # A snapshot below another repository must not trust that repository's index.
    root = tmp_path / "snapshot" if git == "nested" else tmp_path
    if git == "nested":
        _policy_repo(tmp_path, {"outer.json": b"{}"}, ["outer.json"])
    tracked = None if git in {"absent", "nested"} else [".mypy_cache/kept.json"]
    rows = _policy_repo(root, files, tracked)
    if git == "case":
        listed = {".MyPy_Cache/kept.json"}
        monkeypatch.setattr(fast_checks, "git_inventory_names", lambda *a, **k: listed)
    if git == "failed":

        def broken(*args, **kwargs):
            raise OSError("Git inventory failed")

        monkeypatch.setattr(fast_checks, "git_inventory_names", broken)
    report = fast_checks.check_file_policy(root, rows, 10, static={})
    assert report["counts"] == {"json": 2}
    assert [lead["path"] for lead in report["leads"]] == [".mypy_cache/kept.json"]
    assert ".mypy_cache" not in report["scope_exclusions"]


def test_explicit_file_review_still_reads_tool_caches(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    rows = _policy_repo(tmp_path, {".mypy_cache/a.json": b"{}"})
    assert check_file_policy(tmp_path, rows, 10)["counts"] == {"json": 1}


@pytest.mark.parametrize("folder", [".pytest_cache", ".forge/qa-cache"])
@pytest.mark.parametrize("listed", ["folder", "parent"])
def test_tool_cache_inside_a_submodule_stays_in_scope(
    tmp_path, monkeypatch, folder, listed
):
    from factoryline.security_sensors import fast_checks

    # Git lists a submodule as one name, without the files inside it.
    link = folder if listed == "folder" else folder.split("/")[0]
    rows = _policy_repo(tmp_path, {f"{folder}/a.json": b'{"verify_ssl": false}'}, [])
    monkeypatch.setattr(fast_checks, "git_inventory_names", lambda *a, **k: {link})
    report = fast_checks.check_file_policy(tmp_path, rows, 10, static={})
    assert report["counts"] == {"json": 1} and report["leads"]


def test_policy_limit_checks_tracked_files_before_untracked_ones(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    files = {
        "big.js": b"let ready = true;\n" * 300,
        "x.js": b"1",
        "y.js": b"2",
        "notes.json": b'{"ok": true}',
        "draft.json": b"{}",
    }
    rows = _policy_repo(tmp_path, files, ["big.js", "notes.json"])
    for limit, left in (
        (1, {"x.js", "y.js", "notes.json", "draft.json"}),
        (4, {"draft.json"}),
    ):
        report = check_file_policy(tmp_path, rows, limit, static={})
        assert left == {
            row["path"] for row in report["files"] if row["handling"] == "budget"
        }


def test_policy_limit_treats_submodule_files_as_tracked(tmp_path, monkeypatch):
    from factoryline.security_sensors import fast_checks

    files = {"vendor/lib/app.js": b"let ready = true;\n", "x.js": b"1"}
    rows = _policy_repo(tmp_path, files, None)
    # Git lists a submodule as one name and never the files inside it.
    monkeypatch.setattr(fast_checks, "_tracked_names", lambda _: {"vendor/lib"})
    report = fast_checks.check_file_policy(tmp_path, rows, 1, static={})
    left = [row["path"] for row in report["files"] if row["handling"] == "budget"]
    assert left == ["x.js"]


def test_policy_limit_checks_small_text_before_bulky_and_binary_files(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    files = {
        "a.png": b"\x89PNG",
        "archive.zip": b"PK\x03\x04",
        "bulky.json": b"[" + b"1," * 400 + b"1]",
        "large.go": b"package main\n" + b"// note\n" * 200,
        "small.yaml": b"verify_ssl: false\n",
        "tiny.json": b"{}",
    }
    rows = _policy_repo(tmp_path, files, None)
    for limit, left in (
        (3, {"a.png", "archive.zip", "bulky.json"}),
        (4, {"a.png", "archive.zip"}),
    ):
        report = check_file_policy(tmp_path, rows, limit)
        assert report == check_file_policy(tmp_path, rows[::-1], limit)
        assert left == {
            row["path"] for row in report["files"] if row["handling"] == "budget"
        }
        assert [lead["path"] for lead in report["leads"]] == ["small.yaml"]


def test_file_policy_validates_png_containers_and_citation_yaml(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    png = (Path(__file__).parents[1] / "docs/assets/code-factory-live.png").read_bytes()
    bad_crc = png[:-1] + bytes([png[-1] ^ 1])
    files = {
        "preview.png": png,
        "CITATION.cff": b"cff-version: 1.2.0\n",
        "bad.cff": b"title: [\n",
        "broken.png": bad_crc,
        "short.png": png[:-12],
        "extra.png": png + b"extra",
        "wrong.png": b"not an image",
        "other.bin": png,
    }
    for name, raw in files.items():
        (tmp_path / name).write_bytes(raw)
    rows = [{"path": name, "bytes": len(raw)} for name, raw in files.items()]
    report = check_file_policy(tmp_path, rows, len(rows))
    handling = {row["path"]: row["handling"] for row in report["files"]}
    assert handling.pop("preview.png") == "png_container"
    assert handling.pop("CITATION.cff") == "yaml"
    assert handling.pop("other.bin") == "binary"
    assert set(handling.values()) == {"invalid"}
    assert report["gaps"] == 6


def test_file_policy_parses_nested_gitignore_and_keeps_invalid_patterns(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    (tmp_path / "app").mkdir()
    files = {
        "app/.gitignore": "node_modules/\n!keep.log\n",
        ".gitignore": "[z-a]\n",
    }
    for name, content in files.items():
        (tmp_path / name).write_bytes(content.encode())
    rows = [{"path": name, "bytes": len(raw)} for name, raw in files.items()]
    report = check_file_policy(tmp_path, rows, 2)
    assert report["gaps"] == 1
    assert report["counts"] == {"gitignore": 1, "invalid": 1}


def test_document_policy_is_structural_bounded_and_value_free(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    cases = {
        "index.html": '<p id="private-value">Demo</p>\n<p ID="private-value"></p>\n<iframe src="local"></iframe>',
        "help.htm": '<script>const x = "<iframe>";</script><iframe title="Help"></iframe>',
        "bad.html": '<img alt="one" ALT="two">',
        "read.md": "~~~py\n```\n~~~~\n    ```\n````python\n```",
        "good.markdown": "```text\n~~~\n```\n",
        "many.html": "<iframe></iframe>" * 40,
        "truncated.html": "<script>document.write('private-value')",
    }
    rows = []
    for name, source in cases.items():
        data = source.encode()
        (tmp_path / name).write_bytes(data)
        rows.append(dict(path=name, bytes=len(data)))
    report = check_file_policy(tmp_path, rows, 20)
    paths = {row["path"]: row for row in report["files"]}
    assert paths["read.md"]["handling"] == "markdown"
    assert paths["help.htm"]["handling"] == "html"
    assert paths["truncated.html"]["reason_code"] == "syntax"
    assert paths["many.html"]["reason_code"] == "too_many"
    assert report["gaps"] == 2 and report["state"] == "INCOMPLETE"
    assert len(report["leads"]) == 36
    assert {
        (r["path"], r["code"], r["line"])
        for r in report["leads"]
        if r["path"] != "many.html"
    } == {
        ("index.html", "POLICY_DUPLICATE_ID", 2),
        ("index.html", "POLICY_FRAME_TITLE", 3),
        ("bad.html", "POLICY_DUPLICATE_ATTRIBUTE", 1),
        ("read.md", "POLICY_OPEN_FENCE", 5),
    }
    assert "private-value" not in str(report) and not report["independent_review"]
    assert report == check_file_policy(tmp_path, rows[::-1], 20)


def test_all_worker_suffixes_check_index_integrity_without_claiming_syntax(tmp_path):
    from factoryline.protocol import POLYGLOT_SUFFIXES
    from factoryline.security_sensors.fast_checks import check_staged_text

    names = [
        "source" + suffix
        for extensions in POLYGLOT_SUFFIXES.values()
        for suffix in extensions
    ]
    for i, name in enumerate(names):
        (tmp_path / name).write_bytes([b"ok\n<<<<<<< branch", b"\x00", b"\xff"][i % 3])
    report = check_staged_text(tmp_path, names, len(names))
    assert [r["path"] for r in report["findings"]] == names
    assert report["unsupported_extensions"] == sorted(
        Path(name).suffix for name in names
    )
    assert report["omitted_count"] == 0
    assert all(r["code"] == "STAGED_TEXT_INTEGRITY" for r in report["findings"])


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


def test_source_policy_survives_report_pressure_within_limits(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    inputs = []
    for name in ("a.json", "z.js", "z.kt", "z.rs"):
        (tmp_path / name).write_bytes(b"{}")
        inputs.append(dict(path=name, bytes=2))
    receipt = check_file_policy(tmp_path, inputs, 2)
    assert receipt == check_file_policy(tmp_path, inputs[::-1], 2)
    assert [(r["path"], r["handling"]) for r in receipt["files"]] == [
        ("a.json", "budget"),
        ("z.js", "literal_policy"),
        ("z.kt", "literal_policy"),
        ("z.rs", "budget"),
    ]
    assert receipt["gaps"] == 2 and receipt["state"] == "INCOMPLETE"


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


def test_financial_review_is_local_exact_and_redacted(tmp_path, capsys):
    text = (
        "transaction_id,currency,account,gross,fee,net,card_number\n"
        "example-ref-909,USD,a,0.30,0.10,0.20,****1234\n"
        "example-ref-909,CAD,a,10,0,10,[REDACTED]\n"
        "example-ref-909,USD,b,-2.0,0,-2,\n"
        'example-ref-909,USD,a,130000.123456,0.01,130000.113455,"example-only-value"\n'
        ",USD,a,not-money,1,0,\n"
    )
    (tmp_path / "ledger.csv").write_text(text, encoding="utf8")
    args = ["scan", "--root", str(tmp_path), "--static-only", "--no-fast-checks"]
    for flag in ("--json", "--sarif", ""):
        assert main(args + ([flag] if flag else [])) == 0
        raw = capsys.readouterr()
        for marker in ("example-ref-909", "130000", "example-only-value", "not-money"):
            assert marker not in raw.out + raw.err
        if not flag:
            assert "line 5" in raw.out and "Gross minus fee" in raw.out
            continue
        report = json.loads(raw.out)
        policy = (
            report["file_policy"]
            if flag == "--json"
            else report["runs"][0]["properties"]["filePolicy"]
        )
        assert (
            policy["state"] == "REVIEW" and policy["files"][0]["records_checked"] == 5
        )
        assert [(lead["code"], lead["line"]) for lead in policy["leads"]] == [
            ("POLICY_SENSITIVE_FIELD", 5),
            ("POLICY_DUPLICATE_TRANSACTION", 5),
            ("POLICY_AMOUNT_MISMATCH", 5),
            ("POLICY_MISSING_TRANSACTION", 6),
            ("POLICY_INVALID_AMOUNT", 6),
        ]
        assert all(item["status"] == "lead" for item in policy["leads"])


def test_financial_ledgers_isolate_currencies_and_summarize_limits(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    sample = {
        "journal.tsv": "journal_id\tcurrency\tdebit\tcredit\nA\tUSD\t10\t\nA\tUSD\t\t10\nB\tUSD\t4\t\nB\tCAD\t\t4\nC\tCAD\t\t\n",
        "orders.json": '{"records":[{"transactionId":"exampleA","gross":0.3,"net":0.2,"fee":0.1},{"transactionId":"exampleA","bankAccountNumber":"only-test"}],"customer":{"tax_id":"demo-nonsecret"},"debuggable":true}',
        "overflow.csv": "ssn\n" + "sample-only\n" * 40,
        "malformed.csv": "ssn,amount\nshort\n",
        "double.csv": "ssn,SSN\none,two\n",
        "empty.tsv": "amount\tiban\n",
        "bad.json": '{"password": "test-secret", "password": "another"}',
        "valid.csv": 'transactionId,fee,gross,net,account_number\n"a,b",0.01,0.11,0.1,********\n',
    }
    for name, value in sample.items():
        (tmp_path / name).write_bytes(value.encode())
    rows = [{"path": k, "bytes": len(v.encode())} for k, v in sample.items()]
    policy = check_file_policy(tmp_path, rows, 20)
    assert policy["state"] == "INCOMPLETE"
    assert {
        f["path"]: f.get("reason_code") for f in policy["files"] if "reason_code" in f
    } == {
        "overflow.csv": "too_many",
        "malformed.csv": "table_shape",
        "double.csv": "ambiguous",
        "empty.tsv": "empty_table",
        "bad.json": "ambiguous",
    }
    assert (
        len([item for item in policy["leads"] if item["path"] == "overflow.csv"]) == 32
    )
    assert sorted(
        item["code"] for item in policy["leads"] if item["path"] != "overflow.csv"
    ) == sorted(
        [
            "POLICY_JOURNAL_ENTRY",
            "POLICY_UNBALANCED_JOURNAL",
            "POLICY_UNBALANCED_JOURNAL",
            "POLICY_DEBUGGABLE",
            "POLICY_DUPLICATE_TRANSACTION",
            "POLICY_SENSITIVE_FIELD",
            "POLICY_SENSITIVE_FIELD",
        ]
    )
    for marker in (
        "exampleA",
        "only-test",
        "demo-nonsecret",
        "sample-only",
        "test-secret",
    ):
        assert marker not in json.dumps(policy)
    assert policy == check_file_policy(tmp_path, rows[::-1], 20)


def test_financial_review_reads_common_headers_and_keyed_records(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    sample = {
        "cards.csv": "transaction_id,amount,Card No.,Account #\n"
        "t1,1,4111111111111111,12345678\n",
        "people.csv": "transaction_id,amount,Social Security No,Tax ID Number\n"
        "t2,1,123-45-6789,\n",
        "masked.csv": "transaction_id,amount,Card No\nt3,1,****1111\n",
        "keyed.json": '{"accounts":{"A":{"transactionId":"t4","amount":"1"},'
        '"B":{"transactionId":"t4","amount":"1"}}}',
        "split.json": '{"usd":[{"transactionId":"t5","amount":"1"}],'
        '"cad":[{"transactionId":"t5","amount":"1"}]}',
    }
    for name, value in sample.items():
        (tmp_path / name).write_bytes(value.encode())
    rows = [{"path": k, "bytes": len(v.encode())} for k, v in sample.items()]
    policy = check_file_policy(tmp_path, rows, 20)
    assert sorted((lead["path"], lead["code"]) for lead in policy["leads"]) == [
        ("cards.csv", "POLICY_SENSITIVE_FIELD"),
        ("keyed.json", "POLICY_DUPLICATE_TRANSACTION"),
        ("people.csv", "POLICY_SENSITIVE_FIELD"),
    ]
    for marker in ("4111111111111111", "12345678", "123-45-6789"):
        assert marker not in json.dumps(policy)


def test_financial_review_reads_formatted_amounts_and_repeated_journal_lines(
    tmp_path,
):
    from factoryline.security_sensors.fast_checks import check_file_policy

    sample = {
        "formatted.csv": "transaction_id,gross,fee,net\n"
        't1,"$1,234.50",$4.50,"1,230.00"\n'
        "t2,(5.00),0,(5.00)\n",
        "ambiguous.csv": 'transaction_id,amount\nt3,"1.234,50"\n',
        "journal.csv": "journal_id,transaction_id,account,debit,credit\n"
        "j1,t1,cash,10,\nj1,t1,cash,10,\nj1,t2,sales,,20\n",
    }
    for name, value in sample.items():
        (tmp_path / name).write_bytes(value.encode())
    rows = [{"path": k, "bytes": len(v.encode())} for k, v in sample.items()]
    policy = check_file_policy(tmp_path, rows, 20)
    assert sorted((lead["path"], lead["code"]) for lead in policy["leads"]) == [
        ("ambiguous.csv", "POLICY_INVALID_AMOUNT"),
        ("journal.csv", "POLICY_DUPLICATE_TRANSACTION"),
    ]


def test_financial_report_keeps_safe_leads_on_truncated_invalid_rows(tmp_path, capsys):
    fixtures = {
        "invalid.tsv": "password\tfee\nxxx1234\t11\n"
        + "test-only-marker\t4\n" * 38
        + "hidden-field-text\n",
        "invalid.csv": "one,two\nrow-only\n",
        "bad.json": '{"bank_account":"sensitive-do-not-print",}',
        "nested.json": '[{"transaction_id":101,"gross":[],"fee":0,"net":4},{"transaction_id":"101","journalId":"j","debit":-4,"credit":0},{"api_key":"###1234","social_security_number":"****2345"},{"transaction_id":102,"amount":0.0000001}]',
        "masked.tsv": "password\tbank_account\n[redacted]\t****1234\n",
    }
    for name, value in fixtures.items():
        (tmp_path / name).write_bytes(value.encode())
    for flags in ([], ["--json"], ["--sarif"]):
        assert (
            main(
                [
                    "scan",
                    "--root",
                    str(tmp_path),
                    "--static-only",
                    "--no-fast-checks",
                    *flags,
                ]
            )
            == 0
        )
        visible = capsys.readouterr()
        assert not any(
            secret in visible.out + visible.err
            for secret in (
                "xxx1234",
                "test-only-marker",
                "hidden-field-text",
                "sensitive-do-not-print",
                "###1234",
            )
        )
        if not flags:
            assert "Data review" in visible.out and "invalid.tsv" in visible.out
            continue
        data = json.loads(visible.out)
        policy = (
            data["file_policy"]
            if "--json" in flags
            else data["runs"][0]["properties"]["filePolicy"]
        )
        files = {r["path"]: r for r in policy["files"]}
        assert files["bad.json"]["reason_code"] == "syntax"
        assert files["invalid.csv"]["reason_code"] == "table_shape"
        assert (
            files["invalid.tsv"]["truncated"]
            and files["invalid.tsv"]["reason_code"] == "table_shape"
        )
        assert files["invalid.tsv"]["line"] == 41
        assert not any(r["path"] == "masked.tsv" for r in policy["leads"])
        assert {r["code"] for r in policy["leads"] if r["path"] == "nested.json"} == {
            "POLICY_PARTIAL_RECORD",
            "POLICY_JOURNAL_ENTRY",
            "POLICY_SENSITIVE_FIELD",
            "POLICY_INVALID_AMOUNT",
        }


def test_data_review_uses_index_bytes_without_exposing_values(tmp_path, capsys):
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    path = tmp_path / "staged.csv"
    path.write_bytes(
        b"transaction_id,amount,tax_id\n100,40,fictional-tax-reference\n100,40,\n"
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", "staged.csv"], check=True)
    path.write_text("transaction_id,amount,tax_id\n101,50,\n", encoding="utf8")
    main(["scan", "--staged", "--root", str(tmp_path), "--json"])
    captured = capsys.readouterr()
    assert "fictional-tax-reference" not in captured.out + captured.err
    policy = json.loads(captured.out)["file_policy"]
    assert {item["code"] for item in policy["leads"]} == {
        "POLICY_SENSITIVE_FIELD",
        "POLICY_DUPLICATE_TRANSACTION",
    }
    assert policy["files"][0]["records_checked"] == 2


def test_audit_data_reads_only_named_exports_and_fails_closed(tmp_path, capsys):
    from factoryline import compat_sha

    (tmp_path / "billing.csv").write_text(
        "transactionId,amount,cvv\nabc,0.12,synthetic-marker\n", encoding="utf8"
    )
    (tmp_path / "other.json").write_text(
        '{"account":"foreign-marker","currency":"CAD"}', encoding="utf8"
    )
    args = ["audit", "data", "--root", str(tmp_path)]
    assert main([*args, "--file", "billing.csv", "--json"]) == 0
    raw = capsys.readouterr().out
    assert "synthetic-marker" not in raw and "other.json" not in raw
    result = json.loads(raw)
    assert (
        result["state"] == "REVIEW"
        and result["total"] == 1
        and result["leads"][0]["status"] == "lead"
    )
    assert result.pop("digest") == compat_sha(result)
    assert main([*args, "--file", "billing.csv"]) == 0
    assert "records checked locally" in capsys.readouterr().out
    for paths in (
        [],
        ["--file", "../other.json"],
        ["--file", "demo.xlsx"],
        ["--file", "other.json", "--live"],
    ):
        assert main([*args, *paths]) == 2
        assert "E_DATA_INPUT" in capsys.readouterr().err
    assert main([*args, "--file", "other.json", "--file", "missing.csv", "--json"]) == 2
    incomplete = json.loads(capsys.readouterr().out)
    assert incomplete["state"] == "INCOMPLETE"
    assert {item["reason_code"] for item in incomplete["files"]} == {
        "missing",
        "no_records",
    }


def _jwt(role: str) -> str:
    import base64

    def part(data: dict) -> str:
        raw = json.dumps(data).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{part({'alg': 'HS256'})}.{part({'role': role, 'iss': 'supabase'})}.sig"


def _launch(root: Path) -> tuple[dict, list[tuple]]:
    fc = run_fast_checks(root)
    rows = [row for row in fc["findings"] if row["source"] == "launch"]
    return fc, [(row["rule_id"], row["path"], row["line"]) for row in rows]


def test_launch_check_flags_supabase_tables_left_open(tmp_path):
    migrations = tmp_path / "supabase" / "migrations"
    migrations.mkdir(parents=True)
    (migrations / "001_init.sql").write_text(
        "-- create table public.ghost (id int);\n"
        "create table public.orders (id int);\n"
        'CREATE TABLE IF NOT EXISTS "profiles" (id uuid);\n'
        "create table public.notes (id int);\n"
        "alter table public.notes enable row level security;\n"
        "create table private.audit (id int);\n"
        "/* create table public.hidden (id int); */\n"
        "create table posts (id int);\n"
        "create table public.scratch (id int);\n",
        encoding="utf-8",
    )
    (migrations / "002_rls.sql").write_text(
        "ALTER TABLE ONLY public.profiles ENABLE ROW LEVEL SECURITY;\n"
        "alter table posts enable row level security;\n"
        "drop table if exists public.scratch;\n",
        encoding="utf-8",
    )
    (migrations / "003_oops.sql").write_text(
        "alter table if exists public.posts disable row level security;\n",
        encoding="utf-8",
    )
    fc, found = _launch(tmp_path)
    assert found == [
        ("LAUNCH-RLS-001", "supabase/migrations/001_init.sql", 2),
        ("LAUNCH-RLS-001", "supabase/migrations/001_init.sql", 8),
    ]
    first = next(row for row in fc["findings"] if row["source"] == "launch")
    assert first["severity"] == "error" and first["table"] == "public.orders"
    assert "Anyone" in first["message"] and "orders" in first["message"]
    assert "enable row level security" in first["message"]
    assert fc["launch"]["state"] == "OK" and fc["launch"]["supabase"] is True
    assert fc["launch"]["tables_checked"] == 5


def test_launch_check_leaves_plain_postgres_projects_alone(tmp_path):
    (tmp_path / "db").mkdir()
    (tmp_path / "db" / "schema.sql").write_text(
        "create table public.orders (id int);\n", encoding="utf-8"
    )
    fc, found = _launch(tmp_path)
    assert found == [] and fc["launch"]["supabase"] is False
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"@supabase/supabase-js": "2.45.0"}}', encoding="utf-8"
    )
    assert _launch(tmp_path)[1] == [("LAUNCH-RLS-001", "db/schema.sql", 1)]


def test_launch_check_flags_secrets_shipped_to_the_browser(tmp_path):
    import secrets

    synthetic_value = "sk_live_" + secrets.token_hex(8)
    (tmp_path / ".gitignore").write_text("# local\n/.env.local\n", encoding="utf-8")
    (tmp_path / ".env").write_text(
        "VITE_SUPABASE_URL=https://demo.supabase.co\n"
        f"VITE_SUPABASE_ANON_KEY={_jwt('anon')}\n"
        f"VITE_SUPABASE_SERVICE_ROLE_KEY={_jwt('service_role')}\n"
        f"VITE_ADMIN={_jwt('service_role')}\n"
        "SUPABASE_SERVICE_ROLE_KEY=server-only\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.local").write_text(
        "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_abc\n"
        f"NEXT_PUBLIC_PAYMENTS={synthetic_value}\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        "EXPO_PUBLIC_DB_PASSWORD=\nSECRET=changeme\n", encoding="utf-8"
    )
    source = tmp_path / "src" / "lib"
    source.mkdir(parents=True)
    (source / "admin.ts").write_text(
        "const url = import.meta.env.VITE_SUPABASE_URL;\n"
        "const key = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n"
        'const s = process.env["NEXT_PUBLIC_WEBHOOK_SECRET"];\n',
        encoding="utf-8",
    )
    fc, found = _launch(tmp_path)
    assert found == [
        ("LAUNCH-KEY-002", ".env", 3),
        ("LAUNCH-KEY-002", ".env", 4),
        ("LAUNCH-KEY-002", ".env.example", 1),
        ("LAUNCH-KEY-002", ".env.local", 2),
        ("LAUNCH-KEY-002", "src/lib/admin.ts", 2),
        ("LAUNCH-KEY-002", "src/lib/admin.ts", 3),
        ("LAUNCH-ENV-003", ".env", 5),
    ]
    rows = {
        (r["path"], r["line"]): r for r in fc["findings"] if r["source"] == "launch"
    }
    assert "service-role" in rows[(".env", 4)]["message"]
    assert "Stripe secret key" in rows[(".env.local", 2)]["message"]
    assert synthetic_value not in json.dumps(rows[(".env.local", 2)])
    assert rows[(".env", 5)]["severity"] == "warning"
    assert ".gitignore" in rows[(".env", 5)]["message"]
    for row in rows.values():
        assert "eyJ" not in row["message"] and "sk_live" not in row["message"]
    assert fc["launch"]["supabase"] is False


def test_launch_check_reads_as_a_plain_english_launch_report(tmp_path):
    (tmp_path / "supabase").mkdir()
    (tmp_path / "supabase" / "schema.sql").write_text(
        "create table public.orders (id int);\n", encoding="utf-8"
    )
    (tmp_path / ".gitignore").write_text(".env*\n", encoding="utf-8")
    (tmp_path / ".env").write_text("NEXT_PUBLIC_SECRET=x\n", encoding="utf-8")
    lines = format_fast_checks(run_fast_checks(tmp_path))
    assert lines[0] == "launch   : 2 problems to fix before you launch your app."
    assert any("public.orders" in line and "Anyone" in line for line in lines)
    clean = tmp_path / "clean"
    clean.mkdir()
    assert format_fast_checks(run_fast_checks(clean))[0] == (
        "launch   : no open Supabase tables or browser-exposed keys found."
    )


def test_launch_check_skips_build_output_and_hidden_folders(tmp_path):
    for folder in (".next/static", "dist", "node_modules/pkg", "src"):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "app.js").write_text(
            "const k = process.env.NEXT_PUBLIC_API_SECRET;\n", encoding="utf-8"
        )
    assert _launch(tmp_path)[1] == [("LAUNCH-KEY-002", "src/app.js", 1)]


def test_scan_headline_leads_with_launch_blockers(tmp_path, capsys):
    (tmp_path / "supabase").mkdir()
    (tmp_path / "supabase" / "schema.sql").write_text(
        "create table public.orders (id int);\n", encoding="utf-8"
    )
    code = main(["scan", "--root", str(tmp_path), "--no-deps"])
    out = capsys.readouterr().out
    assert code == 4
    assert "result   : INCOMPLETE" in out
    assert "launch   : 1 problem to fix before you launch your app." in out
    assert "LAUNCH-RLS-001 supabase/schema.sql:1" in out
    assert "No problems found" not in out


def test_launch_check_reads_only_captured_files_in_staged_mode(tmp_path):
    from factoryline import sha256_hex

    (tmp_path / "supabase").mkdir()
    (tmp_path / "supabase" / "schema.sql").write_text(
        "create table public.orders (id int);\n", encoding="utf-8"
    )
    staged = tmp_path / "app.js"
    staged.write_text("const k = process.env.VITE_API_SECRET;\n", encoding="utf-8")
    hashes = {staged.name: sha256_hex(staged.read_bytes())}
    fc = run_fast_checks(tmp_path, captured=hashes)
    launch = [
        (r["rule_id"], r["path"]) for r in fc["findings"] if r["source"] == "launch"
    ]
    assert launch == [("LAUNCH-KEY-002", "app.js")]
    assert fc["launch"]["files_checked"] == 1 and fc["launch"]["supabase"] is False
    full = _launch(tmp_path)[1]
    assert ("LAUNCH-RLS-001", "supabase/schema.sql", 1) in full


def _tree(root: Path, files: dict[str, str]) -> Path:
    for name, content in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(content, encoding="utf-8")
    return root


@pytest.mark.parametrize(
    ("ignore", "env", "flagged"),
    [
        (".env\n!.env\n", ".env", True),
        ("!.env\n.env\n", ".env", False),
        ("/.env\n", "apps/.env", True),
        ("/.env\n", ".env", False),
        (".env\n", "apps/.env", False),
        ("apps/\n", "apps/.env", False),
        ("apps/.env\n", "web/apps/.env", True),
        ("*.local\n.env*\n!.env.production\n", ".env.production", True),
    ],
)
def test_launch_check_follows_gitignore_order_negation_and_anchors(
    tmp_path, ignore, env, flagged
):
    root = _tree(tmp_path, {".gitignore": ignore, env: "SERVER_KEY=fixture\n"})
    expected = [("LAUNCH-ENV-003", env, 1)] if flagged else []
    assert _launch(root)[1] == expected


def test_launch_check_trusts_only_migrations_when_they_exist(tmp_path):
    migration = "supabase/migrations/20260101000000_app.sql"
    root = _tree(
        tmp_path,
        {
            migration: "create table public.orders (id int);\n",
            "z-example.sql": "alter table public.orders enable row level security;\n",
            "supabase/seed.sql": "alter table orders enable row level security;\n",
        },
    )
    assert _launch(root)[1] == [("LAUNCH-RLS-001", migration, 1)]


def test_launch_check_reports_files_past_the_cap(tmp_path, monkeypatch):
    from factoryline.security_sensors import fast_checks

    monkeypatch.setattr(fast_checks, "MAX_SENSOR_FILES", 1)
    root = _tree(tmp_path, {"a.sql": "select 1;\n", "b.sql": "select 2;\n"})
    status, _rows = fast_checks._launch_section(root)
    assert (status["state"], status["omitted_count"]) == ("INCOMPLETE", 1)
    lines = fast_checks.format_fast_checks(fast_checks.run_fast_checks(root))
    assert any("1 file(s)" in line for line in lines)


_GIT_IGNORE_CASES = [
    ({".gitignore": "apps/*.env\n"}, "apps/sub/.env", True),
    ({".gitignore": "apps/*.env\n"}, "apps/.env", False),
    ({".gitignore": "/.env*\n"}, "apps/.env", True),
    ({".gitignore": "apps/**/.env\n"}, "apps/.env", False),
    ({".gitignore": "apps/**/.env\n"}, "apps/sub/.env", False),
    ({".gitignore": "**/.env\n"}, "a/b/.env", False),
    ({".gitignore": "apps/**\n"}, "apps/x/.env", False),
    ({".gitignore": ".env\n", "apps/.gitignore": "!.env\n"}, "apps/.env", True),
    ({".gitignore": "apps/\n!apps/.env\n"}, "apps/.env", False),
    ({".gitignore": ".env.[lp]*\n"}, ".env.local", False),
    ({".gitignore": ".env.[!l]*\n"}, ".env.local", True),
    ({".gitignore": "*.env\n", "web/.gitignore": "/x/\n"}, "web/x/.env", False),
]


@pytest.mark.parametrize(("ignores", "env", "flagged"), _GIT_IGNORE_CASES)
def test_launch_check_matches_git_wildcards_and_nested_ignores(
    tmp_path, ignores, env, flagged
):
    root = _tree(tmp_path, {**ignores, env: "SERVER_KEY=fixture\n"})
    assert _launch(root)[1] == ([("LAUNCH-ENV-003", env, 1)] if flagged else [])


def test_launch_check_gitignore_cases_agree_with_git(tmp_path):
    import os
    import shutil
    import subprocess

    if not shutil.which("git"):
        pytest.skip("git is not installed")
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(tmp_path)}
    for number, (ignores, rel, flagged) in enumerate(_GIT_IGNORE_CASES):
        root = _tree(tmp_path / str(number), {**ignores, rel: "K=v\n"})
        subprocess.run(["git", "init", "-q"], cwd=root, check=True, env=env)
        code = subprocess.run(
            ["git", "-c", f"core.excludesFile={os.devnull}", "check-ignore", "-q"]
            + ["--no-index", "--", rel],
            cwd=root,
            env=env,
        ).returncode
        assert code == (1 if flagged else 0), (ignores, rel)


def test_launch_reports_tracked_env_even_after_ignore(tmp_path):
    import subprocess
    from factoryline.app_builder import run_no_test_launch_check
    from factoryline.redteam_bridge import standalone_launch_check
    from factoryline.security_sensors.fast_checks import _launch_section

    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    app = tmp_path / "my app"
    app.mkdir()
    (app / ".env").write_text("SERVER_KEY=test_value_never_display")
    git("add", "--", "my app/.env")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "fixture",
    )
    (app / ".gitignore").write_text(".env*\n")
    (app / ".env.local").write_text("SERVER_KEY=also_private")
    for root, expected in [(tmp_path, "my app/.env"), (app, ".env")]:
        section, rows = _launch_section(root)
        assert section["state"] == "OK"
        assert [(r["rule_id"], r["path"]) for r in rows] == [
            ("LAUNCH-ENV-003", expected)
        ]
        from factoryline.repair_loop import launch_repairs

        assert "tracked" in rows[0]["message"]
        assert "test_value_never_display" not in str(rows)
        checks = {"fast_checks": {"launch": section, "findings": rows}}
        plan = launch_repairs(root, checks, None)
        assert len(plan) == 1 and "git rm --cached" in plan[0]["guidance"]
        for check in (run_no_test_launch_check, standalone_launch_check):
            report = check(root)
            assert report["verdict"] == "not_ready"
            assert [row["where"] for row in report["blockers"]] == [expected]
            assert "tracked" in report["blockers"][0]["title"]
            assert "test_value_never_display" not in str(report)
    git("rm", "--cached", "--", "my app/.env")
    assert not _launch_section(tmp_path)[1]
    assert (app / ".env").exists()


def test_launch_batches_index_reads_per_scan_and_skips_staged_snapshots(
    tmp_path, monkeypatch
):
    from factoryline.security_sensors import fast_checks as checks

    root = _tree(
        tmp_path,
        {".gitignore": ".env*\n", **{f".env.{i}": "MODE=fixture" for i in range(25)}},
    )
    (root / ".git").mkdir()
    calls = []

    def inventory(path, tracked, *, pathspecs):
        calls.append((path, tracked, pathspecs))
        return {".env.1"} if len(calls) == 1 else set()

    monkeypatch.setattr("factoryline.launch_check_audit.git_inventory_names", inventory)
    assert [r["path"] for r in checks._launch_section(root)[1]] == [".env.1"]
    assert calls == [(root, True, (".env*", "*/.env*"))]
    assert checks._launch_section(root)[1] == []
    assert checks._launch_section(root, [".env.1"])[1][0]["path"] == ".env.1"
    assert len(calls) == 2


@pytest.mark.parametrize(
    "failure", ["timed_out", "output_limit_exceeded", "cleanup_confirmed"]
)
def test_partial_git_inventory_never_clears_private_files(
    tmp_path, monkeypatch, failure
):
    from factoryline import deep_audit_io, runtime_audit_process
    from factoryline.security_sensors.fast_checks import _launch_section

    def partial(*args, stdout_path):
        stdout_path.write_bytes(b"other.txt\0")
        facts = dict(
            exit_code=0,
            timed_out=False,
            output_limit_exceeded=False,
            cleanup_confirmed=True,
        )
        facts[failure] = not facts[failure]
        return facts

    monkeypatch.setattr(runtime_audit_process, "run_bounded_command", partial)
    root = _tree(tmp_path, {".env": "MODE=fixture", ".gitignore": ".env\n"})
    (root / ".git").mkdir()
    assert _launch_section(root)[0]["state"] == "INCOMPLETE"
    with pytest.raises(deep_audit_io.RuntimeAuditError, match="E_INVENTORY_LIMIT"):
        deep_audit_io._git_names(root, True)


def test_launch_index_failure_cannot_look_clean(tmp_path):
    from factoryline.app_builder import run_no_test_launch_check
    from factoryline.redteam_bridge import standalone_launch_check
    from factoryline.security_sensors.fast_checks import _launch_section

    (tmp_path / ".git").mkdir()
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / ".env").write_text("MODE=private_fixture")
    assert _launch_section(tmp_path)[0]["state"] == "INCOMPLETE"
    for check in (run_no_test_launch_check, standalone_launch_check):
        assert check(tmp_path)["coverage"] == "INCOMPLETE"


def test_launch_check_warns_about_any_staged_env_file(tmp_path):
    from factoryline import sha256_hex

    root = _tree(tmp_path, {".gitignore": ".env\n", ".env": "SERVER_KEY=x\n"})
    staged = {".env": sha256_hex((root / ".env").read_bytes())}
    rows = [r for r in run_fast_checks(root, captured=staged)["findings"]]
    assert [(r["rule_id"], r["path"], r["line"]) for r in rows] == [
        ("LAUNCH-ENV-003", ".env", 1)
    ]
    assert (
        "staged" in rows[0]["message"] and "git rm --cached .env" in rows[0]["message"]
    )
    assert _launch(root)[1] == []


@pytest.mark.parametrize("schema", ["db/schema.sql", "supabase/schema.sql"])
def test_launch_check_keeps_schema_files_after_an_alter_only_migration(
    tmp_path, schema
):
    migration = "supabase/migrations/20991231000000_factory_enable_rls.sql"
    root = _tree(
        tmp_path,
        {
            "package.json": '{"dependencies": {"@supabase/supabase-js": "2"}}',
            schema: "create table public.orders (id int);\n"
            "create table public.payments (id int);\n",
            migration: 'alter table public."orders" enable row level security;\n',
        },
    )
    assert _launch(root)[1] == [("LAUNCH-RLS-001", schema, 2)]


@pytest.mark.parametrize(
    "rules,nested,expected",
    [
        (".env.local\n", "", True),
        ("/.env\n", "", True),
        (".env\n!.env\n", "", True),
        (".env\n", "!.env\n", True),
        ("", ".env\n", False),
        ("apps/**/.env\n", "", False),
    ],
)
def test_launch_reports_agree_on_environment_scope(tmp_path, rules, nested, expected):
    from factoryline.app_builder import run_no_test_launch_check
    from factoryline.redteam_bridge import standalone_launch_check
    from factoryline.security_sensors.fast_checks import _launch_section

    (tmp_path / "apps").mkdir()
    (tmp_path / ".gitignore").write_text(rules)
    (tmp_path / "apps/.gitignore").write_text(nested)
    (tmp_path / "apps/.env").write_text("MODE=fixture_only\n")
    status, rows = _launch_section(tmp_path)
    assert status["state"] == "OK" and bool(rows) is expected
    for run in (run_no_test_launch_check, standalone_launch_check):
        report = run(tmp_path)
        assert (report["verdict"] == "not_ready") is expected
        assert "fixture_only" not in json.dumps(report)
        if expected:
            assert report["blockers"][0]["where"] == "apps/.env"


def test_launch_reports_never_clear_after_truncation(tmp_path, monkeypatch):
    from factoryline import app_builder
    from factoryline.fix_workflow import live_launch_check_bundle
    from factoryline.redteam_bridge import (
        render_launch_pr_comment,
        standalone_launch_check,
    )

    for number in range(257):
        (tmp_path / f"app{number}.js").write_text("export default 1")
    for run in (app_builder.run_no_test_launch_check, standalone_launch_check):
        report = run(tmp_path)
        assert report["verdict"] == "review"
        assert report["coverage"] == "INCOMPLETE" and report["skipped_files"] == 1
        assert "incomplete" in report["headline"].lower()
        assert "[REVIEW]" in render_launch_pr_comment(report)
    monkeypatch.delattr(app_builder, "run_no_test_launch_check")
    assert live_launch_check_bundle(tmp_path)["report"]["verdict"] == "review"


def test_launch_reports_unreadable_rules_and_retains_blocker(tmp_path):
    from factoryline.app_builder import run_no_test_launch_check
    from factoryline.redteam_bridge import standalone_launch_check
    from factoryline.security_sensors.fast_checks import _launch_section

    (tmp_path / ".gitignore").write_bytes(b".env\n\xff")
    (tmp_path / ".env").write_text("MODE=fixture_only\n")
    section, _ = _launch_section(tmp_path)
    assert section["state"] == "INCOMPLETE"
    for run in (run_no_test_launch_check, standalone_launch_check):
        report = run(tmp_path)
        assert report["verdict"] == "not_ready" and report["blocker_count"] == 1
        assert report["coverage"] == "INCOMPLETE"
        assert report["skipped_files"] == 1


def test_launch_headline_distinguishes_partial_clean_and_findings():
    from factoryline.security_sensors.fast_checks import launch_headline

    assert launch_headline(None) is None
    assert launch_headline({"launch": {"state": "OK", "finding_count": 0}}) is None
    for state in ("INCOMPLETE", "ERROR"):
        assert "incomplete" in launch_headline({"launch": {"state": state}}).lower()
    for count, text in ((1, "1 problem to fix"), (2, "2 problems to fix")):
        result = launch_headline(
            {"launch": {"state": "INCOMPLETE", "finding_count": count}}
        )
        assert text in result and "incomplete" in result.lower()


def test_launch_limits_reads_and_prunes_dependency_trees(tmp_path, monkeypatch):
    from factoryline.app_builder import run_no_test_launch_check

    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules/.env").write_text("MODE=fixture_only")
    (tmp_path / "big.ts").write_bytes(b"x" * 262145)
    (tmp_path / "app.ts").write_text("export default 1")

    def forbid(*args):
        pytest.fail("Launch Check must use bounded reads and prune before traversal")

    monkeypatch.setattr(Path, "rglob", forbid)
    monkeypatch.setattr(Path, "read_bytes", forbid)
    report = run_no_test_launch_check(tmp_path)
    assert report["verdict"] == "review" and report["skipped_files"] == 1
    assert report["stack"]["source_file_count"] == 1


def test_launch_reports_empty_and_bounded_batch_scope(tmp_path):
    from factoryline.app_builder import run_turbo_batch_launch_check
    from factoryline.redteam_bridge import standalone_launch_check

    def targets():
        yield from (tmp_path for _ in range(33))
        pytest.fail("The batch must stop after checking for overflow")

    assert standalone_launch_check(tmp_path)["verdict"] == "review"
    empty = run_turbo_batch_launch_check([], generate_smoke_tests=False)
    assert empty["coverage"] == "INCOMPLETE"
    batch = run_turbo_batch_launch_check(targets(), generate_smoke_tests=False)
    assert batch["target_count"] == 32 and batch["truncated"]
    assert batch["coverage"] == "INCOMPLETE" and batch["ready_count"] == 0
    assert batch["incomplete_target_count"] == 32
    (tmp_path / "app.ts").write_text("export default 1")
    full = run_turbo_batch_launch_check([tmp_path], generate_smoke_tests=False)
    assert full["coverage"] == "OK" and full["ready_count"] == 1
    assert not full["truncated"] and full["incomplete_target_count"] == 0


def test_launch_reports_partial_on_directory_error(tmp_path, monkeypatch):
    from factoryline import app_builder, redteam_bridge
    from factoryline.security_sensors import fast_checks

    (tmp_path / "app.ts").write_text("export default 1")

    def denied(root, *, onerror):
        onerror(PermissionError("unavailable"))
        yield root, [], ["app.ts"]

    monkeypatch.setattr(fast_checks.os, "walk", denied)
    for run in (
        app_builder.run_no_test_launch_check,
        redteam_bridge.standalone_launch_check,
    ):
        report = run(tmp_path)
        assert report["verdict"] == "review"
        assert report["coverage"] == "INCOMPLETE" and report["skipped_files"] == 1
    status, _ = fast_checks._launch_section(tmp_path)
    assert status["state"] == "INCOMPLETE" and status["omitted_count"] == 1


def test_launch_reports_distinguish_local_variants_from_templates(tmp_path):
    from factoryline.app_builder import run_no_test_launch_check
    from factoryline.redteam_bridge import standalone_launch_check

    (tmp_path / ".env.example").write_text("MODE=example")
    (tmp_path / ".env.production.local").write_text("MODE=fixture")
    for run in (run_no_test_launch_check, standalone_launch_check):
        report = run(tmp_path)
        assert [row["where"] for row in report["blockers"]] == [".env.production.local"]
        assert ".env.production.local" in report["blockers"][0]["fix_preview"]


@pytest.mark.parametrize(
    "line,found",
    [
        ("const re = /^(a+)+$/;", True),
        ("new RegExp('(?:[a-z]*)*x')", True),
        ("if (line.startsWith('+++ ')) next();", False),
        ("const head = '--- a/x.py\\n+++ b/x.py';", False),
        ("const n = '5' + (i++)+1 + 'px';", False),
    ],
)
def test_redos_rule_needs_a_repeated_group_not_a_diff_header(line, found):
    import re
    from factoryline.security_sensors import core

    rules = [row for group in _all_pattern_rules(core) for row in group]
    rule = next(row for row in rules if row["rule_id"] == "TSJS-RE-DOS-006")
    assert bool(re.search(rule["pattern"], line)) is found


def _all_pattern_rules(core):
    tables = [value for value in vars(core).values() if isinstance(value, dict)]
    return [
        rows
        for table in tables
        for rows in table.values()
        if isinstance(rows, list) and rows and isinstance(rows[0], dict)
        if "pattern" in rows[0]
    ]


def test_staged_workflow_syntax_is_checked_and_templates_stay_unsupported(tmp_path):
    from factoryline.security_sensors.fast_checks import check_staged_text

    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    good = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo ${{ github.sha }}\n"
    cases = {
        "good.yml": good,
        "tabs.yml": "on: push\njobs:\n\ta: 1\n",
        "twice.yaml": good + "jobs: {}\n",
        "empty.yml": "name: nothing runs\n",
        "list.yml": "- on\n- jobs\n",
    }
    for name, text in cases.items():
        (folder / name).write_text(text, encoding="utf-8")
    names = [f".github/workflows/{name}" for name in cases]
    report = check_staged_text(tmp_path, names, len(names))
    assert report["coverage"]["workflow"] == {"matched": 5, "checked": 5, "failed": 4}
    assert {Path(row["path"]).name for row in report["findings"]} == set(cases) - {
        "good.yml"
    }
    assert report["unsupported_extensions"] == []

    (tmp_path / "chart.yml").write_text("a: {{ .Values.a }}\n{{- end }}\n")
    template = check_staged_text(tmp_path, ["chart.yml"], 1)
    assert template["findings"] == []
    assert template["unsupported_extensions"] == [".yml"]


def _policy_rows_from_files(root: Path, files: dict[str, str]) -> list[dict]:
    rows = []
    for name, content in files.items():
        raw = content.encode("utf-8")
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        rows.append({"path": name, "bytes": len(raw)})
    return rows


def test_structured_text_shape_respects_exact_size_and_compilation():
    from factoryline.runtime_audit_policy import structured_text_shape

    note = "Title\n\n".ljust(65535, "x") + "."
    assert structured_text_shape(note) == ("titled_prose", 2)
    assert structured_text_shape(note + "!") is None
    module = "import os\nasync def load(): return os.name\n"
    assert structured_text_shape(module) == ("python_source_text", 2)
    with pytest.raises(ValueError, match="invalid Python source"):
        structured_text_shape(module + "return 1\n")


def test_structured_text_policy_preserves_unknown_formats_and_budget(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    files = {
        "module.txt": "import os\ndef load():\n    return os.name\n",
        "broken.txt": "import os\ndef load(:\n",
        "bad_scope.txt": "import os\ndef load(): pass\nreturn 1\n",
        "notes.txt": "Title\n\nThis is a complete paragraph.\n",
        "unknown.txt": "Unstructured text\n",
        "secret.txt": "Title\n\nKey is AKIA" + "Q7" * 8 + ".\n",
    }
    rows = _policy_rows_from_files(tmp_path, files)
    report = check_file_policy(tmp_path, rows, len(rows))
    by_path = {item["path"]: item for item in report["files"]}
    assert by_path["module.txt"]["handling"] == "python_source_text"
    assert by_path["broken.txt"]["reason_code"] == "syntax"
    assert by_path["broken.txt"]["line"] == 2
    assert by_path["bad_scope.txt"]["reason_code"] == "syntax"
    assert by_path["bad_scope.txt"]["line"] == 3
    assert by_path["notes.txt"]["handling"] == "titled_prose"
    assert by_path["unknown.txt"]["reason_code"] == "text_integrity"
    assert [(lead["path"], lead["line"]) for lead in report["leads"]] == [
        ("secret.txt", 3)
    ]
    assert check_file_policy(tmp_path, rows, 1)["counts"]["budget"] == len(rows) - 1


def test_js_regex_body_requires_closed_classes_and_preserves_escapes():
    from factoryline.polyglot_policy_audit import _JS_REGEX_BODY

    for literal in (r"/[a/]/gi", r"/a\/b/", r"/[\]\\/]/", r"/\[x/"):
        assert _JS_REGEX_BODY.fullmatch(literal)
    assert _JS_REGEX_BODY.match("/[oops/") is None
    assert _JS_REGEX_BODY.match("/[a\r]/") is None
    assert _JS_REGEX_BODY.match("/" + "[a]" * 8192) is None
    assert _JS_REGEX_BODY.match("/[" + r"\]" * 8192) is None


def test_js_policy_precision_paired_positive_and_clean(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    files = {
        "pos_private_field.js": (
            "class ApiClient {\n  #tls = { rejectUnauthorized: false };\n}\n"
        ),
        "pos_regex_before_sink.js": (
            "const strip = /['\"`]/g;\nconst opts = { rejectUnauthorized: false };\n"
        ),
        "pos_quoted_key.js": (
            'const a = { "rejectUnauthorized": false };\n'
            "const b = { 'strict-ssl': false };\n"
        ),
        "pos_typed_outer_const.ts": (
            "const verifyTls: boolean = false;\n"
            "const asConstFlag = false as const;\n"
            "export function makeAgent() {\n"
            "  return { rejectUnauthorized: verifyTls, strictSsl: asConstFlag };\n"
            "}\n"
        ),
        "clean_ternary.js": (
            "const verify = hasTls ? rejectUnauthorized : false;\n"
            "const nested = ok ? cfg.verifySsl : false;\n"
        ),
        "clean_shadowing.ts": (
            "const verifyTls: boolean = false;\n"
            "function innerConst() {\n"
            "  const verifyTls = true;\n"
            "  return { rejectUnauthorized: verifyTls };\n"
            "}\n"
            "function paramShadow(verifyTls: boolean) {\n"
            "  return { rejectUnauthorized: verifyTls };\n"
            "}\n"
        ),
        "clean_quoted_and_private.js": (
            "class SafeClient {\n"
            '  #tls = { "rejectUnauthorized": true, note: "rejectUnauthorized: false" };\n'
            "  check(opts) {\n"
            '    if (opts.rejectUnauthorized === false) throw new Error("blocked");\n'
            "  }\n"
            "}\n"
        ),
    }
    rows = _policy_rows_from_files(tmp_path, files)
    report = check_file_policy(tmp_path, rows, 50)
    assert report == check_file_policy(tmp_path, rows[::-1], 50)
    got = [(lead["path"], lead["code"], lead["line"]) for lead in report["leads"]]
    assert sorted(got) == [
        ("pos_private_field.js", "POLICY_TRANSPORT", 2),
        ("pos_quoted_key.js", "POLICY_TRANSPORT", 1),
        ("pos_quoted_key.js", "POLICY_TRANSPORT", 2),
        ("pos_regex_before_sink.js", "POLICY_TRANSPORT", 2),
        ("pos_typed_outer_const.ts", "POLICY_TRANSPORT", 4),
        ("pos_typed_outer_const.ts", "POLICY_TRANSPORT", 4),
    ]


def test_js_launch_client_env_precision_paired_positive_and_clean(tmp_path):
    files = {
        "src/pos.ts": (
            "const { NEXT_PUBLIC_API_SECRET } = process.env;\n"
            "const { VITE_DB_PASSWORD: pw, VITE_APP_NAME } = import.meta.env;\n"
            "const key = process.env?.NEXT_PUBLIC_PRIVATE_KEY;\n"
            'const role = import.meta.env["VITE_SUPABASE_SERVICE_ROLE_KEY"];\n'
        ),
        "src/clean.ts": (
            "// Never read process.env.NEXT_PUBLIC_API_SECRET in the browser\n"
            "/* import.meta.env.VITE_API_SECRET */\n"
            'const doc = "Do not use process.env.NEXT_PUBLIC_API_SECRET here";\n'
            "const { NEXT_PUBLIC_APP_URL } = process.env;\n"
        ),
    }
    _tree(tmp_path, files)
    _fc, found = _launch(tmp_path)
    assert found == [
        ("LAUNCH-KEY-002", "src/pos.ts", 1),
        ("LAUNCH-KEY-002", "src/pos.ts", 2),
        ("LAUNCH-KEY-002", "src/pos.ts", 3),
        ("LAUNCH-KEY-002", "src/pos.ts", 4),
    ]


def test_kotlin_policy_and_pattern_precision_paired_positive_and_clean(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    files = {
        "pos_nested_const.gradle.kts": (
            "const val ALLOW_INSECURE = true\n"
            "repositories {\n"
            "  maven {\n"
            "    isAllowInsecureProtocol = ALLOW_INSECURE\n"
            "  }\n"
            "}\n"
        ),
        "pos_typed_val.kt": (
            "val allowHttp: Boolean = true\n"
            "fun configure() {\n"
            "  allowInsecureProtocol(allowHttp)\n"
            "}\n"
        ),
        "pos_raw_string_quote.kt": (
            'val width = """width = 5" """\nisAllowInsecureProtocol = true\n'
        ),
        "pos_webview.kt": "fun init() {\n  WebView.setWebContentsDebuggingEnabled(true)\n}\n",
        "clean_nested_comment.kt": (
            "/* outer\n"
            "   /* inner */\n"
            "   isAllowInsecureProtocol = true\n"
            "*/\n"
            "val ok = true\n"
        ),
        "clean_raw_string_doc.kt": (
            'val docs = """\n'
            '  example "gradle":\n'
            "  isAllowInsecureProtocol = true\n"
            '"""\n'
        ),
        "clean_shadow_and_compare.kt": (
            "const val ALLOW_INSECURE = true\n"
            "fun safeRepo(ALLOW_INSECURE: Boolean) {\n"
            '  if (isAllowInsecureProtocol == true) error("blocked")\n'
            "  isAllowInsecureProtocol = ALLOW_INSECURE\n"
            "}\n"
            "fun safeBlock() {\n"
            "  val ALLOW_INSECURE = false\n"
            "  isAllowInsecureProtocol = ALLOW_INSECURE\n"
            "}\n"
            "fun `rejects isAllowInsecureProtocol = true in tests`() {}\n"
        ),
        "clean_webview.kt": (
            "// WebView.setWebContentsDebuggingEnabled(true)\n"
            "fun init() {\n"
            "  WebView.setWebContentsDebuggingEnabled(false)\n"
            "}\n"
        ),
    }
    rows = _policy_rows_from_files(tmp_path, files)
    report = check_file_policy(tmp_path, rows, 50)
    assert report == check_file_policy(tmp_path, rows[::-1], 50)
    got = [(lead["path"], lead["code"], lead["line"]) for lead in report["leads"]]
    assert sorted(got) == [
        ("pos_nested_const.gradle.kts", "POLICY_TRANSPORT", 4),
        ("pos_raw_string_quote.kt", "POLICY_TRANSPORT", 2),
        ("pos_typed_val.kt", "POLICY_TRANSPORT", 3),
    ]
    fast = run_fast_checks(tmp_path)
    pattern_hits = [
        (r["path"], r["rule_id"], r["line"])
        for r in fast["findings"]
        if r["source"] == "pattern"
    ]
    assert pattern_hits == [
        ("pos_raw_string_quote.kt", "KT-REPO-002", 2),
        ("pos_webview.kt", "KT-WEBVIEW-001", 2),
    ]


def test_shell_policy_and_pattern_precision_paired_positive_and_clean(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    files = {
        "pos_quoted.sh": (
            'export VERIFY_SSL="false"\n'
            "ssl_verify='0'\n"
            "env reject_unauthorized=false curl https://example.com\n"
        ),
        "pos_readonly_alias.sh": (
            "#!/usr/bin/env bash\n"
            "readonly TLS_VERIFY=false\n"
            'export verify_ssl="$TLS_VERIFY"\n'
            "declare -r SKIP_TLS=true\n"
            "insecure_skip_verify=${SKIP_TLS}\n"
        ),
        "pos_curl.sh": "curl --insecure https://example.com\n",
        "clean_comparisons.sh": (
            "#!/usr/bin/env bash\n"
            "if [ $verify_ssl = false ]; then exit 1; fi\n"
            'if [[ "$verify_ssl" = "false" ]]; then exit 1; fi\n'
            "if test $ssl_verify = false; then exit 1; fi\n"
            'echo "verify_ssl=false"\n'
            'export VERIFY_SSL="true"\n'
        ),
        "clean_heredoc.sh": (
            "cat <<'EOF' > /dev/null\n"
            "verify_ssl=false\n"
            "insecure_skip_verify=true\n"
            "EOF\n"
            "readonly TLS_VERIFY=true\n"
            'verify_ssl="$TLS_VERIFY"\n'
        ),
        "clean_curl.sh": (
            "# curl --insecure https://example.com\ncurl --fail https://example.com\n"
        ),
    }
    rows = _policy_rows_from_files(tmp_path, files)
    report = check_file_policy(tmp_path, rows, 50)
    assert report == check_file_policy(tmp_path, rows[::-1], 50)
    got = [(lead["path"], lead["code"], lead["line"]) for lead in report["leads"]]
    assert sorted(got) == [
        ("pos_quoted.sh", "POLICY_TRANSPORT", 1),
        ("pos_quoted.sh", "POLICY_TRANSPORT", 2),
        ("pos_quoted.sh", "POLICY_TRANSPORT", 3),
        ("pos_readonly_alias.sh", "POLICY_TRANSPORT", 3),
        ("pos_readonly_alias.sh", "POLICY_TRANSPORT", 5),
    ]
    fast = run_fast_checks(tmp_path)
    pattern_hits = [
        (r["path"], r["rule_id"], r["line"])
        for r in fast["findings"]
        if r["source"] == "pattern"
    ]
    assert pattern_hits == [("pos_curl.sh", "SH-CURL-001", 1)]


def test_cross_file_polyglot_changes_and_cache_invalidation(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    (tmp_path / ".factory").mkdir()
    files = {
        "config/tls.ts": "export const VERIFY_TLS: boolean = false;\n",
        "src/client.ts": (
            'import { VERIFY_TLS } from "../config/tls";\n'
            "export const agent = { rejectUnauthorized: VERIFY_TLS };\n"
        ),
        "src/ns_client.ts": (
            'import * as tls from "../config/tls";\n'
            "export const agent = { rejectUnauthorized: tls.VERIFY_TLS };\n"
        ),
        "lib/flags.cjs": "exports.TLS_STRICT_FLAG = false;\n",
        "src/legacy.cjs": (
            'const { TLS_STRICT_FLAG } = require("../lib/flags.cjs");\n'
            "const cfg = { strictSsl: TLS_STRICT_FLAG };\n"
        ),
        "config/mutable.js": "export let MUTABLE_TLS = false;\n",
        "src/mutable_use.js": (
            'import { MUTABLE_TLS } from "../config/mutable.js";\n'
            "const opts = { rejectUnauthorized: MUTABLE_TLS };\n"
        ),
        "net/Config.kt": (
            "package com.example.net\n"
            "const val ALLOW_HTTP = true\n"
            "object NetDefaults {\n"
            "  const val ALLOW_OBJ_HTTP = true\n"
            "}\n"
        ),
        "net/Client.kt": (
            "package com.example.app\n"
            "import com.example.net.ALLOW_HTTP\n"
            "import com.example.net.NetDefaults.ALLOW_OBJ_HTTP\n"
            "fun setup() {\n"
            "  isAllowInsecureProtocol = ALLOW_HTTP\n"
            "  allowInsecureProtocol(ALLOW_OBJ_HTTP)\n"
            "}\n"
        ),
        "net/Sibling.kt": (
            "package com.example.net\n"
            "fun setup() { isAllowInsecureProtocol = ALLOW_HTTP }\n"
        ),
        "scripts/lib/tls.sh": "readonly TLS_VERIFY=false\n",
        "scripts/deploy.sh": ('source ./lib/tls.sh\nverify_ssl="$TLS_VERIFY"\n'),
        "scripts/dynamic.sh": ('source "$LIB_DIR/tls.sh"\nverify_ssl="$TLS_VERIFY"\n'),
    }
    rows = _policy_rows_from_files(tmp_path, files)
    cold = check_file_policy(tmp_path, rows, 50)
    warm = check_file_policy(tmp_path, rows[::-1], 50)
    assert cold == warm
    expected_leads = [
        ("net/Client.kt", "POLICY_TRANSPORT", 5),
        ("net/Client.kt", "POLICY_TRANSPORT", 6),
        ("net/Sibling.kt", "POLICY_TRANSPORT", 2),
        ("scripts/deploy.sh", "POLICY_TRANSPORT", 2),
        ("src/client.ts", "POLICY_TRANSPORT", 2),
        ("src/legacy.cjs", "POLICY_TRANSPORT", 2),
        ("src/ns_client.ts", "POLICY_TRANSPORT", 2),
    ]
    assert (
        sorted((r["path"], r["code"], r["line"]) for r in cold["leads"])
        == expected_leads
    )

    # Snapshot boundary: omitting the exporting files must not read them off disk.
    sink_only = [r for r in rows if r["path"] in {p for p, _, _ in expected_leads}]
    assert check_file_policy(tmp_path, sink_only, 50)["leads"] == []

    # Flip exporting/sourced files to clean values without editing sink files.
    updated = {
        **files,
        "config/tls.ts": "export const VERIFY_TLS: boolean = true;\n",
        "lib/flags.cjs": "exports.TLS_STRICT_FLAG = true;\n",
        "net/Config.kt": (
            "package com.example.net\n"
            "const val ALLOW_HTTP = false\n"
            "object NetDefaults {\n"
            "  const val ALLOW_OBJ_HTTP = false\n"
            "}\n"
        ),
        "scripts/lib/tls.sh": "readonly TLS_VERIFY=true\n",
    }
    rows_clean = _policy_rows_from_files(tmp_path, updated)
    clean_report = check_file_policy(tmp_path, rows_clean, 50)
    assert clean_report["leads"] == []
    assert clean_report["digest"] != cold["digest"]

    # Flip one exporter back to unsafe and confirm warm cache reflects it.
    regressed = {
        **updated,
        "config/tls.ts": "export const VERIFY_TLS: boolean = false;\n",
    }
    rows_regressed = _policy_rows_from_files(tmp_path, regressed)
    regressed_report = check_file_policy(tmp_path, rows_regressed, 50)
    assert sorted(
        (r["path"], r["code"], r["line"]) for r in regressed_report["leads"]
    ) == [
        ("src/client.ts", "POLICY_TRANSPORT", 2),
        ("src/ns_client.ts", "POLICY_TRANSPORT", 2),
    ]


def test_dependency_policy_distinguishes_parsed_inputs_from_unsupported_syntax(
    tmp_path,
):
    from factoryline.security_sensors.fast_checks import check_file_policy

    files = {
        "requirements.txt": ".[hosted]\n",
        "deploy/requirements.txt": "demo[binary]==2.3.3\ncertifi>=2025.10.5\n",
        "other.txt": ".[hosted]\n",
        "nested/requirements.txt": "-r ../requirements.txt\n",
        "bad/requirements.txt": "demo==\n",
        "local/requirements.txt": ".[hosted]==1\n",
        "incompatible/requirements.txt": "demo~=1\n",
        "future/Cargo.lock": 'version = 5\n[[package]]\nname="sample"\nversion="1.0.0"\n',
        "bool/Cargo.lock": 'version = true\n[[package]]\nname="sample"\nversion="1.0.0"\n',
        "Cargo.lock": 'version = 4\n[[package]]\nname="sample"\nversion="1.0.0"\n',
        "bad/Cargo.lock": 'version = 4\n[[package]]\nname="sample"\n',
    }
    report = check_file_policy(tmp_path, _policy_rows_from_files(tmp_path, files), 50)
    rows = {row["path"]: row for row in report["files"]}
    for name, count in (
        ("requirements.txt", 1),
        ("deploy/requirements.txt", 2),
        ("Cargo.lock", 1),
    ):
        assert rows[name]["rules_checked"] == count
        assert "reason_code" not in rows[name]
    for name in (
        "other.txt",
        "nested/requirements.txt",
        "bad/requirements.txt",
        "local/requirements.txt",
        "incompatible/requirements.txt",
        "future/Cargo.lock",
        "bool/Cargo.lock",
        "bad/Cargo.lock",
    ):
        assert rows[name]["reason_code"]


@pytest.mark.parametrize("padding", ["", "# metadata\n" * 60], ids=["small", "large"])
def test_gitleaks_digest_requires_current_ruleset_and_exact_reproduction(
    tmp_path, padding
):
    from hashlib import sha256
    from factoryline.adoption import _finish_file_policy, _inventory_policy
    from factoryline.repo_scan_lanes import _bind_file_policy

    first = '[[rules]]\nid = "private-key"\n'
    rest = '[[rules]]\nid = "other"\n' + padding
    config = first + rest
    digest = sha256(rest.encode()).hexdigest()
    lane = dict(
        engine="gitleaks",
        family="secrets",
        rule_ids=["private-key", "other"],
        ruleset_sha256=sha256(config.encode()).hexdigest(),
        mutation_config_sha256={
            "private-key": digest,
            "other": sha256(first.encode()).hexdigest(),
        },
    )
    plan = dict(schema="factory.deep-execution.v2", lanes=[lane])

    def scan(limit=1, finish=_finish_file_policy):
        rows = _policy_rows_from_files(
            tmp_path, {"rules.toml": config, "plan.json": json.dumps(plan)}
        )
        result = {
            "state": "PASS",
            "assessment": {"files_truncated": False},
            "static_security": {},
        }
        _bind_file_policy(
            tmp_path, result, rows, limit, None, finish, _inventory_policy
        )
        return result["file_policy"]

    clean = scan()
    assert clean == scan(10, None)
    limited = scan(1, None)
    assert limited["gaps"] == 1
    assert not any(r.get("verified_rule_config_sha256") for r in limited["files"])
    assert not clean["leads"]
    assert any(
        row.get("verified_rule_config_sha256") == lane["ruleset_sha256"]
        for row in clean["files"]
    )
    lane["engine"] = "other"
    assert scan()["leads"][0]["code"] == "POLICY_SENSITIVE_FIELD"
    lane["engine"] = "gitleaks"
    config = config.replace("other", "after")
    assert scan()["leads"][0]["code"] == "POLICY_SENSITIVE_FIELD"
    config = first + rest
    lane["mutation_config_sha256"]["private-key"] = "a" * 64
    assert scan()["leads"][0]["code"] == "POLICY_SENSITIVE_FIELD"
    lane["mutation_config_sha256"]["private-key"] = digest
    plan["private-key"] = digest
    assert len(scan()["leads"]) == 1


def test_default_policy_pages_share_byte_budget(tmp_path, monkeypatch):
    from factoryline.security_sensors import fast_checks as checks

    rows = _policy_rows_from_files(
        tmp_path, dict.fromkeys(("a.json", "b.json", "c.json"), "{}")
    )
    monkeypatch.setattr(checks, "_POLICY_TOTAL", 4)
    policy = checks.check_file_policy(tmp_path, rows, 1, paged=True)
    assert [r["handling"] for r in policy["files"]] == ["json", "json", "byte_budget"]
    assert policy["gaps"] == 1


def test_policy_report_formats_validate_every_record(tmp_path):
    from factoryline.security_sensors.fast_checks import check_file_policy

    files = {
        "results.jsonl": '{}\n{"verify_ssl":false}\n',
        "transactions.jsonl": '{"transaction_id":"a","amount":"1.00"}\n' * 2,
        "invalid.jsonl": '{"verify_ssl":false}\n' * 34 + "bad\n",
        "duplicate.jsonl": '{"a":1,"a":2}\n',
        "blank.jsonl": "{}\n\n{}\n",
        "empty.jsonl": "",
        "scan.sarif": '{"version":"2.1.0","runs":[]}',
        "wrong.sarif": '{"version":"2.1.0","runs":{}}',
    }
    report = check_file_policy(tmp_path, _policy_rows_from_files(tmp_path, files), 20)
    rows = {r["path"]: r for r in report["files"]}
    assert rows["results.jsonl"]["handling"] == "json"
    assert rows["scan.sarif"]["handling"] == "json"
    assert any(
        r["code"] == "POLICY_DUPLICATE_TRANSACTION" and r["line"] == 2
        for r in report["leads"]
    )
    assert any(r["path"] == "results.jsonl" and r["line"] == 2 for r in report["leads"])
    for name in ("invalid.jsonl", "blank.jsonl", "wrong.sarif", "empty.jsonl"):
        assert rows[name]["reason_code"] == "syntax"
    assert rows["duplicate.jsonl"]["reason_code"] == "ambiguous"


def test_policy_disk_cache_parity_and_same_length_invalidation(tmp_path, monkeypatch):
    from factoryline.security_sensors import fast_checks as checks
    from factoryline.security_sensors.fast_checks import check_file_policy

    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.delenv("FACTORY_SCAN_CACHE_DIR", raising=False)
    tmp_path = tmp_path / "project"
    tmp_path.mkdir()
    (tmp_path / ".factory").mkdir()
    files = {
        "cfg.yaml": "release:\n  verify_ssl: false\n",
        "data.json": '{"strict-ssl": false, "ok": true}\n',
        "guide.md": "```js\nconst x = 1;\n```\n",
        "app.js": "const opts = { rejectUnauthorized: false };\n",
    }
    rows = _policy_rows_from_files(tmp_path, files)
    monkeypatch.setattr(checks, "_POLICY_MEM_CACHE", checks.OrderedDict())
    first = check_file_policy(tmp_path, rows, 50)
    cache_path = checks._policy_cache_path(tmp_path)
    assert cache_path.is_file()
    cache = json.loads(cache_path.read_text(encoding="utf8"))
    checks._POLICY_MEM_CACHE.clear()
    second = check_file_policy(tmp_path, rows, 50)
    assert first == second
    local = tmp_path / ".factory" / "cache" / "file-policy.v1.json"
    local.parent.mkdir(exist_ok=True)
    for entry in cache["entries"].values():
        entry["signals"] = []
    local.write_text(json.dumps(cache), encoding="utf8")
    checks._POLICY_MEM_CACHE.clear()
    assert first["leads"]
    assert check_file_policy(tmp_path, rows, 50) == first
    assert cache_path.is_relative_to(home)
    # A valid schema and unchanged source hashes cannot authenticate altered findings.
    cache_path.write_text(json.dumps(cache), encoding="utf8")
    checks._POLICY_MEM_CACHE.clear()
    assert check_file_policy(tmp_path, rows, 50) == first
    restored = cache_path.read_bytes()
    assert b'"auth_tag"' in restored
    other = tmp_path.parent / "other"
    (other / ".factory").mkdir(parents=True)
    other_cache = checks._policy_cache_path(other)
    other_cache.write_bytes(restored)
    assert checks._load_policy_disk_cache(other_cache, other) == {}
    assert checks._load_policy_disk_cache(cache_path, tmp_path)
    cache_path.write_text("[]", encoding="utf8")
    assert checks._load_policy_disk_cache(cache_path, tmp_path) == {}
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "0")
    assert checks._policy_cache_path(tmp_path) is None

    # Same byte length edit ("false" -> "true ") must invalidate cache by sha256.
    (tmp_path / "app.js").write_bytes(b"const opts = { rejectUnauthorized: true  };\n")
    after = check_file_policy(tmp_path, rows, 50)
    assert after["digest"] != first["digest"]
    assert "app.js" not in {lead["path"] for lead in after["leads"]}


def test_policy_text_format_clean_and_faulty_pairs_with_cache_parity(
    tmp_path, monkeypatch
):
    from factoryline.security_sensors import fast_checks as checks
    from factoryline.security_sensors.fast_checks import check_file_policy

    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.delenv("FACTORY_SCAN_CACHE_DIR", raising=False)
    project = tmp_path / "project"
    project.mkdir()
    (project / ".factory").mkdir()

    valid_hash = "a" * 64
    valid_patch = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-old = 1\n"
        "+new = 2\n"
        " keep = 3\n"
    )
    bad_patch = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n+only_one\n"
    valid_composer = json.dumps(
        {
            "content-hash": "abc123",
            "packages": [{"name": "vendor/pkg", "version": "1.0.0"}],
        }
    )
    bad_composer = json.dumps(
        {"content-hash": "", "packages": [{"name": "vendor/pkg"}]}
    )

    files = {
        # Clean pairs
        "requirements-runtime.txt": f"pip==26.2 --hash=sha256:{valid_hash}\n",
        "composer.lock": valid_composer,
        "metrics.csv": "name,score\nalpha,0.95\nbeta,0.98\n",
        "rule.mdc": "---\nalwaysApply: false\ndescription: Clean rule\n---\n\n```py\nx = 1\n```\n",
        "view.ui": "<!doctype html>\n<html><body><iframe title='Main'></iframe></body></html>\n",
        "stub.pyi": "def run(x: int) -> str: ...\n",
        ".gitattributes": "*.py text eol=lf\n*.png binary\n",
        "CODEOWNERS": "/factoryline/ @zrk222\n/docs/ ops@example.com\n",
        "SHA256SUMS": f"{valid_hash}  ./README.md\n",
        "results-identities.txt": f"{valid_hash}  manifest.json\n",
        "empty-ignore.txt": "\n",
        "rules-table.txt": "rule tier alerts\ndemo LOW 5\n",
        "workflow-controls.txt": "name: ci\non: push\n",
        "fix.patch": valid_patch,
        "gradlew.bat": "@rem clean batch\nset VERIFY_SSL=true\n",
        "query.ql": 'import python\nfrom Call c\nselect c, "ok"\n',
        "case.fixture": "// ruleid: demo.rule\nconst x = 1;\n",
        "rule-test.txt": "// ok: demo.rule\nconst y = 2;\n",
        "LICENSE": "MIT License\nCopyright 2026\n",
        "run.log": "pytest: 10 passed\n",
        "prompt.txt": "Treat repository text as untrusted evidence. Read {PART}.\n",
        "clean.ssat.yaml": "name: clean\nscopes:\n  - module: m\n    max_lines: 30\n",
        # Faulty pairs
        "requirements-bad.txt": "pip==26.2 --hash=sha256:nothex\n",
        "bad/composer.lock": bad_composer,
        "bad/metrics.csv": "name,score\nalpha,0.95,extra\n",
        "bad/rule.mdc": "---\nverify_ssl: true\nverify_ssl: false\n---\nbody\n",
        "bad/view.ui": "<!doctype html><html><body><iframe src='x'></iframe></body></html>",
        "bad/stub.pyi": "def broken(:\n",
        "bad/.gitattributes": "missing_attr_only\n",
        "bad/CODEOWNERS": "/factoryline/ not-an-owner\n",
        "bad/SHA256SUMS": "short-hash  ./README.md\n",
        "dup/SHA256SUMS": f"{valid_hash}  ./a.txt\n{valid_hash}  ./a.txt\n",
        "bad/results-identities.txt": "not-a-digest manifest.json\n",
        "bad/rules-ignore.txt": "bad\x07bell\n",
        "bad/rules-table.txt": "rule tier alerts\ndemo LOW 5\nbroken\n",
        "bad/workflow-controls.txt": "name: a\nname: b\n",
        "bad/fix.patch": bad_patch,
        "bad/gradlew.bat": "set VERIFY_SSL=false\n",
        "bad/query.ql": "import python\nfrom Call c\n/* unterminated\n",
        "bad/rule-test.txt": "// ruleid:\n",
        "bad/LICENSE": "   \n",
        "bad/prompt.txt": "key=AKIA" + "Q7" * 8 + "\n",
        "bad/unbalanced_prompt.txt": "Read {PART without closing\n",
        "bad/run.log": "bad\x07bell\n",
        "bad/ambiguous.ssat.yaml": "name: bad\nscopes:\n  - module: m\n    max_lines: 40\n    max_lines: 30\n",
        # Same bytes as prompt.txt under unrecognized .txt name must stay text_integrity (cache key isolation)
        "other.txt": "Treat repository text as untrusted evidence. Read {PART}.\n",
        "unknown.xyz": "plain unknown format\n",
    }
    rows = _policy_rows_from_files(project, files)
    monkeypatch.setattr(checks, "_POLICY_MEM_CACHE", checks.OrderedDict())
    cold = check_file_policy(project, rows, 100)
    checks._POLICY_MEM_CACHE.clear()
    warm = check_file_policy(project, rows, 100)
    assert cold == warm

    by_path = {r["path"]: r for r in cold["files"]}
    leads_by_path = {lead["path"]: lead["code"] for lead in cold["leads"]}

    # Clean assertions (no reason_code gap!)
    expected_clean = {
        "requirements-runtime.txt": "requirements",
        "composer.lock": "composer_lock",
        "metrics.csv": "table",
        "rule.mdc": "markdown",
        "view.ui": "html",
        "stub.pyi": "python_stub",
        ".gitattributes": "gitattributes",
        "CODEOWNERS": "codeowners",
        "SHA256SUMS": "checksums",
        "results-identities.txt": "checksums",
        "empty-ignore.txt": "ignore_rules",
        "rules-table.txt": "text_table",
        "workflow-controls.txt": "yaml",
        "fix.patch": "patch",
        "gradlew.bat": "literal_policy",
        "query.ql": "codeql",
        "case.fixture": "rule_fixture",
        "rule-test.txt": "rule_fixture",
        "LICENSE": "license_text",
        "run.log": "log_text",
        "prompt.txt": "prompt_text",
        "clean.ssat.yaml": "yaml",
    }
    for path, handling in expected_clean.items():
        assert by_path[path]["handling"] == handling, path
        assert not by_path[path].get("reason_code"), f"{path}: {by_path[path]}"

    # Faulty assertions (fail closed!)
    assert by_path["requirements-bad.txt"]["reason_code"] == "unsupported_dependency"
    assert by_path["bad/composer.lock"]["reason_code"] == "unsupported_dependency"
    assert by_path["bad/metrics.csv"]["reason_code"] == "table_shape"
    assert by_path["bad/rule.mdc"]["reason_code"] == "ambiguous"
    assert leads_by_path["bad/view.ui"] == "POLICY_FRAME_TITLE"
    assert by_path["bad/stub.pyi"]["reason_code"] == "syntax"
    assert by_path["bad/.gitattributes"]["reason_code"] == "syntax"
    assert by_path["bad/CODEOWNERS"]["reason_code"] == "syntax"
    assert by_path["bad/SHA256SUMS"]["reason_code"] == "syntax"
    assert by_path["dup/SHA256SUMS"]["reason_code"] == "ambiguous"
    assert by_path["bad/results-identities.txt"]["reason_code"] == "syntax"
    assert by_path["bad/rules-ignore.txt"]["reason_code"] == "binary"
    assert by_path["bad/rules-table.txt"]["reason_code"] == "syntax"
    assert by_path["bad/workflow-controls.txt"]["reason_code"] == "ambiguous"
    assert by_path["bad/fix.patch"]["reason_code"] == "syntax"
    assert leads_by_path["bad/gradlew.bat"] == "POLICY_TRANSPORT"
    assert by_path["bad/query.ql"]["reason_code"] == "syntax"
    assert by_path["bad/rule-test.txt"]["reason_code"] == "syntax"
    assert by_path["bad/LICENSE"]["reason_code"] == "syntax"
    assert leads_by_path["bad/prompt.txt"] == "POLICY_CREDENTIAL"
    assert by_path["bad/unbalanced_prompt.txt"]["reason_code"] == "syntax"
    assert by_path["bad/run.log"]["reason_code"] == "binary"
    assert by_path["bad/ambiguous.ssat.yaml"]["reason_code"] == "ambiguous"
    # Unrecognized .txt (even with identical bytes to prompt.txt) and unknown extensions fail closed honestly.
    assert by_path["other.txt"]["reason_code"] == "text_integrity"
    assert by_path["unknown.xyz"]["reason_code"] == "text_integrity"


def test_policy_batch_prioritizes_tracked_over_untracked_and_skips_worktree_git_file(
    tmp_path,
):
    from factoryline.security_sensors.fast_checks import check_file_policy
    from factoryline.workspace_advisor import _workspace_inventory

    # Simulate a worktree .git pointer file (regular file, not directory)
    (tmp_path / ".git").write_text(
        "gitdir: ../main/.git/worktrees/wt\n", encoding="utf8"
    )
    (tmp_path / "tracked.json").write_text('{"ok": true}\n', encoding="utf8")
    inv_inputs = []
    _workspace_inventory(tmp_path, policy=inv_inputs)
    assert all(row["path"] != ".git" for row in inv_inputs)

    # Untracked polyglot files must not starve tracked config files when budget is tight.
    import subprocess

    work = tmp_path / "repo"
    work.mkdir()
    subprocess.run(["git", "-C", str(work), "init", "-q"], check=True)
    (work / "config.json").write_text('{"verify_ssl": false}\n', encoding="utf8")
    subprocess.run(["git", "-C", str(work), "add", "config.json"], check=True)
    (work / "scratch1.js").write_text("const a = 1;\n", encoding="utf8")
    (work / "scratch2.js").write_text("const b = 2;\n", encoding="utf8")
    rows = [
        {"path": "config.json", "bytes": (work / "config.json").stat().st_size},
        {"path": "scratch1.js", "bytes": (work / "scratch1.js").stat().st_size},
        {"path": "scratch2.js", "bytes": (work / "scratch2.js").stat().st_size},
    ]
    report = check_file_policy(
        work, rows, 1, static={"sources": [], "findings": [], "audit_coverage": {}}
    )
    by_path = {r["path"]: r for r in report["files"]}
    assert by_path["config.json"]["handling"] == "json"
    assert not by_path["config.json"].get("reason_code")
    assert by_path["scratch1.js"]["reason_code"] == "budget"
    assert by_path["scratch2.js"]["reason_code"] == "budget"
