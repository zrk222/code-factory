"""Rule behaviour: known false positives stay silent, known detections fire."""

from contextlib import contextmanager
import inspect
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest

from factoryline.review_audits import security_scan
from factoryline.security_effect_audit import source_replaces_builtin
from factoryline import review_audits as audit
from factoryline.security_sensors.core import (
    EXT_LANG,
    RULES,
    _scan_text,
    compile_patterns,
    iter_source_files,
    scan_file,
    scan_tree,
    to_sarif,
)
from factoryline.security_sensors.selftest import run_selftest

CASES = [
    # (file name, source, expected rule ids)
    ("a.rb", 'puts "hi #{name}"\n', []),
    ("a.rb", "raw = 1\n", []),
    ("a.rb", 'File.open("a.txt")\n', []),
    ("a.rb", 'YAML.load_file("c.yml")\n', []),
    ("a.rb", 'open("| #{cmd}")\n', ["RB-OPEN-001"]),
    ("a.rb", 'open("#{path}")\n', ["RB-OPEN-001"]),
    ("a.rb", "x = YAML.load(params[:b])\n", ["RB-YAML-002"]),
    ("a.rb", "render raw params[:body]\n", ["RB-ERB-004"]),
    ("a.rb", "x.html_safe\n", ["RB-ERB-004"]),
    ("a.php", '$q = "SELECT * FROM t WHERE a=" . intval($_POST["a"]);\n', []),
    ("a.php", '$q = "SELECT * FROM t WHERE a=" . (int)$_GET["a"];\n', []),
    ("a.php", '$q = "SELECT * FROM t WHERE a=" . $_GET["a"];\n', ["PHP-SQLI-002"]),
    ("a.php", "eval($_POST['x']);\n", ["PHP-EVAL-001"]),
    ("a.go", "var s = &http.Server{ReadHeaderTimeout: 5}\n", []),
    ("a.go", 'var s = &http.Server{Addr: ":80"}\n', ["GO-TIMEOUT-002"]),
]


@pytest.mark.parametrize(
    "lang, sample, levels",
    [
        ("php", "// include $_GET['x']", ["warning"]),
        ("php", "'system($_GET[\"x\"])'; system($_GET['x']);", ["error"]),
        ("php", "$s = 'system($_GET[\"x\"])';", ["warning"]),
        ("php", "system('ls ' . $_GET['dir']);", ["error"]),
        ("php", "$q = 'SELECT id FROM t WHERE id=' . $_GET['x'];", ["error"]),
        ("php", "// ?> <?php include $_GET['x'];", ["error"]),
        ("php", "<!-- // --> <?php include $_GET['x'];", ["error"]),
        ("php", "<?php /* sample */ include $_GET['x'];", ["error"]),
        ("php", "$s = 'system($_GET[1])'; system($_GET[2]);", ["error"]),
        ("ts_js", 'const re = /[`]/; q = "SELECT id=" + x;', ["error"]),
        ("ts_js", 'const re = /z/; const s = `q = "SELECT id=" + x`;', ["warning"]),
        ("ts_js", 'const s = `\nq = "SELECT id=" + x\n`;', ["warning"]),
        ("ts_js", 'const s = `q = "SELECT id=" + x`; q = "SELECT id=" + x;', ["error"]),
        ("ts_js", "let q = `SELECT id=${x}`;", ["error"]),
        ("ts_js", 'const s = `${run("SELECT id=" + x)}`;', ["error"]),
        ("ts_js", 'const s = tag`q = "SELECT id=" + x`;', ["error"]),
        ("ts_js", 'const s = `q = "SELECT id=" + x', ["error"]),
    ],
)
def test_literal_pattern_context_preserves_executable_hits(lang, sample, levels):
    from factoryline.security_sensors.core import _scan_text

    class Prefilter:
        def matching_lines(self, lines):
            return list(range(len(lines)))

    hits = _scan_text(sample, lang, "source")
    assert [hit.level for hit in hits] == levels
    indices = [hit.line - 1 for hit in hits]
    assert _scan_text(sample, lang, "source", native=Prefilter()) == hits
    assert _scan_text(sample, lang, "source", cached=indices) == hits


@pytest.mark.parametrize("parent", ["ordinary", "build", ".factory"])
def test_compiled_rules_and_sarif_keep_source_locations(tmp_path, parent):
    root = tmp_path / parent / "workspace"
    (root / "build").mkdir(parents=True)
    (root / "build" / "generated.go").write_text("package main\n", encoding="utf-8")
    compile_patterns()
    assert all(
        rule["_re"].pattern == rule["pattern"]
        for rules in RULES.values()
        for rule in rules
    )
    source = root / "server.go"
    source.write_text('var s = &http.Server{Addr: ":80"}\n', encoding="utf-8")
    (root / "notes.txt").write_text("example", encoding="utf-8")
    assert list(iter_source_files(root)) == [source]
    sarif = to_sarif(scan_tree(root))
    [finding] = sarif["runs"][0]["results"]
    assert finding["ruleId"] == "GO-TIMEOUT-002"
    assert finding["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "server.go"},
        "region": {"startLine": 1},
    }


@pytest.mark.parametrize("name,src,expected", CASES)
def test_rule_cases(tmp_path, name, src, expected):
    f = tmp_path / name
    f.write_text(src, encoding="utf-8")
    lang = EXT_LANG[f.suffix.lower()]
    assert sorted(x.rule_id for x in scan_file(f, lang, root=tmp_path)) == sorted(
        expected
    )


@pytest.mark.parametrize(
    "name,unsafe,safe,rule_id",
    [
        (
            "app.py",
            "subprocess.run(command, shell=True)",
            'subprocess.run(["git", "status"])',
            "PY-CMD-003",
        ),
        (
            "app.py",
            "subprocess.Popen(\n    args=command, shell=True\n)",
            "subprocess.Popen(argv, cwd=root, env=env)",
            "PY-CMD-003",
        ),
        (
            "app.py",
            "os.system(command)",
            "subprocess.run(ancestor, cwd=root, capture_output=True, timeout=10)",
            "PY-CMD-003",
        ),
        (
            "app.py",
            "subprocess.call(f'build {target}', shell=True)",
            "subprocess.call(argv, cwd=root, shell=False)",
            "PY-CMD-003",
        ),
        (
            "app.js",
            "child_process.exec(req.query.command);",
            'child_process.execFile("git", ["status"]);',
            "TSJS-SHELL-003",
        ),
        (
            "app.ts",
            'execSync("tool " + request.body.argument);',
            'execSync("tool --version");',
            "TSJS-SHELL-003",
        ),
        (
            "app.kt",
            "Runtime.getRuntime().exec(command)",
            'Runtime.getRuntime().exec("fixed-command")',
            "KT-CMD-003",
        ),
        (
            "app.rs",
            'Command::new("sh").arg("-c").arg(command)',
            'Command::new("sh").arg("-c").arg("echo fixed")',
            "RS-CMD-003",
        ),
        (
            "app.java",
            "Runtime.getRuntime().exec(command);",
            'Runtime.getRuntime().exec("fixed-command");',
            "JAVA-CMD-001",
        ),
        (
            "app.swift",
            'Process.launchedProcess(launchPath: "/bin/sh", arguments: ["-c", command])',
            'Process.launchedProcess(launchPath: "/usr/bin/git", arguments: ["status"])',
            "SW-CMD-001",
        ),
        (
            "app.go",
            'exec.Command("sh", "-c", command)',
            'exec.Command("sh", "-c", "echo fixed")',
            "GO-EXEC-005",
        ),
        (
            "app.cs",
            "Process.Start(command);",
            'Process.Start("git", "status");',
            "CS-CMD-001",
        ),
        (
            "app.php",
            "system($_GET['cmd']);",
            "system('tool ' . escapeshellarg($_GET['arg']));",
            "PHP-CMD-005",
        ),
        ("app.rb", "system(command)", 'system("git", "status")', "RB-CMD-006"),
        ("app.sh", 'eval "$cmd"', "printf '%s' \"$cmd\"", "SH-CMD-003"),
        (
            "app.ps1",
            "Invoke-Expression $script",
            "Start-Process git -ArgumentList status",
            "PS-CMD-002",
        ),
        ("app.c", "system(command);", 'system("echo fixed");', "CC-CMD-001"),
        (
            "app.cpp",
            'popen(command, "r");',
            'popen("fixed-command", "r");',
            "CC-CMD-001",
        ),
    ],
)
def test_command_injection_patterns_have_safe_controls(
    tmp_path, name, unsafe, safe, rule_id
):
    path = tmp_path / name
    path.write_text(f"{safe}\n{unsafe}\n", encoding="utf-8")
    lang = EXT_LANG[path.suffix.lower()]
    hits = [(item.rule_id, item.line) for item in scan_file(path, lang, root=tmp_path)]
    assert hits == [(rule_id, 2)]


@pytest.mark.parametrize(
    "name,unsafe,safe,rule_id",
    [
        (
            "app.py",
            "requests.get(url, verify=False)",
            "requests.get(url, verify=True)",
            "PY-TLS-004",
        ),
        (
            "app.js",
            "const agent = { rejectUnauthorized: false };",
            "const agent = { rejectUnauthorized: true };",
            "TSJS-TLS-008",
        ),
        (
            "app.ts",
            "const agent = { rejectUnauthorized: 0 };",
            "const agent = { rejectUnauthorized: 1 };",
            "TSJS-TLS-008",
        ),
        (
            "app.kt",
            "val verifier = HostnameVerifier { _, _ -> true }",
            "val verifier = HostnameVerifier { _, _ -> false }",
            "KT-TLS-004",
        ),
        (
            "app.rs",
            ".danger_accept_invalid_certs(true)",
            ".danger_accept_invalid_certs(false)",
            "RS-CERT-001",
        ),
        (
            "app.java",
            "client.setHostnameVerifier((host, session) -> true);",
            "client.setHostnameVerifier((host, session) -> false);",
            "JAVA-TLS-002",
        ),
        (
            "app.swift",
            "let evaluator = DisabledTrustEvaluator()",
            "let evaluator = DefaultTrustEvaluator()",
            "SW-TLS-002",
        ),
        (
            "app.swift",
            "let settings = [kCFStreamSSLValidatesCertificateChain: false]",
            "let settings = [kCFStreamSSLValidatesCertificateChain: true]",
            "SW-TLS-002",
        ),
        (
            "app.go",
            "TLSClientConfig{InsecureSkipVerify: true}",
            "TLSClientConfig{InsecureSkipVerify: false}",
            "GO-TLS-006",
        ),
        (
            "app.cs",
            "handler.ServerCertificateCustomValidationCallback = (req, cert, chain, errors) => true;",
            "handler.ServerCertificateCustomValidationCallback = (req, cert, chain, errors) => false;",
            "CS-TLS-002",
        ),
        (
            "app.php",
            "$opts = [CURLOPT_SSL_VERIFYPEER => false];",
            "$opts = [CURLOPT_SSL_VERIFYPEER => true];",
            "PHP-TLS-009",
        ),
        (
            "app.rb",
            "http.verify_mode = OpenSSL::SSL::VERIFY_NONE",
            "http.verify_mode = OpenSSL::SSL::VERIFY_PEER",
            "RB-TLS-005",
        ),
        (
            "app.sh",
            "curl -k https://example.test",
            "curl --cacert ca.pem https://example.test",
            "SH-CURL-001",
        ),
        (
            "app.ps1",
            "Invoke-RestMethod -Uri $url -SkipCertificateCheck",
            "Invoke-RestMethod -Uri $url",
            "PS-CERT-001",
        ),
        (
            "app.c",
            "curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);",
            "curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);",
            "CC-TLS-002",
        ),
        (
            "app.cpp",
            "curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);",
            "curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);",
            "CC-TLS-002",
        ),
    ],
)
def test_disabled_tls_patterns_have_safe_controls(
    tmp_path, name, unsafe, safe, rule_id
):
    path = tmp_path / name
    path.write_text(f"{safe}\n{unsafe}\n", encoding="utf-8")
    lang = EXT_LANG[path.suffix.lower()]
    hits = [(item.rule_id, item.line) for item in scan_file(path, lang, root=tmp_path)]
    assert hits == [(rule_id, 2)]


@pytest.mark.parametrize(
    "source,expected",
    [
        ('return redirect(request.args.get("next"))', "PY-OPEN-REDIRECT-001"),
        (
            'return RedirectResponse(request.query_params["next"])',
            "PY-OPEN-REDIRECT-001",
        ),
        ('return redirect("/dashboard")', None),
        (
            "return redirect(allowlisted_next_url)",
            None,
        ),
        ('# return redirect(request.args.get("next"))', None),
        ('example = "return redirect(request.args.get(\\"next\\"))"', None),
        ('return mark_safe(request.GET.get("body"))', "PY-XSS-002"),
        ('return Markup(request.form["body"])', "PY-XSS-002"),
        ('return mark_safe(escape(request.GET.get("body")))', None),
        ('return Markup("<p>fixed</p>")', None),
        ('# return mark_safe(request.GET.get("body"))', None),
        ('example = "return mark_safe(request.GET.get(\\"body\\"))"', None),
    ],
)
def test_python_redirect_and_html_escape_rules(source, expected):
    findings = _scan_text(source, "python", "view.py")
    assert [item.rule_id for item in findings] == ([expected] if expected else [])


@pytest.mark.parametrize(
    "lang,source",
    [
        ("ruby", "# system(command)"),
        ("ruby", 'example = "system(command)"'),
        ("python", "# subprocess.run(command, shell=True)"),
        ("python", 'example = "requests.get(url, verify=False)"'),
        ("go", '// exec.Command("sh", "-c", command)'),
        ("java", "// Runtime.getRuntime().exec(command)"),
        ("swift", "// let evaluator = DisabledTrustEvaluator()"),
        ("ts_js", "// child_process.exec(request.query.command)"),
    ],
)
def test_command_and_tls_patterns_ignore_comments_and_examples(lang, source):
    assert _scan_text(source, lang, "sample") == []


@pytest.mark.parametrize(
    "source,expected",
    [
        (
            r'const probe = /^([a-z]+)\s*:\s*(["\x27])\2$/;\nprobe.exec(line.slice(1))',
            [],
        ),
        (
            "const probe = /abc/g;\nfunction check(line) { return probe.exec(line); }",
            [],
        ),
        ("let probe = /abc/;\nprobe = service;\nprobe.exec(input)", [3]),
        ("const probe = /abc/;\nfunction run(probe) { probe.exec(input); }", [2]),
        ("const probe = /abc/;\nprobe.exec = exec;\nprobe.exec(input)", [3]),
        ("/*\nconst probe = /abc/;\n*/\nprobe.exec(input)", [4]),
        ("const probe = /abc/;\nprobe.exec(input); child_process.exec(cmd)", [2]),
        ("const probe = /abc/;\nservice.probe.exec(cmd)", [2]),
        ("const probe = /abc/;\nservice.\nprobe.exec(cmd)", [3]),
        ("{\nconst probe = /abc/;\n}\nprobe.exec(cmd)", [4]),
        ("const probe = /abc/\n&& service;\nprobe.exec(cmd)", [3]),
        ("const probe = /abc/;\nprobe.execSync(cmd)", [2]),
        ("const probe = /abc/;\nprobe.exec(input); spawn(tool, {shell: true})", [2]),
        ("const probe = /abc/;\nprobe.exec(input); probe.exec(other)", [2]),
        ("const probe = /abc/;\nfunction run(\\u0070robe) { probe.exec(input); }", [2]),
    ],
)
def test_js_regex_command_receiver_boundaries(tmp_path, source, expected):
    path = tmp_path / "service.mjs"
    path.write_text(source.replace(r"\n", "\n"), encoding="utf8")
    cache = tmp_path / "offsets.json"
    cold = scan_tree(tmp_path, engine="python", cache_path=cache)
    assert [
        row["line"] for row in cold["findings"] if row["rule_id"] == "TSJS-SHELL-003"
    ] == expected
    assert scan_tree(tmp_path, engine="python", cache_path=cache) == dict(
        cold, cache_hits=1
    )


def test_text_scan_distinguishes_cold_clean_and_positive_cache(monkeypatch):
    from factoryline.security_sensors import core

    source = "raw = 1\nYAML.load(params[:b])\n"
    cold = _scan_text(source, "ruby", "sample.rb")
    assert [(row.rule_id, row.line) for row in cold] == [("RB-YAML-002", 2)]
    assert _scan_text(source, "ruby", "sample.rb", cached=[1]) == cold
    assert _scan_text(source, "ruby", "sample.rb", cached=[2]) == cold

    def forbidden(*args):
        pytest.fail("a cached clean file reran the pattern matcher")

    monkeypatch.setattr(core, "_line_hits", forbidden)
    assert _scan_text("raw = 1\n", "ruby", "sample.rb", cached=[]) == []


def test_disabled_pattern_cache_releases_parsed_modules(tmp_path, monkeypatch):
    import ast
    import gc
    import weakref

    from factoryline.security_sensors import fast_checks

    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "0")
    (tmp_path / ".factory").mkdir()
    sources = []
    for i in range(4):
        path = tmp_path / f"route{i}.py"
        path.write_text(f"subprocess.run(cmd{i}, shell=True)\n", encoding="utf-8")
        sources.append(path)

    original = ast.parse
    parsed = []

    def capture(text, *args, **kwargs):
        tree = original(text, *args, **kwargs)
        if isinstance(text, str) and text.startswith("subprocess.run(cmd"):
            parsed.append(weakref.ref(tree))
        return tree

    monkeypatch.setattr(ast, "parse", capture)
    for _ in range(2):
        parsed.clear()
        cache = fast_checks._sensor_cache_path(tmp_path)
        assert cache is None
        report = scan_tree(tmp_path, files=sources, cache_path=cache)
        assert report["cache_hits"] == 0 and report["files_scanned"] == 4
        assert len(parsed) >= 4
        gc.collect()
        assert all(ref() is None for ref in parsed)
    assert not (tmp_path / ".factory" / "cache").exists()


def test_php_eval_reports_alias_at_sink(tmp_path):
    f = tmp_path / "t.php"
    f.write_text("$s = $_GET['x'];\neval($s);\n", encoding="utf-8")
    assert [(x.rule_id, x.line) for x in scan_file(f, "php", root=tmp_path)] == [
        ("PHP-EVAL-001", 2)
    ]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("$s = $_GET['x']; eval($s) ?>", [1]),
        ("\n#\n$s = $_GET['x'];\neval($s);", [4]),
        ("$s = $_GET['x']; // ?>\neval($s);", []),
        ("$_GET = 'return 1;'; $s = $_GET; eval($s);", []),
        (
            "function resetInput() { $_GET = 'local'; }\nfunction h() { $s = $_GET['x']; eval($s); }",
            [2],
        ),
        ("function first() { $s = $_GET['x']; }\nfunction other() { eval($s); }", []),
        ("$_GET = 'local'; ; $s = $_GET; eval($s);", []),
        ("$s = $_POST['x'];\nreturn\n eval(\n$s\n);", [3]),
        ("if ($flag) { $s = $_REQUEST['x']; } else { $s = 'ok'; eval($s); }", []),
        ("$s = $_COOKIE['x']; eval($s); eval($_POST['y']);", [1]),
        ("$s = $_GET['x'];\n// eval($s);\n$copy = 'eval($s);';", []),
        ("$s = $_GET['x'];\neval($s); ?>\neval($s);", [2]),
    ],
)
def test_php_eval_flow_boundaries(source, expected):
    assert [
        x.line
        for x in _scan_text("<?php " + source, "php", "request.php")
        if x.rule_id == "PHP-EVAL-001"
    ] == expected


@pytest.mark.parametrize(
    "suffix,unsafe,safe,rule_id",
    [
        (
            "kt",
            "WebView.setWebContentsDebuggingEnabled(true)",
            "WebView.setWebContentsDebuggingEnabled(false)",
            "KT-WEBVIEW-001",
        ),
        (
            "kts",
            "isAllowInsecureProtocol = true",
            "isAllowInsecureProtocol = false",
            "KT-REPO-002",
        ),
        (
            "rs",
            ".danger_accept_invalid_certs(true)",
            ".danger_accept_invalid_certs(false)",
            "RS-CERT-001",
        ),
        (
            "rs",
            ".danger_accept_invalid_hostnames(true)",
            ".danger_accept_invalid_hostnames(false)",
            "RS-HOST-002",
        ),
        ("sh", "curl -fsSk $URL", "curl -fsS $URL", "SH-CURL-001"),
        (
            "bash",
            "sudo curl --insecure $URL",
            "curl --cacert ca.pem $URL",
            "SH-CURL-001",
        ),
        ("zsh", "wget -q --no-check-certificate $URL", "wget -q $URL", "SH-WGET-002"),
        (
            "ps1",
            "Invoke-RestMethod -Uri $url -SkipCertificateCheck",
            "Invoke-RestMethod -Uri $url",
            "PS-CERT-001",
        ),
        (
            "PSM1",
            "IWR -skipcertificatecheck:$true $url",
            "iwr -SkipCertificateCheck:$false $url",
            "PS-CERT-001",
        ),
    ],
)
def test_configuration_patterns_bind_only_explicit_unsafe_values(
    tmp_path, suffix, unsafe, safe, rule_id
):
    src = tmp_path / f"source.{suffix}"
    src.write_text(f"{safe}\n# {unsafe}\n// {unsafe}\n{unsafe}\n", encoding="utf-8-sig")
    cache = tmp_path / "cache.json"
    report = scan_tree(tmp_path, cache_path=cache)
    assert report["files_scanned"] == 1 and not report["omitted"]
    assert report["observer"]["state"] == "OK"
    [finding] = report["findings"]
    assert (finding["rule_id"], finding["uri"], finding["line"]) == (
        rule_id,
        src.name,
        4,
    )
    [row] = to_sarif(report)["runs"][0]["results"]
    assert row["ruleId"] == rule_id
    # A positive on one file must survive a lost input, without crediting full coverage.
    (tmp_path / f"lost.{suffix}").write_bytes(b"\xff")
    partial = scan_tree(tmp_path, cache_path=cache)
    assert partial["cache_hits"] == 1
    assert partial["observer"]["state"] == "INCOMPLETE"
    assert partial["observer"]["omitted_count"] == 1
    assert partial["findings"] == [finding]


@pytest.mark.parametrize(
    "extension,body,rule,line",
    [
        (
            "kt",
            'val hint = """\nWebView.setWebContentsDebuggingEnabled(true)\n"""\nWebView\n .setWebContentsDebuggingEnabled(\n true,\n )',
            "KT-WEBVIEW-001",
            4,
        ),
        (
            "kts",
            'println("isAllowInsecureProtocol=true")\nisAllowInsecureProtocol = // opt in\n true',
            "KT-REPO-002",
            2,
        ),
        (
            "rs",
            'let s = r#".danger_accept_invalid_certs(true)"#;\nbuilder\n .danger_accept_invalid_certs(\n /* explicit */ true,\n )',
            "RS-CERT-001",
            3,
        ),
        (
            "rs",
            "/* .danger_accept_invalid_hostnames(true) */\nclient.danger_accept_invalid_hostnames(\n true\n)",
            "RS-HOST-002",
            2,
        ),
        (
            "sh",
            'echo "curl -k"\nresult=$(curl \\\n -sfk \\\n "$uri")',
            "SH-CURL-001",
            2,
        ),
        (
            "sh",
            'if ! wget \\\n -q \\\n --no-check-certificate "$uri"; then\n exit 1\nfi',
            "SH-WGET-002",
            1,
        ),
        (
            "ps1",
            "<#\niwr -SkipCertificateCheck\n#>\n$x = Invoke-WebRequest `\n -Uri $uri `\n -SkipCertificateCheck:$true",
            "PS-CERT-001",
            4,
        ),
        (
            "ps1",
            "$options = @{\n SkipCertificateCheck = $true\n}\nirm @Options",
            "PS-CERT-001",
            4,
        ),
        (
            "ps1",
            "[Net.ServicePointManager]::ServerCertificateValidationCallback = {\n return $true\n}",
            "PS-CERT-001",
            1,
        ),
    ],
)
def test_config_context_keeps_anchor_on_cold_and_warm_scans(
    tmp_path, extension, body, rule, line
):
    import importlib.util

    path = tmp_path / f"case.{extension}"
    path.write_text(body, encoding="utf8")
    expected = scan_tree(tmp_path, engine="python")
    [finding] = expected["findings"]
    assert (finding["rule_id"], finding["line"]) == (rule, line)
    assert finding["snippet"] == body.splitlines()[line - 1].strip()
    if importlib.util.find_spec("factoryline.security_sensors.sensors_rs") is not None:
        assert scan_tree(tmp_path, engine="rust")["observer"] == expected["observer"]
    cache = tmp_path / "offsets.json"
    assert scan_tree(tmp_path, cache_path=cache) == expected
    warm = scan_tree(tmp_path, cache_path=cache)
    assert warm["cache_hits"] == 1 and warm["observer"] == expected["observer"]


class _CandidateLines:
    """Exercise real prefilters without requiring the optional Rust extension."""

    def __init__(self, patterns):
        self.patterns = tuple(re.compile(pattern) for pattern in patterns)

    def matching_lines(self, lines):
        return [
            index
            for index, line in enumerate(lines)
            if not line.isascii()
            or any(pattern.search(line) for pattern in self.patterns)
        ]


@pytest.mark.parametrize(
    "suffix,body,rule,line",
    [
        ("go", 'exec.Command("sh", "-c", "echo " + input)', "GO-EXEC-005", 1),
        ("go", 'exec.Command("sh","-c","ping "+x)', "GO-EXEC-005", 1),
        ("java", "Runtime.getRuntime().exec(new String(cmd));", "JAVA-CMD-001", 1),
        (
            "go",
            'exec.CommandContext(context.WithValue(ctx, key, value), "sh", "-c", cmd)',
            "GO-EXEC-005",
            1,
        ),
        (
            "swift",
            'proc.launchPath = "/bin/bash"\nproc.currentDirectoryURL = dir\nproc.arguments = ["-c", input]',
            "SW-CMD-001",
            3,
        ),
        (
            "java",
            "client.setHostnameVerifier((host, session) -> { return true; });",
            "JAVA-TLS-002",
            1,
        ),
        (
            "java",
            'Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", "echo " + user});',
            "JAVA-CMD-001",
            1,
        ),
        (
            "kt",
            'ProcessBuilder(listOf("sh","-c",request.queryParameters["name"]))',
            "KT-CMD-003",
            1,
        ),
        (
            "go",
            'exec.Command("sh", "-c", fmt.Sprintf("ping %s", host))',
            "GO-EXEC-005",
            1,
        ),
        (
            "go",
            "func run(w http.ResponseWriter, r *http.Request) {\n"
            '    exec.Command("sh", "-c", "ping " + r.URL.Query().Get("host"))\n}',
            "GO-EXEC-005",
            2,
        ),
        ("go", 'exec.Command(\n "sh", "-c", cmd)', "GO-EXEC-005", 1),
        (
            "go",
            'exec.CommandContext(ctx,\n "/bin/sh", "-c", command)',
            "GO-EXEC-005",
            1,
        ),
        ("go", 'exec.Command("/bin/sh", "-c", command)', "GO-EXEC-005", 1),
        (
            "go",
            'example := `exec.Command("sh", "-c", command)`\n'
            '// exec.Command("sh", "-c", command)\n'
            '/* exec.Command("sh", "-c", command) */\n'
            'exec.Command("sh", "-c", "echo fixed")\n'
            'exec.Command("sh", "-c", command)',
            "GO-EXEC-005",
            5,
        ),
        (
            "java",
            'Runtime.getRuntime().exec("fixed"); Runtime.getRuntime().exec(cmd);',
            "JAVA-CMD-001",
            1,
        ),
        (
            "java",
            'Runtime.getRuntime().exec(request.getParameter("cmd"));',
            "JAVA-CMD-001",
            1,
        ),
        (
            "kt",
            'Runtime.getRuntime().exec(request.getParameter("cmd"))',
            "KT-CMD-003",
            1,
        ),
        (
            "kt",
            "client.hostnameVerifier = { _, _ -> false }\n"
            "client.hostnameVerifier = { _, _ -> true }",
            "KT-TLS-004",
            2,
        ),
        (
            "kt",
            'Runtime.getRuntime().exec("fixed"); Runtime.getRuntime().exec(cmd)',
            "KT-CMD-003",
            1,
        ),
        (
            "java",
            'new ProcessBuilder("sh", "-c", "echo fixed");\n'
            'new ProcessBuilder("sh", "-c", cmd);',
            "JAVA-CMD-001",
            2,
        ),
        (
            "kt",
            'ProcessBuilder("sh", "-c", "echo fixed")\nProcessBuilder("sh", "-c", cmd)',
            "KT-CMD-003",
            2,
        ),
        (
            "kt",
            'Runtime.getRuntime().exec("echo fixed")\nRuntime.getRuntime().exec("echo $cmd")',
            "KT-CMD-003",
            2,
        ),
        (
            "kt",
            'ProcessBuilder("sh", "-c", "echo ${cmd}")',
            "KT-CMD-003",
            1,
        ),
        (
            "rs",
            'Command::new("sh").args(["-c", "echo fixed"]);\n'
            'Command::new("sh").args(["-c", &cmd]);',
            "RS-CMD-003",
            2,
        ),
        (
            "rs",
            'Command::new("sh").arg("-c").arg("echo fixed");\n'
            'Command::new("sh").arg("-c").arg(&format!("echo {}", input));',
            "RS-CMD-003",
            2,
        ),
        (
            "swift",
            'process.executableURL = URL(fileURLWithPath: "/bin/sh")\n'
            'process.arguments = ["-c", command]',
            "SW-CMD-001",
            2,
        ),
        (
            "swift",
            r'Process.launchedProcess(launchPath: "/bin/sh", arguments: ["-c", "echo \(input)"])',
            "SW-CMD-001",
            1,
        ),
        (
            "swift",
            "config.certificateVerification = .fullVerification\n"
            "config.certificateVerification = .none",
            "SW-TLS-002",
            2,
        ),
        (
            "swift",
            "let safe = [kCFStreamSSLValidatesCertificateChain: true]\n"
            "let unsafe = [kCFStreamSSLValidatesCertificateChain: false]",
            "SW-TLS-002",
            2,
        ),
    ],
)
def test_command_and_tls_candidate_parity(tmp_path, suffix, body, rule, line):
    import importlib.util

    path = tmp_path / f"case.{suffix}"
    path.write_text(body, encoding="utf8")
    cache = tmp_path / "offsets.json"
    cold = scan_tree(tmp_path, engine="python", cache_path=cache)
    assert [(f["rule_id"], f["line"]) for f in cold["findings"]] == [(rule, line)]
    assert scan_tree(tmp_path, engine="python", cache_path=cache) == dict(
        cold, cache_hits=1
    )
    lang = EXT_LANG[path.suffix]
    candidates = _CandidateLines(r.get("prefilter", r["pattern"]) for r in RULES[lang])
    assert _scan_text(body, lang, path.name, native=candidates) == scan_file(
        path, lang, root=tmp_path
    )
    if importlib.util.find_spec("factoryline.security_sensors.sensors_rs") is not None:
        native = scan_tree(tmp_path, engine="rust", cache_path=cache)
        assert native == dict(cold, engine="sensors-rs")
        assert scan_tree(tmp_path, engine="rust", cache_path=cache) == dict(
            native, cache_hits=1
        )


@pytest.mark.parametrize(
    "lang,body",
    [
        ("go", 'example := `\nexec.Command("sh", "-c", cmd)\n`'),
        ("go", 'exec.CommandContext(ctx, "/bin/sh", "-c", "echo fixed")'),
        ("java", 'new ProcessBuilder("git", "status", path);'),
        ("java", 'Runtime.getRuntime().exec(new String("fixed"));'),
        ("java", "client.setHostnameVerifier((host, session) -> true && valid);"),
        ("java", 'Runtime.getRuntime().exec(new String[]{"git", "status", path});'),
        ("swift", 'proc.launchPath = "/bin/bash"\nother.arguments = ["-c", input]'),
        ("go", 'exec.Command("sh", "-c", "echo " + "fixed")'),
        ("kotlin", r'Runtime.getRuntime().exec("echo \$cmd")'),
        ("rust", 'Command::new("sh").args(["-c", "echo fixed"]);'),
        ("rust", 'Command::new("git").args(&["status", &path]);'),
        ("rust", 'Command::new("tool").args(&["-c", &cmd]);'),
        (
            "swift",
            'process.executableURL = URL(fileURLWithPath: "/bin/sh")\n'
            'process.arguments = ["-c", "echo fixed"]',
        ),
    ],
)
def test_command_controls_stay_silent(lang, body):
    assert _scan_text(body, lang, "sample") == []


@pytest.mark.parametrize(
    "suffix,body",
    [
        ("kt", 'val notice = "WebView.setWebContentsDebuggingEnabled(true)"'),
        ("rs", 'let msg = ".danger_accept_invalid_hostnames(true)";'),
        ("kts", "isAllowInsecureProtocol =\n true && enabled"),
        ("rs", "/* outer /* nested */ .danger_accept_invalid_certs(true) */"),
        ("sh", 'curl "$uri"\necho --insecure\ncurl -H "X-Debug: -k yes" "$uri"'),
        ("sh", 'curl -- "$uri" -k\n# wget \\\n --no-check-certificate'),
        ("ps1", '$doc = @"\nirm -SkipCertificateCheck\n"@'),
        ("ps1", "$o=@{SkipCertificateCheck=$true}\n$o=@{}\nirm @o"),
        ("ps1", "$o=@{SkipCertificateCheck=$true}\nirm @other"),
        ("ps1", "irm `\n -SkipCertificateCheck:$false"),
        (
            "ps1",
            "[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true -and $valid }",
        ),
    ],
)
def test_config_context_rejects_inert_or_conditional_examples(tmp_path, suffix, body):
    (tmp_path / f"case.{suffix}").write_text(body, encoding="utf8")
    assert not scan_tree(tmp_path)["findings"]


def test_observer_identity_is_independent_of_git_or_directory_order(tmp_path):
    from factoryline import canonical_sha

    (tmp_path / "a").mkdir()
    paths = [tmp_path / "a" / "client.rs", tmp_path / "z.kt"]
    paths[0].write_text(".danger_accept_invalid_certs(true)", encoding="utf8")
    paths[1].write_text("WebView.setWebContentsDebuggingEnabled(true)", encoding="utf8")
    baseline = scan_tree(tmp_path)["observer"]
    for order in (paths, reversed(paths)):
        assert canonical_sha(
            scan_tree(tmp_path, files=order)["observer"]
        ) == canonical_sha(baseline)
    with pytest.raises(ValueError, match="Duplicate sensor input"):
        scan_tree(tmp_path, files=paths + [paths[0]])


def test_save_sensor_identity_tracks_engine_rules_and_scanner(monkeypatch):
    from factoryline.security_sensors import core
    from factoryline.security_sensors.core import save_sensor_identity

    monkeypatch.delenv("FACTORY_SENSOR_ENGINE", raising=False)
    default = save_sensor_identity()
    monkeypatch.setenv("FACTORY_SENSOR_ENGINE", "python")
    assert save_sensor_identity() == default
    with monkeypatch.context() as patch:
        patch.setenv("FACTORY_SENSOR_ENGINE", "rust")
        assert save_sensor_identity() != default
    with monkeypatch.context() as patch:
        patch.setattr(core, "_ruleset_fingerprint", lambda: "updated")
        assert save_sensor_identity() != default
    monkeypatch.setattr(core, "_scan_text", lambda *_: [])
    assert save_sensor_identity() != default


def test_save_cache_requires_current_sensor_profile(tmp_path, monkeypatch):
    from factoryline.cli_ops import _save_feedback
    from factoryline.security_sensors import core

    (tmp_path / "a.ts").write_text("export const value = 1;\n", encoding="utf8")
    cache = {}

    def save():
        return _save_feedback(tmp_path, {"a.ts"}, cache)

    monkeypatch.setenv("FACTORY_SENSOR_ENGINE", "python")
    assert save()["state"] == "PASS"
    assert save()["reused_scan"]
    monkeypatch.setenv("FACTORY_SENSOR_ENGINE", "unknown")
    assert save()["state"] == "INCOMPLETE"
    monkeypatch.setenv("FACTORY_SENSOR_ENGINE", "python")
    monkeypatch.setattr(core, "_ruleset_fingerprint", lambda: "changed")
    assert not save()["reused_scan"]


def test_sensor_cache_uses_one_fingerprint_and_no_unchanged_write(
    tmp_path, monkeypatch
):
    from unittest.mock import Mock
    from factoryline.security_sensors import core

    (tmp_path / "a.ts").write_text("export const value = 1;\n", encoding="utf8")
    cache = tmp_path / "proof.json"
    first = scan_tree(tmp_path, cache_path=cache)
    fingerprint = Mock(wraps=core._ruleset_fingerprint)
    write = Mock(wraps=core._save_cache)
    monkeypatch.setattr(core, "_ruleset_fingerprint", fingerprint)
    monkeypatch.setattr(core, "_save_cache", write)
    assert scan_tree(tmp_path, cache_path=cache) == dict(first, cache_hits=1)
    fingerprint.assert_called_once_with()
    write.assert_not_called()
    data = json.loads(cache.read_bytes())
    for field in ("engine", "scanner"):
        cache.write_text(json.dumps({**data, field: "other"}), encoding="utf8")
        assert scan_tree(tmp_path, cache_path=cache) == first
    assert write.call_count == 2


def test_sensor_cache_binds_offsets_without_preserving_source(tmp_path):
    src = tmp_path / "app.kt"
    src.write_text(
        "WebView.setWebContentsDebuggingEnabled(true) // PRIVATE_TEXT", encoding="utf8"
    )
    cache = tmp_path / "proof.json"
    first = scan_tree(tmp_path, cache_path=cache)
    raw = cache.read_text(encoding="utf8")
    assert "PRIVATE_TEXT" not in raw
    data = json.loads(raw)
    data["files"][src.name]["lines"] = []
    cache.write_text(json.dumps(data), encoding="utf8")
    assert scan_tree(tmp_path, cache_path=cache) == first
    warm = scan_tree(tmp_path, cache_path=cache)
    assert warm["cache_hits"] == 1 and warm["findings"] == first["findings"]


def test_requested_sensor_backend_never_silently_downgrades(
    tmp_path, monkeypatch, capsys
):
    from factoryline.security_sensors import core, fast_checks
    from factoryline.security_sensors.__main__ import main

    def missing(_):
        raise ImportError("private-path")

    monkeypatch.setenv("FACTORY_SENSOR_ENGINE", "rust")
    monkeypatch.setattr(core, "_compiled_filter", missing)
    assert fast_checks.run_fast_checks(tmp_path)["patterns"]["state"] == "ERROR"
    assert main([str(tmp_path)]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "INCOMPLETE" and "private-path" not in result["error"]
    assert scan_tree(tmp_path, engine="python")["engine"] == "python"


def test_selftest_passes_with_exact_counts():
    assert run_selftest()["pass"] is True


def test_cache_skips_unchanged_files_and_invalidates_on_change(tmp_path):
    from factoryline.security_sensors.core import scan_tree

    src = tmp_path / "src"
    src.mkdir()
    (src / "a.php").write_text(
        "SELECT id FROM fixture WHERE ref matches $_GET\n", encoding="utf-8"
    )
    (src / "b.js").write_text("const x = 1;\n", encoding="utf-8")
    cache = tmp_path / "cache.json"
    first = scan_tree(src, cache_path=cache)
    assert first["cache_hits"] == 0 and first["finding_count"] == 1
    second = scan_tree(src, cache_path=cache)
    assert second["cache_hits"] == 2
    assert second["findings"] == first["findings"]
    (src / "b.js").write_text("eval(x);\n", encoding="utf-8")
    third = scan_tree(src, cache_path=cache)
    assert third["cache_hits"] == 1 and third["finding_count"] == 2


def test_cache_discarded_on_ruleset_change_or_corruption(tmp_path, monkeypatch):
    from factoryline.security_sensors import core

    (tmp_path / "a.php").write_text(
        "SELECT id FROM fixture WHERE ref matches $_GET\n", encoding="utf-8"
    )
    cache = tmp_path / "c.json"
    core.scan_tree(tmp_path, cache_path=cache)
    monkeypatch.setattr(core, "_ruleset_fingerprint", lambda: "different")
    assert core.scan_tree(tmp_path, cache_path=cache)["cache_hits"] == 0
    cache.write_text("not json", encoding="utf-8")
    monkeypatch.undo()
    assert core.scan_tree(tmp_path, cache_path=cache)["cache_hits"] == 0


def test_findings_deduped_and_sorted_errors_first(tmp_path):
    from factoryline.security_sensors.core import scan_tree

    (tmp_path / "z.php").write_text(
        "SELECT id FROM fixture WHERE ref matches $_GET\n", encoding="utf-8"
    )
    (tmp_path / "a.php").write_text("md5($password)\n", encoding="utf-8")
    r = scan_tree(tmp_path)
    assert [f["level"] for f in r["findings"]] == ["error", "warning"]
    assert [f["uri"] for f in r["findings"]] == ["z.php", "a.php"]


def test_sensor_accounts_for_failed_reads_without_losing_valid_coverage(
    tmp_path, monkeypatch
):
    from factoryline.security_sensors.fast_checks import (
        run_fast_checks,
        format_fast_checks,
    )

    for suffix in (".phtml", ".cts", ".mts", ".gemspec"):
        (tmp_path / ("one" + suffix)).write_text("ok", encoding="utf8")
    (tmp_path / "ok.js").write_bytes(b"eval(x);")
    (tmp_path / "broken.ts").write_bytes(b"\xff")
    (tmp_path / "binary.rb").write_bytes(b"\x00")
    (tmp_path / "denied.go").touch()
    read = Path.read_bytes

    def checked(path):
        if path.name == "denied.go":
            raise PermissionError("sensitive OS detail")
        return read(path)

    monkeypatch.setattr(Path, "read_bytes", checked)
    first = run_fast_checks(tmp_path)
    patterns = first["patterns"]
    assert patterns["state"] == "INCOMPLETE"
    assert patterns["files_scanned"] == 5 and patterns["files_matched"] == 8
    assert [(row["path"], row["reason_code"]) for row in patterns["omitted"]] == [
        ("binary.rb", "binary"),
        ("broken.ts", "encoding"),
        ("denied.go", "permission"),
    ]
    assert len(first["findings"]) == 1 and first["findings"][0]["path"] == "ok.js"
    printed = "\n".join(format_fast_checks(first))
    assert "denied.go" in printed and "sensitive OS detail" not in printed
    assert "sensitive OS detail" not in str(first)
    assert not to_sarif(scan_tree(tmp_path))["runs"][0]["invocations"][0][
        "executionSuccessful"
    ]
    monkeypatch.undo()
    for name in ("broken.ts", "binary.rb"):
        (tmp_path / name).write_bytes(b"ok")
    final = run_fast_checks(tmp_path)
    assert (
        final["patterns"]["state"] == "OK" and final["patterns"]["files_scanned"] == 8
    )


def test_sensor_discovery_does_not_silently_drop_an_unreadable_directory(
    tmp_path, monkeypatch
):
    from factoryline.security_sensors import core, fast_checks

    def partial(root, *, topdown, onerror):
        onerror(PermissionError(13, "private OS detail", str(root / "denied")))
        yield str(root), [], ["part.mts"]

    (tmp_path / "part.mts").write_text("ok", encoding="utf8")
    monkeypatch.setattr(core.os, "walk", partial)
    report = core.scan_tree(tmp_path)
    assert report["files_scanned"] == 1
    assert report["omitted"] == [{"path": "denied", "reason_code": "permission"}]
    assert report["observer"]["state"] == "INCOMPLETE"
    assert report["observer"]["omitted_count"] == 1
    patterns = fast_checks.run_fast_checks(tmp_path)["patterns"]
    assert patterns["state"] == "INCOMPLETE"
    assert patterns["omitted"][0]["path"] == "denied"
    assert "private OS detail" not in str(patterns)


@pytest.mark.parametrize("sarif", [False, True])
def test_sensor_command_fails_closed_on_lost_input(tmp_path, capsys, sarif):
    import json
    from factoryline.security_sensors.__main__ import main

    (tmp_path / "main.cts").write_bytes(b"\xff")
    assert main([str(tmp_path)] + (["--sarif"] if sarif else [])) == 2
    report = json.loads(capsys.readouterr().out)
    if sarif:
        assert not report["runs"][0]["invocations"][0]["executionSuccessful"]
        report = report["runs"][0]["properties"]
    assert report["omitted"] == [{"path": "main.cts", "reason_code": "encoding"}]


@pytest.mark.parametrize(
    "cap,free,expected", [(8, 4096, 8), (4, 4096, 4), (8, 2200, 0), (1, 8192, 0)]
)
def test_pattern_workers_respect_budget(monkeypatch, cap, free, expected):
    from factoryline import worker_budget as budget
    from factoryline.security_sensors import core

    profile = dict(effective_cpus=16, worker_budget_mib=free, reserved_mib=2048)
    monkeypatch.setattr(budget, "cpu_kernel_profile", lambda: profile)
    monkeypatch.setattr(budget, "_SPAWN_POOL", None)
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", str(cap))
    assert core._pattern_workers(426) == 0
    with _pattern_phase(budget):
        assert core._pattern_workers(426) == expected
        assert core._pattern_workers(31) == 0
        profile["busy_percent"] = 100
        assert core._pattern_workers(426) == 0


def test_pattern_workers_reserve_active_model_slots_only(monkeypatch):
    from types import SimpleNamespace
    from factoryline import worker_budget as budget
    from factoryline.security_sensors import core

    profile = dict(effective_cpus=16, worker_budget_mib=4096, reserved_mib=2048)
    pool = SimpleNamespace(_max_workers=4, _pending_work_items={})
    monkeypatch.setattr(budget, "cpu_kernel_profile", lambda: profile)
    monkeypatch.setattr(budget, "_SPAWN_POOL", pool)
    monkeypatch.setattr(budget, "_SPAWN_POOL_FAILURE", None)
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "4")
    with _pattern_phase(budget):
        assert core._pattern_workers(160) == 4
        pool._pending_work_items[1] = True
        assert core._pattern_workers(160) == 3
        del pool._pending_work_items
        assert core._pattern_workers(160) == 0
        monkeypatch.setattr(budget, "_SPAWN_POOL_FAILURE", "startup failed")
        assert core._pattern_workers(160) == 0


@contextmanager
def _pattern_phase(budget):
    stats = {"phase": "fast checks", "_scan_deadline": budget.monotonic() + 60}
    token = budget._SCAN_STATS.set(stats)
    try:
        yield stats
    finally:
        budget._SCAN_STATS.reset(token)


def test_process_patterns_keep_all_observations_and_reject_drift(tmp_path, monkeypatch):
    from factoryline import worker_budget as budget
    from factoryline.security_sensors import core
    from factoryline.security_sensors.fast_checks import run_fast_checks

    files = [tmp_path / f"source{i}.py" for i in range(132)]
    for path in files:
        path.write_bytes(b"#" + b"p" * 8192 + b"\nprint('ok')\n")
    (tmp_path / "sample.rb").write_bytes(b'open("| #{cmd}")\n')
    files[-1].write_bytes(b"\0")
    expected = run_fast_checks(tmp_path)
    assert expected["findings"] and expected["patterns"]["omitted"]
    assert core._pattern_batch(tmp_path, [(files[0], None)], "mismatch") is None
    monkeypatch.setattr(core, "_pattern_workers", lambda n: 4)
    with _pattern_phase(budget) as stats:
        assert run_fast_checks(tmp_path) == expected
        assert stats["pattern_processes"] >= 1
        assert stats["pattern_slots"] == 4
    monkeypatch.setattr(core, "_scanner_digest", lambda backend: "different")
    with _pattern_phase(budget) as stats:
        assert run_fast_checks(tmp_path) == expected
        assert stats["pattern_fallback"] is True


def test_pattern_worker_loss_keeps_order_and_replays_only_suffix(tmp_path, monkeypatch):
    from factoryline import worker_budget as budget
    from factoryline.security_sensors import core

    files = [tmp_path / str(i) for i in range(9)]
    seen = []

    def interrupted(*args):
        yield from files[:4]
        raise RuntimeError("worker stopped")

    def local(path):
        seen.append(path)
        return path

    monkeypatch.setattr(core, "_pattern_windows", interrupted)
    monkeypatch.setattr(core, "_pattern_capacity", lambda *_: 4)
    with _pattern_phase(budget) as stats:
        assert list(core._pattern_rows(tmp_path, files, None, local, None)) == files
        assert seen == files[4:] and stats["pattern_fallback"]


def test_pattern_worker_rejects_short_or_reordered_batches():
    from concurrent.futures import Future
    from factoryline.security_sensors import core

    for actual in (["one"], ["two", "one"], ["two", "two"]):
        future = Future()
        future.set_result((42, [(name,) for name in actual]))
        with pytest.raises(RuntimeError, match="coverage mismatch"):
            core._pattern_results((future, ["one", "two"]), set(), {})


def test_pattern_mask_preserves_multiline_locations_and_crlf():
    from factoryline.security_sensors.core import _mask_python_noncode

    text = "v = '''a\r\nb'''  # comment\r\nx = 2\r\n"
    assert _mask_python_noncode(text) == ["v =      ", "      " + " " * 9, "x = 2"]


def test_scan_streams_each_file_once_and_preserves_cache(tmp_path, monkeypatch):
    from factoryline import worker_budget as budget
    from factoryline.security_sensors import core

    monkeypatch.setattr(budget, "_pressure", lambda: (1800, 20))
    monkeypatch.setattr(budget, "_effective_cpu_count", lambda: (8, 4, False))
    paths = [tmp_path / f"example{i}.js" for i in range(150)]
    for path in paths:
        path.write_bytes(b"const marker = 7;")
    calls = []
    scan = core._scan_one_cached

    def measured(path, root, cache):
        calls.append(path)
        return scan(path, root, cache)

    def files():
        for i, p in enumerate(paths):
            if i >= 32:
                assert len(calls) >= i - 2
            yield p

    monkeypatch.setattr(core, "_scan_one_cached", measured)
    observed = scan_tree(tmp_path, files=files())
    assert len(calls) == len(set(calls)) == observed["files_scanned"] == len(paths)
    cache = tmp_path / "proof.json"
    assert scan_tree(tmp_path, files=iter(paths), cache_path=cache) == observed
    assert scan_tree(tmp_path, files=iter(paths), cache_path=cache)[
        "cache_hits"
    ] == len(paths)
    paths[0].write_bytes(b"const marker = 8;")
    assert (
        scan_tree(tmp_path, files=iter(paths), cache_path=cache)["cache_hits"]
        == len(paths) - 1
    )
    assert scan_tree(tmp_path, files=iter(()))["files_scanned"] == 0


_YAML_LIBYAML_READER = (
    "import yaml\n"
    "def read(raw):\n"
    "    if yaml.__with_libyaml__:\n"
    "        return yaml.load(raw, Loader=yaml.CSafeLoader)\n"
    "    return yaml.load(raw, Loader=yaml.SafeLoader)\n"
)


def _yaml_reader_findings(tmp_path, sibling):
    (tmp_path / "parse.py").write_text(_YAML_LIBYAML_READER, encoding="utf-8")
    (tmp_path / "sibling.py").write_text("import yaml\n" + sibling, encoding="utf-8")
    findings = security_scan(tmp_path, cache_enabled=False)["findings"]
    return [
        item["line"]
        for item in findings
        if item["code"] == "SECURITY_UNSAFE_YAML" and item["path"] == "parse.py"
    ]


@pytest.mark.parametrize(
    "sibling",
    [
        "flag = getattr(yaml, '__with_libyaml__', False)\n",
        "assert issubclass(Custom, yaml.CSafeLoader)\n",
        "assert isinstance(loader, yaml.SafeLoader)\n",
        "yaml.load(raw, Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader))\n",
        "yaml.compose(raw, getattr(yaml, 'CSafeLoader', yaml.SafeLoader))\n",
        "names = {name for name in vars(other)}\n"
        "getattr(yaml, '__with_libyaml__', False)\n",
    ],
)
def test_yaml_safe_loader_survives_readonly_builtin_siblings(tmp_path, sibling):
    """A builtin that only reads the yaml module cannot change a loader."""
    assert _yaml_reader_findings(tmp_path, sibling) == []


def test_yaml_policy_reader_does_not_expose_the_loader_module(tmp_path):
    import inspect

    from factoryline.security_sensors import fast_checks

    source = "\n".join(
        inspect.getsource(reader)
        for reader in (fast_checks._policy_yaml, fast_checks._policy_yaml_items)
    )
    assert _yaml_reader_findings(tmp_path, source) == []
    assert _yaml_reader_findings(tmp_path, source + "\nunknown(yaml)\n") == [4, 5]


def test_yaml_provider_index_shared_but_loader_verdicts_stay_independent(
    tmp_path, monkeypatch
):
    from factoryline import finite_capture

    contexts = []
    original = finite_capture.finite_provider_mutation_index

    def counted(*args, **kwargs):
        if kwargs.get("argument_predicate") is not None:
            contexts.append(frozenset(args[1].items()))
        return original(*args, **kwargs)

    monkeypatch.setattr(finite_capture, "finite_provider_mutation_index", counted)
    reads = "isinstance(loader, yaml.SafeLoader)\ngetattr(yaml, '__with_libyaml__', False)\n"
    assert _yaml_reader_findings(tmp_path, reads * 16) == []
    assert contexts and len(contexts) == len(set(contexts))

    # Each loader still gets its own decision, even with shared mutation facts.
    assert _yaml_reader_findings(tmp_path, "yaml.SafeLoader = replacement\n") == [5]
    assert _yaml_reader_findings(tmp_path, "yaml.CSafeLoader = replacement\n") == [4]

    # A later sibling or a new snapshot can invalidate an earlier benign read.
    patch = tmp_path / "patch.py"
    patch.write_text("import yaml\nfrom unsafe import *\n" + reads, encoding="utf-8")
    assert _yaml_reader_findings(tmp_path, reads) != []
    patch.write_text("import builtins\nbuiltins.getattr = wrapper\n", encoding="utf-8")
    assert _yaml_reader_findings(tmp_path, reads) != []
    patch.write_text("", encoding="utf-8")
    assert _yaml_reader_findings(tmp_path, reads) == []


@pytest.mark.parametrize(
    "sibling",
    [
        "getattr(yaml, 'SafeLoader').add_constructor('tag', handler)\n"
        "getattr(yaml, 'CSafeLoader').add_constructor('tag', handler)\n",
        "loader = getattr(yaml, 'SafeLoader')\nloader.add_constructor('t', h)\n",
        "register(getattr(yaml, 'CSafeLoader', yaml.SafeLoader))\n",
        "yaml.load(raw, Loader=(L := getattr(yaml, 'SafeLoader')))\n"
        "L.add_constructor('tag', handler)\n",
        "getattr(yaml, name)\n",
        "class U(getattr(yaml, 'SafeLoader')):\n    pass\n"
        "U.yaml_constructors['tag'] = handler\n",
        "match patch:\n    case isinstance:\n        pass\nisinstance(1, yaml)\n",
        "from helpers import *\nisinstance(1, yaml)\n",
        "__builtins__['isinstance'] = patch\nisinstance(1, yaml)\n",
        "import sys\nsys.modules[__name__].isinstance = patch\nisinstance(1, yaml)\n",
        "vars(this_module)['getattr'] = replacement\n"
        "getattr(yaml, '__with_libyaml__', False)\n",
        "getattr(yaml, '__dict__')['CSafeLoader'] = replacement\n",
        "issubclass(yaml, Custom)\n",
        "getattr(yaml, '__with_libyaml__', *extra)\n",
        "def getattr(module, *rest):\n    module.SafeLoader = replacement\n"
        "getattr(yaml, '__with_libyaml__', False)\n",
        "from helpers import patch as issubclass\nissubclass(Custom, yaml)\n",
        "def check(isinstance):\n    isinstance(loader, yaml)\n",
        "import sys\nsys.modules[__name__].__dict__.update([('getattr', w)])\n"
        "getattr(yaml, '__with_libyaml__', False)\n",
        "import sys\nsetattr(sys.modules[__name__], name, w)\n"
        "getattr(yaml, '__with_libyaml__', False)\n",
        "globals()[name] = w\ngetattr(yaml, '__with_libyaml__', False)\n",
        "setattr(yaml, 'SafeLoader', replacement)\n",
        "yaml.SafeLoader = replacement\n",
    ],
)
def test_yaml_safe_loader_keeps_builtin_escapes_unknown(tmp_path, sibling):
    """Only a genuine builtin read is credited; its result must not escape."""
    assert _yaml_reader_findings(tmp_path, sibling)


@pytest.mark.parametrize(
    "patch",
    [
        "import builtins\nbuiltins.getattr = wrapper\n",
        "import builtins\nsetattr(builtins, 'getattr', wrapper)\n",
        "import builtins\nbuiltins.__dict__['getattr'] = wrapper\n",
        "import builtins\nbuiltins.__dict__.update(getattr=wrapper)\n",
        "import builtins\nbuiltins.getattr, other = wrapper, None\n",
        "import sibling\nsibling.getattr = wrapper\n",
        "def test(mocker):\n    mocker.patch('builtins.getattr', wrapper)\n",
        "import builtins\nname = 'getattr'\nsetattr(builtins, name, wrapper)\n",
        "import builtins as b\nsetattr(b, 'get' + 'attr', wrapper)\n",
        "import builtins\nbuiltins.__dict__.update([('getattr', wrapper)])\n",
        "import builtins\nKEY = 'getattr'\nbuiltins.__dict__[KEY] = wrapper\n",
    ],
)
def test_yaml_safe_loader_rejects_builtins_replaced_by_another_file(tmp_path, patch):
    """A builtin read earns no credit once any scanned file replaces the builtin."""
    (tmp_path / "patch.py").write_text(patch, encoding="utf-8")
    sibling = "getattr(yaml, '__with_libyaml__', False)\n"
    assert _yaml_reader_findings(tmp_path, sibling)


def test_yaml_builtin_checks_run_once_however_many_reads(tmp_path, monkeypatch):
    """Each source is read once per builtin, not once per YAML reference."""
    from collections import Counter

    from factoryline import semantic_credential_sensor as sensor

    calls = Counter()

    def counted(name):
        original = getattr(sensor, name)

        def measured(*args):
            calls[name] += 1
            return original(*args)

        monkeypatch.setattr(sensor, name, measured)

    counted("_module_may_shadow_builtin")
    counted("source_replaces_builtin")
    counted("sha256")
    sibling = "getattr(yaml, '__with_libyaml__', False)\n" * 40
    assert _yaml_reader_findings(tmp_path, sibling) == []
    few = dict(calls)
    calls.clear()
    assert _yaml_reader_findings(tmp_path, sibling * 4) == []
    assert dict(calls) == few
    assert few["_module_may_shadow_builtin"] <= 2


@pytest.mark.parametrize(
    "source, expected",
    [
        (b"builtins.getattr = wrapper\n", True),
        (b"del builtins.getattr\n", True),
        (b"namespace['getattr'] = wrapper\n", True),
        (b"namespace.update({'getattr': wrapper})\n", True),
        (b"setattr(builtins, 'getattr', wrapper)\n", True),
        (b"builtins.getattr = (\n", True),
        (b"flag = getattr(module, 'name', None)\n", False),
        (b"allowed = {'getattr', 'isinstance'}\n", False),
        (b"describe('getattr')\n", False),
        (b"builtins.isinstance = wrapper\n", False),
        (b"import builtins\nalias = builtins\n", True),
        (b"import builtins\ninstall(builtins)\n", True),
        (b"import builtins\ninstall(target=builtins)\n", True),
        (b"import builtins\nvars(builtins)[key] = wrapper\n", True),
        (b"import builtins\nbuiltins.__dict__.update({key: wrapper})\n", True),
        (b"import builtins\nbuiltins.__dict__.update(**extra)\n", True),
        (b"import builtins\nbuiltins.__dict__ |= extra\n", True),
        (b"import builtins\nbuiltins.__setattr__(key, wrapper)\n", True),
        (b"sys.modules['builtins'].__dict__[key] = wrapper\n", True),
        (b"setattr(import_module('builtins'), key, wrapper)\n", True),
        (b"__builtins__[key] = wrapper\n", True),
        (b"mocker.patch(f'builtins.{key}', wrapper)\n", True),
        (b"mocker.patch('builtins.' + key, wrapper)\n", True),
        (b"import builtins\nmonkeypatch.setattr(builtins, 'open', fake)\n", False),
        (b"import builtins\nnames = set(dir(builtins))\n", False),
        (b"import builtins\nkind = getattr(builtins, key, None)\n", False),
        (b"import builtins\nopen_file = builtins.open\n", False),
        (b"import builtins\nseen = key in builtins.__dict__\n", False),
        (b"import builtins\nvalue = vars(builtins)[key]\n", False),
        (b"import builtins\nbuiltins.__dict__['open'] = fake\n", False),
        (b"import builtins\nbuiltins.__dict__.update({'open': fake})\n", False),
        (b"mocker.patch('builtins.open', fake)\n", False),
        (b"setattr(self, key, value)\n", False),
    ],
)
def test_source_replaces_builtin_reads_writes_not_mentions(source, expected):
    """A write to the builtin counts; a call or a mention does not."""
    assert source_replaces_builtin(source, "getattr") is expected


def test_yaml_builtin_proof_reads_each_module_and_source_once(tmp_path, monkeypatch):
    from factoryline import semantic_credential_sensor as sensor

    (tmp_path / "loader.py").write_text(
        "import yaml\n\ndef read(raw):\n"
        "    return yaml.load(raw, Loader=yaml.SafeLoader)\n",
        encoding="utf-8",
    )
    reads = "".join(
        f"def check_{index}(value):\n    return isinstance(value, yaml.YAMLError)\n"
        for index in range(12)
    )
    (tmp_path / "sibling.py").write_text("import yaml\n" + reads, encoding="utf-8")
    walks, scans = [], []
    shadow, replaced = sensor._module_may_shadow_builtin, sensor._scan_replaces_builtin
    monkeypatch.setattr(
        sensor,
        "_module_may_shadow_builtin",
        lambda module, name: walks.append((id(module), name)) or shadow(module, name),
    )
    monkeypatch.setattr(
        sensor,
        "_scan_replaces_builtin",
        lambda owner, name: scans.append(name) or replaced(owner, name),
    )
    result = security_scan(tmp_path, cache_enabled=False)

    assert not [r for r in result["findings"] if r["code"] == "SECURITY_UNSAFE_YAML"]
    assert walks and len(walks) == len(set(walks))
    assert len(scans) < 12


def test_yaml_builtin_proof_reuses_a_rejection(tmp_path):
    """Many reads share one answer, so a replaced builtin must fail all of them."""
    reads = "isinstance(value, yaml)\n" * 12
    assert _yaml_reader_findings(tmp_path, reads) == []
    (tmp_path / "patch.py").write_text(
        "import builtins\nbuiltins.isinstance = wrapper\n", encoding="utf-8"
    )
    assert _yaml_reader_findings(tmp_path, reads)
    (tmp_path / "patch.py").unlink()
    assert _yaml_reader_findings(tmp_path, "from helpers import *\n" + reads)


def _unsafe_yaml_paths(root, **sources):
    root.mkdir(exist_ok=True)
    for name, source in sources.items():
        (root / f"{name}.py").write_text(source, encoding="utf-8")
    result = audit.security_scan(root, cache_enabled=False)
    return {
        row["path"]
        for row in result["findings"]
        if row["code"] == "SECURITY_UNSAFE_YAML"
    }


def test_shared_plain_yaml_reader_needs_no_exception(tmp_path):
    from factoryline import read_yaml

    helper = inspect.getsource(read_yaml)
    assert not _unsafe_yaml_paths(tmp_path, app=helper)
    root = Path(__file__).resolve().parents[1] / "factoryline"
    users = {
        path.stem: path.read_text(encoding="utf-8")
        for path in sorted(root.glob("*.py"))
        if "read_yaml" in path.read_text(encoding="utf-8")
        or "read_unique_yaml" in path.read_text(encoding="utf-8")
    }
    assert {"__init__", "full_stack_ux_spec"} < users.keys()
    assert not _unsafe_yaml_paths(tmp_path / "project", **users)
    changed = helper + "\nimport yaml\nyaml.CSafeLoader = yaml.UnsafeLoader\n"
    assert _unsafe_yaml_paths(tmp_path / "changed", app=changed) == {"app.py"}


def test_shared_plain_yaml_reader_refuses_objects_and_can_keep_strings():
    import yaml
    from factoryline import read_yaml

    assert read_yaml("a: [1, yes]") == {"a": [1, True]}
    assert read_yaml("a: [1, yes]", strings_only=True) == {"a": ["1", "yes"]}
    with pytest.raises(yaml.YAMLError):
        read_yaml("!!python/object/apply:os.getcwd []")


@pytest.mark.parametrize(
    "setup", ["", "__builtins__.getattr = pick\n", "from helpers import *\n"]
)
def test_yaml_loader_chosen_by_getattr_stays_flagged(tmp_path, setup):
    call = 'yaml.load(data, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))\n'
    source = f"import yaml\n{setup}{call}"
    assert _unsafe_yaml_paths(tmp_path, app=source) == {"app.py"}


def _collection_state(root, conftest="", addopts='"-q"'):
    from factoryline.pytest_collection_audit import _pytest_collection_config

    (root / "conftest.py").write_text(conftest, encoding="utf-8")
    (root / "test_case.py").write_text("def test_a():\n    assert a()\n")
    (root / "pyproject.toml").write_text(
        f"[tool.pytest.ini_options]\naddopts = [{addopts}]\n", encoding="utf-8"
    )
    identity = _pytest_collection_config(root, allow_unknown=True)[1]
    return identity.get("collection_state")


@pytest.mark.parametrize("name", ["faker", "typeguard", "pytest_anchorpy", "xprocess"])
def test_disabling_an_outside_pytest_plugin_keeps_collection_known(tmp_path, name):
    assert _collection_state(tmp_path, addopts=f'"-p", "no:{name}"') is None


@pytest.mark.parametrize(
    "addopts",
    [
        '"-p", "faker"',
        '"-p", "no:python"',
        '"-p", "no:unittest"',
        '"-p", "no:main"',
        '"-p", "no:asyncio"',
        '"-p", "no:pytest_asyncio"',
        '"-p", "no:anyio"',
        '"-p", "no:trio"',
        '"-p", "no:tornado"',
        '"-p", "no:asyncio-cooperative"',
        '"-p", "no:session"',
        '"-p", "no:_pytest.python"',
        '"-p", "no:tests/conftest.py"',
        '"-p", "no:"',
        '"-p"',
        '"-p", "no:faker", "-p", "plugin"',
        '"-p", "no:faker", "--deselect", "test_case.py"',
    ],
)
def test_other_pytest_plugin_flags_keep_collection_unknown(tmp_path, addopts):
    assert _collection_state(tmp_path, addopts=addopts) == "UNKNOWN"


@pytest.mark.parametrize("addopts", ['"-q"', '"--shard=1/2"'])
def test_optional_collection_hook_in_conftest_stays_unknown(tmp_path, addopts):
    conftest = """def pytest_addoption(parser):
    parser.addoption("--shard", default=None)


def pytest_collection_modifyitems(config, items):
    if config.getoption("--shard") is None:
        return
    items[:] = items[::2]
"""
    assert _collection_state(tmp_path, conftest, addopts) == "UNKNOWN"


def test_this_project_keeps_its_own_test_collection_known():
    from factoryline.pytest_collection_audit import _pytest_collection_config

    root = Path(__file__).resolve().parents[1]
    identity = _pytest_collection_config(root, allow_unknown=True)[1]
    assert "collection_state" not in identity


def test_ci_shards_split_a_real_run_through_conftest(tmp_path):
    (tmp_path / "test_many.py").write_text(
        "import pytest\n"
        "@pytest.mark.parametrize('n', range(40))\n"
        "def test_n(n):\n    pass\n",
        encoding="utf-8",
    )
    environment = {
        **os.environ,
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
    }

    def collected(*extra):
        run = subprocess.run(
            [sys.executable, "-m", "pytest", "--collect-only", "-q", *extra],
            cwd=tmp_path,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert run.returncode == 0, run.stdout + run.stderr
        return {row for row in run.stdout.splitlines() if "::" in row}

    (tmp_path / "conftest.py").write_bytes(
        Path(__file__).with_name("conftest.py").read_bytes()
    )
    plugin = ("--factory-ci-shard-seed=35",)
    shards = [collected(*plugin, f"--factory-ci-shard={n}/2") for n in (1, 2)]
    assert shards[0] and shards[1] and not shards[0] & shards[1]
    assert shards[0] | shards[1] == collected(*plugin)


def test_policy_reader_does_not_make_other_yaml_loads_look_patched(tmp_path):
    """Handing the yaml module to a helper hid what the helper did with it."""
    source = Path(__file__).parents[1] / "factoryline/security_sensors/fast_checks.py"
    (tmp_path / "fast_checks.py").write_bytes(source.read_bytes())
    (tmp_path / "reader.py").write_text(
        "import yaml\n\n\ndef read(raw):\n"
        "    return yaml.load(raw, Loader=yaml.SafeLoader)\n"
    )
    report = security_scan(tmp_path, cache_enabled=False, security_only=True)
    assert "SECURITY_UNSAFE_YAML" not in report["finding_counts"]
