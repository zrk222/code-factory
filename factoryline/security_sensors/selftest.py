"""Selftest: triptych canaries (vulnerable fires / clean silent / mutated
adapts) + determinism golden. Mirrors builtin_pack canary doctrine. Exit 0 =
all canaries pass."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from .core import scan_tree, to_sarif

FIXTURES: dict[str, str] = {
    "gradle.kts": "isAllowInsecureProtocol = true\n",
    "gradle-clean.kts": "isAllowInsecureProtocol = false\n",
    "client.rs": ".danger_accept_invalid_certs(true)\n",
    "client-clean.rs": ".danger_accept_invalid_certs(false)\n",
    "fetch.sh": "curl -ksS $URL\n",
    "fetch-clean.sh": "curl -sS $URL\n",
    "fetch.ps1": "Invoke-WebRequest -SkipCertificateCheck $url\n",
    "fetch-clean.ps1": "Invoke-WebRequest $url\n",
    "vuln.php": """<?php
$q = "SELECT * FROM users WHERE id=" . $_GET['id'];
mysql_query($q);
eval($_POST['action']);
echo $_GET['name'];
""",
    "vuln.go": """package main

import (
    "text/template"
    "net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
    t, _ := template.ParseFiles("x.html")
    t.Execute(w, nil)
}
""",
    "vuln.rb": """def show
  yaml = YAML.load(params[:blob])
  render raw params[:body]
end
""",
    "vuln.js": """const out = eval(req.body.expr);
<dang el dangerouslySetInnerHTML={{ __html: userVar }} />;
""",
    "clean.php": """<?php
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = :id");
echo htmlspecialchars($_GET['name'], ENT_QUOTES);
""",
    "clean.go": """package main

import "net/http"

var srv = &http.Server{ReadHeaderTimeout: 5 * 1e9}
""",
    "mutated.php": """<?php
// evolved pattern: PDO query with concatenated raw param, still risky
$row = $pdo->query("SELECT * FROM t WHERE a=" . $_POST['a']);
""",
    # false-positive guards: each of these used to fire and must stay silent
    "clean_int.php": """<?php
$row = $pdo->query("SELECT * FROM t WHERE a=" . intval($_POST['a']));
""",
    "clean.rb": """def greet(name)
  puts "hi #{name}"
  raw = 1
  File.open("a.txt")
  YAML.load_file("config.yml")
end
""",
    "taint.php": """<?php
$s = $_GET['x'];
eval($s);
""",
}

# Exact counts: a canary that only checks ">= n" hides false positives.
EXPECT = {
    "taint.php": 1,
    "gradle.kts": 1,
    "gradle-clean.kts": 0,
    "client.rs": 1,
    "client-clean.rs": 0,
    "fetch.sh": 1,
    "fetch-clean.ps1": 0,
    "fetch.ps1": 1,
    "fetch-clean.sh": 0,
    "vuln.php": 3,
    "vuln.go": 1,
    "vuln.rb": 2,
    "vuln.js": 2,
    "clean.php": 0,
    "clean.go": 0,
    "mutated.php": 1,
    "clean_int.php": 0,
    "clean.rb": 0,
}


def run_selftest() -> dict:
    results: dict[str, object] = {}
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for name, body in FIXTURES.items():
            (root / name).write_text(body, encoding="utf-8")
        report = scan_tree(root)
        counts: dict[str, int] = {}
        for f in report["findings"]:
            counts[Path(f["uri"]).name] = counts.get(Path(f["uri"]).name, 0) + 1
        for name, want in EXPECT.items():
            got = counts.get(name, 0)
            results[name] = {"expect": want, "got": got, "ok": got == want}
        missed = (
            ["taint.php"]
            if not any(
                Path(row["uri"]).name == "taint.php"
                and (row["rule_id"], row["line"], row["level"])
                == ("PHP-EVAL-001", 3, "error")
                for row in report["findings"]
            )
            else []
        )
        results["known-misses"] = {
            "info": "Required alias-flow canary, including sink location and severity",
            "undetected": missed,
            "ok": not missed,
        }
        # determinism golden: two scans byte-identical (minus volatile root)
        r2 = scan_tree(root)
        a = json.dumps(report["findings"], sort_keys=True)
        b = json.dumps(r2["findings"], sort_keys=True)
        results["deterministic-repeat"] = {"ok": a == b}
        # SARIF shape sanity
        sarif = to_sarif(report)
        run = sarif["runs"][0]
        results["sarif-shape"] = {
            "ok": bool(run.get("results") and run["tool"]["driver"]["rules"])
        }
    results["pass"] = all(
        v.get("ok", False) for k, v in results.items() if isinstance(v, dict)
    )
    return results


if __name__ == "__main__":
    report = run_selftest()
    print(json.dumps(report, indent=1))
    raise SystemExit(0 if report["pass"] else 1)
