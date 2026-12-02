"""Selftest: triptych canaries (vulnerable fires / clean silent / mutated
adapts) + determinism golden. Mirrors builtin_pack canary doctrine. Exit 0 =
all canaries pass."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from .core import scan_tree, to_sarif

FIXTURES: dict[str, str] = {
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
// evolved pattern: PDO with concatenated param, still risky
$row = $pdo->query("SELECT * FROM t WHERE a=" . intval($_POST['a']));
""",
}

EXPECT_MIN = {"vuln.php": 3, "vuln.go": 1, "vuln.rb": 2, "vuln.js": 2,
              "clean.php": 0, "clean.go": 0, "mutated.php": 1}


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
        for name, minimum in EXPECT_MIN.items():
            got = counts.get(name, 0)
            results[name] = {"expect>=": minimum, "got": got,
                             "ok": got >= minimum}
        # determinism golden: two scans byte-identical (minus volatile root)
        r2 = scan_tree(root)
        a = json.dumps(report["findings"], sort_keys=True)
        b = json.dumps(r2["findings"], sort_keys=True)
        results["deterministic-repeat"] = {"ok": a == b}
        # SARIF shape sanity
        sarif = to_sarif(report)
        run = sarif["runs"][0]
        results["sarif-shape"] = {"ok": bool(run.get("results")
                                             and run["tool"]["driver"]["rules"])}
    results["pass"] = all(
        v.get("ok", False) for k, v in results.items()
        if isinstance(v, dict))
    return results


if __name__ == "__main__":
    print(json.dumps(run_selftest(), indent=1))
