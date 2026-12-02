"""Rule behaviour: known false positives stay silent, known detections fire."""
from pathlib import Path

import pytest

from factoryline.security_sensors.core import scan_file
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
    ("a.go", 'var s = &http.Server{ReadHeaderTimeout: 5}\n', []),
    ("a.go", 'var s = &http.Server{Addr: ":80"}\n', ["GO-TIMEOUT-002"]),
]


@pytest.mark.parametrize("name,src,expected", CASES)
def test_rule_cases(tmp_path, name, src, expected):
    f = tmp_path / name
    f.write_text(src, encoding="utf-8")
    lang = {".rb": "ruby", ".php": "php", ".go": "go"}[f.suffix]
    assert sorted(x.rule_id for x in scan_file(f, lang, root=tmp_path)) == sorted(expected)


def test_known_limitation_no_data_flow(tmp_path):
    """Documented: input copied into a variable first is not detected."""
    f = tmp_path / "t.php"
    f.write_text("$s = $_GET['x'];\neval($s);\n", encoding="utf-8")
    assert scan_file(f, "php", root=tmp_path) == []


def test_selftest_passes_with_exact_counts():
    assert run_selftest()["pass"] is True
