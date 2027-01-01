"""Pin the Code Factory -> RED-TEAM file-audit adapter contract."""

from __future__ import annotations

import json
from pathlib import Path

from factoryline import redteam_file_audit as rfa
from factoryline.cli import main as factory_main


def _fake_adapter(tmp_path: Path, payload: dict, exit_code: int = 0) -> Path:
    script = tmp_path / "fake_adapter.py"
    script.write_text(
        "import json,sys\n"
        f"print({json.dumps(json.dumps(payload))})\n"
        f"raise SystemExit({exit_code})\n",
        encoding="utf-8",
    )
    return script


def test_audit_files_normalizes_findings_and_masks(tmp_path):
    adapter = _fake_adapter(
        tmp_path,
        {
            "schema": "redteam.file.audit.v1",
            "state": "findings",
            "files_scanned": 1,
            "findings_total": 1,
            "severity_counts": {"CRIT": 1},
            "findings": [
                {
                    "finding_id": "rf1",
                    "severity": "CRIT",
                    "class": "stripe-secret-key",
                    "path": "a.js",
                    "line": 3,
                    "sample": "sk_l****************dc",
                    "fix": "rotate",
                    "breach_effect": "payments",
                    "raw_secret": "must-not-leak",
                }
            ],
            "truncated": False,
        },
    )
    out = rfa.audit_files(tmp_path, ["a.js"], adapter=str(adapter))
    assert out["state"] == "findings" and out["findings_total"] == 1
    row = out["findings"][0]
    assert row["class"] == "stripe-secret-key" and row["line"] == 3
    assert "raw_secret" not in row
    assert rfa.exit_code(out["state"]) == 1


def test_audit_files_passed_and_unavailable_and_invalid(tmp_path):
    clean = _fake_adapter(
        tmp_path,
        {
            "schema": "redteam.file.audit.v1",
            "state": "passed",
            "files_scanned": 2,
            "findings": [],
            "findings_total": 0,
        },
    )
    out = rfa.audit_files(tmp_path, [], adapter=str(clean))
    assert out["state"] == "passed" and rfa.exit_code("passed") == 0
    missing = rfa.audit_files(tmp_path, [], adapter=str(tmp_path / "nope.py"))
    assert missing["state"] == "UNAVAILABLE" and rfa.exit_code("UNAVAILABLE") == 2
    bad = _fake_adapter(tmp_path, {"state": "INVALID", "error": {"detail": "bad root"}})
    out2 = rfa.audit_files(tmp_path, [], adapter=str(bad))
    assert out2["state"] == "INVALID" and "bad root" in out2["detail"]


def test_audit_files_sarif_projection(tmp_path):
    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"results": [{"ruleId": "stripe-secret-key"}]}],
    }
    adapter = _fake_adapter(tmp_path, sarif_doc)
    out = rfa.audit_files(tmp_path, ["a.js"], adapter=str(adapter), sarif=True)
    assert out["state"] == "findings" and out["sarif"]["version"] == "2.1.0"
    assert out["findings_total"] == 1


def test_cli_audit_files_exit_codes(tmp_path, capsys):
    adapter = _fake_adapter(
        tmp_path,
        {
            "schema": "redteam.file.audit.v1",
            "state": "findings",
            "findings": [{"severity": "HIGH", "class": "x", "path": "a", "line": 1}],
        },
    )
    rc = factory_main(
        [
            "redteam",
            "audit-files",
            "a",
            "--workspace",
            str(tmp_path),
            "--adapter",
            str(adapter),
            "--json",
        ]
    )
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["state"] == "findings"
    rc2 = factory_main(
        [
            "redteam",
            "audit-files",
            "--workspace",
            str(tmp_path),
            "--adapter",
            str(tmp_path / "missing.py"),
            "--json",
        ]
    )
    assert rc2 == 2
    assert json.loads(capsys.readouterr().out)["state"] == "UNAVAILABLE"


def test_real_adapter_when_present(tmp_path):
    adapter = rfa.resolve_adapter(tmp_path)
    if adapter is None:
        return
    ws = tmp_path / "ws"
    ws.mkdir()
    # Built at runtime so GitHub push protection never sees a literal key.
    sample = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    (ws / "cfg.env").write_text(f"STRIPE={sample}\n", encoding="utf-8")
    out = rfa.audit_files(ws, ["cfg.env"], adapter=str(adapter))
    assert out["state"] == "findings"
    assert out["findings"][0]["class"] == "stripe-secret-key"
    assert sample not in json.dumps(out)


def test_cli_audit_files_maps_state_to_exit_code(tmp_path):
    from types import SimpleNamespace

    from factoryline.redteam_file_audit import cli_audit_files

    args = SimpleNamespace(paths=["a"], adapter="", timeout=5, sarif=False, max_files=0)
    res, code = cli_audit_files(args, tmp_path / "missing")
    assert res["state"] == "INVALID" and code == 2
