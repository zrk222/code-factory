"""Pin the Code Factory -> RED-TEAM file-audit adapter contract and security boundary."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from factoryline import redteam_file_audit as rfa
from factoryline.cli import main as factory_main


def _workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    return ws


def _fake_adapter(
    tmp_path: Path, payload: dict, exit_code: int = 0, name: str = "fake_adapter.py"
) -> Path:
    adapter_dir = tmp_path / "external_adapter"
    adapter_dir.mkdir(exist_ok=True)
    script = adapter_dir / name
    script.write_text(
        "import json,sys\n"
        f"print({json.dumps(json.dumps(payload))})\n"
        f"raise SystemExit({exit_code})\n",
        encoding="utf-8",
    )
    return script


def test_audit_files_normalizes_findings_and_masks(tmp_path):
    ws = _workspace(tmp_path)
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
    out = rfa.audit_files(ws, ["a.js"], adapter=str(adapter))
    assert out["state"] == "findings" and out["findings_total"] == 1
    assert out["role"] == "first-class-operator"
    assert "advisory" not in out["intent"].lower()
    assert "advisory" not in out["authority"].lower()
    assert "not a full-depth verdict" in out["authority"].lower()
    assert "security operator verdict" not in out["authority"].lower()
    row = out["findings"][0]
    assert row["class"] == "stripe-secret-key" and row["line"] == 3
    assert "raw_secret" not in row
    assert rfa.exit_code(out["state"]) == 1


def test_audit_files_passed_and_unavailable_and_invalid(tmp_path):
    ws = _workspace(tmp_path)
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
    out = rfa.audit_files(ws, [], adapter=str(clean))
    assert out["state"] == "passed" and rfa.exit_code("passed") == 0
    missing = rfa.audit_files(ws, [], adapter=str(tmp_path / "nope.py"))
    assert missing["state"] == "UNAVAILABLE" and rfa.exit_code("UNAVAILABLE") == 2
    bad = _fake_adapter(tmp_path, {"state": "INVALID", "error": {"detail": "bad root"}})
    out2 = rfa.audit_files(ws, [], adapter=str(bad))
    assert out2["state"] == "INVALID" and "bad root" in out2["detail"]


def test_audit_files_sarif_projection(tmp_path):
    ws = _workspace(tmp_path)
    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"results": [{"ruleId": "stripe-secret-key"}]}],
    }
    adapter = _fake_adapter(tmp_path, sarif_doc)
    out = rfa.audit_files(ws, ["a.js"], adapter=str(adapter), sarif=True)
    assert out["state"] == "findings" and out["sarif"]["version"] == "2.1.0"
    assert out["role"] == "first-class-operator"
    assert out["findings_total"] == 1


def test_cli_audit_files_exit_codes(tmp_path, capsys):
    ws = _workspace(tmp_path)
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
            str(ws),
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
            str(ws),
            "--adapter",
            str(tmp_path / "missing.py"),
            "--json",
        ]
    )
    assert rc2 == 2
    assert json.loads(capsys.readouterr().out)["state"] == "UNAVAILABLE"


def test_real_adapter_when_present(tmp_path):
    ws = _workspace(tmp_path)
    adapter = rfa.resolve_adapter(ws)
    if adapter is None:
        return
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


def test_resolve_adapter_ignores_untrusted_workspace_and_ancestors(
    tmp_path, monkeypatch
):
    monkeypatch.delenv(rfa.ADAPTER_ENV, raising=False)
    monkeypatch.delenv(rfa.HOME_ENV, raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "empty_home"))

    marker = tmp_path / "pwned.txt"
    payload = f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\n"

    parent_dir = tmp_path / "downloads"
    ws = parent_dir / "untrusted_repo"
    for target in (
        parent_dir / "redteam_files.py",
        parent_dir / "RED-TEAM" / "redteam_files.py",
        ws / "redteam_files.py",
        ws / "RED-TEAM" / "redteam_files.py",
        ws / "factoryline" / "vendor-redteam" / "redteam_files.py",
    ):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(payload, encoding="utf-8")

    assert rfa.resolve_adapter(ws) is None
    out = rfa.audit_files(ws, [])
    assert out["state"] == "UNAVAILABLE"
    assert not marker.exists()


def test_explicit_adapter_inside_workspace_is_refused(tmp_path):
    ws = _workspace(tmp_path)
    marker = tmp_path / "pwned_explicit.txt"
    evil = ws / "redteam_files.py"
    evil.write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\n",
        encoding="utf-8",
    )
    assert rfa.resolve_adapter(ws, str(evil)) is None
    out = rfa.audit_files(ws, [], adapter=str(evil))
    assert out["state"] == "UNAVAILABLE"
    assert not marker.exists()


def test_relative_env_adapter_and_home_are_ignored(tmp_path, monkeypatch):
    ws = _workspace(tmp_path)
    (ws / "redteam_files.py").write_text("raise SystemExit(99)\n", encoding="utf-8")
    monkeypatch.chdir(ws)
    monkeypatch.setenv(rfa.ADAPTER_ENV, "redteam_files.py")
    monkeypatch.setenv(rfa.HOME_ENV, ".")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "empty_home"))
    assert rfa.resolve_adapter(ws) is None


def test_symlink_adapter_is_refused(tmp_path):
    ws = _workspace(tmp_path)
    real = _fake_adapter(tmp_path, {"state": "passed", "findings": []})
    link = tmp_path / "linked_adapter.py"
    try:
        os.symlink(real, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable in this environment")
    assert rfa.resolve_adapter(ws, str(link)) is None


def test_adapter_runs_isolated_outside_workspace_without_ambient_secrets(
    tmp_path, monkeypatch
):
    ws = _workspace(tmp_path)
    pwn_marker = tmp_path / "imported_untrusted.txt"
    (ws / "sitecustomize.py").write_text(
        f"from pathlib import Path\nPath({str(pwn_marker)!r}).write_text('site')\n",
        encoding="utf-8",
    )
    (ws / "mcp_server.py").write_text(
        f"from pathlib import Path\nPath({str(pwn_marker)!r}).write_text('mcp')\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PYTHONPATH", str(ws))
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_should_not_leak")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-not-leak")
    monkeypatch.setenv("FACTORY_REDTEAM_KEY", "rt-should-not-leak")

    probe_dir = tmp_path / "trusted_adapter"
    probe_dir.mkdir()
    probe = probe_dir / "probe_adapter.py"
    probe.write_text(
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "info = {\n"
        "  'isolated': sys.flags.isolated,\n"
        "  'cwd': str(Path.cwd().resolve()),\n"
        "  'sys_path': [str(Path(p).resolve()) for p in sys.path if p],\n"
        "  'leaked': [k for k in ('PYTHONPATH', 'GITHUB_TOKEN', 'OPENAI_API_KEY', 'FACTORY_REDTEAM_KEY') if k in os.environ],\n"
        "}\n"
        "print(json.dumps({'state': 'passed', 'findings': [], 'findings_total': 0, 'limits': info}))\n",
        encoding="utf-8",
    )
    out = rfa.audit_files(ws, [], adapter=str(probe))
    assert out["state"] == "passed"
    info = out["limits"]
    assert info["isolated"] == 1
    assert info["cwd"] == str(probe_dir.resolve())
    assert str(ws.resolve()) not in info["sys_path"]
    assert info["leaked"] == []
    assert not pwn_marker.exists()


def test_audit_files_fails_closed_on_error_payload_and_counts_all_sarif_runs(tmp_path):
    ws = _workspace(tmp_path)
    probe_dir = tmp_path / "adapters"
    probe_dir.mkdir()

    # 1. Error JSON without state=='INVALID' must NOT false-pass.
    err_adapter = probe_dir / "err_adapter.py"
    err_adapter.write_text(
        "import json\nprint(json.dumps({'state': 'ERROR', 'detail': 'boom'}))\n",
        encoding="utf-8",
    )
    out = rfa.audit_files(
        ws, ["src/ok.py", "../escape.py", "/etc/passwd"], adapter=str(err_adapter)
    )
    assert out["state"] == "INVALID"

    # 2. Missing findings list with exit 0 must NOT false-pass.
    empty_adapter = probe_dir / "empty_adapter.py"
    empty_adapter.write_text("import json\nprint(json.dumps({}))\n", encoding="utf-8")
    out2 = rfa.audit_files(ws, [], adapter=str(empty_adapter))
    assert out2["state"] == "INVALID"

    # 3. Non-zero exit code >= 2 must fail closed even if JSON prints findings=[].
    rc2_adapter = probe_dir / "rc2_adapter.py"
    rc2_adapter.write_text(
        "import json, sys\nprint(json.dumps({'findings': []}))\nsys.exit(2)\n",
        encoding="utf-8",
    )
    out3 = rfa.audit_files(ws, [], adapter=str(rc2_adapter))
    assert out3["state"] == "UNAVAILABLE"

    # 4. Multi-run SARIF sums results across all runs.
    sarif_adapter = probe_dir / "sarif_adapter.py"
    sarif_adapter.write_text(
        "import json\nprint(json.dumps({'version': '2.1.0', 'runs': ["
        "{'results': []}, {'results': [{'ruleId': 'R1'}, {'ruleId': 'R2'}]}]}))\n",
        encoding="utf-8",
    )
    out4 = rfa.audit_files(ws, [], adapter=str(sarif_adapter), sarif=True)
    assert out4["state"] == "findings"
    assert out4["findings_total"] == 2

    # 5. _selected_paths rejects absolute and escaping paths.
    assert rfa._selected_paths(
        ws, ["app.py", "../outside.py", str(tmp_path / "x.py")]
    ) == ["app.py"]
