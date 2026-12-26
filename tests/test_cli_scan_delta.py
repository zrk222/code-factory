import json
import re
from pathlib import Path
import subprocess

import pytest

from factoryline import compat_sha
from factoryline.cli import main


def test_since_last_measures_three_states_and_renames(tmp_path, capsys, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    cache = tmp_path / "cache"
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(cache))

    assert main(["scan", "--since-last", "--output-contract"]) == 0
    discovery = json.loads(capsys.readouterr().out)
    schema = discovery["output_schema"]
    assert schema["$id"] == "urn:code-factory:repo-scan:v2"
    assert discovery["contract_sha256"] == compat_sha(schema)
    assert set(schema["oneOf"][0]["properties"]["delta"]["oneOf"][0]["required"]) >= {
        "new",
        "still_present",
        "no_longer_observed",
    }

    def git(*args):
        subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                *args,
            ],
            check=True,
            capture_output=True,
        )

    def scan(*flags):
        code = main(["scan", "--root", str(root), "--json", *flags])
        row = json.loads(capsys.readouterr().out)
        assert row["run_receipt_sha256"] == compat_sha(
            {k: v for k, v in row.items() if k != "run_receipt_sha256"}
        )
        return code, row

    git("init", "-b", "main")
    source = root / "module.py"
    source.write_text("SECRET_KEY = 'unreviewed-production-key'\n")
    git("add", ".")
    git("commit", "-m", "Record original finding")
    code, first = scan("--since-last")
    assert code == 2 and first["schema"] == "factory.repo-scan.v2"
    assert first["delta"]["state"] == "first_observation"
    from factoryline.cli_scan_delta import observation

    assert (
        observation(first)["run_receipt_sha256"] == first["observation_receipt_sha256"]
    )
    with pytest.raises(ValueError, match="Invalid comparison receipt"):
        observation({**first, "delta": {"state": "unavailable"}})
    original = first["delta"]["new"]
    assert len(original) == 1
    source.write_text("value = 1\n")
    code, second = scan()
    assert code == 0 and second["delta"]["no_longer_observed"] == original
    assert second["delta"]["counts"] == {
        "new": 0,
        "still_present": 0,
        "no_longer_observed": 1,
    }
    source.write_text("SECRET_KEY = 'another-unreviewed-production-key'\n")
    _, third = scan()
    assert third["delta"]["counts"]["new"] == 1
    _, repeat = scan()
    assert repeat["delta"]["still_present"] == third["delta"]["new"]
    source.rename(root / "renamed.py")
    _, renamed = scan()
    assert renamed["delta"]["counts"] == {
        "new": 1,
        "still_present": 0,
        "no_longer_observed": 1,
    }
    assert renamed["delta"]["new"][0]["path"] == "renamed.py"
    assert renamed["delta"]["no_longer_observed"] == third["delta"]["new"]
    main(["scan", "--root", str(root), "--since-last"])
    output = capsys.readouterr().out.lower()
    assert (
        "still present 1" in output
        and "fixed" not in output
        and not re.search(r"\bresolved\b", output)
    )
    history = next(cache.glob("*/observations-delta.bin"))
    history.write_bytes(b"tampered")
    _, bad = scan("--since-last")
    assert (
        bad["delta"]["state"] == "unavailable"
        and "authenticated" in bad["delta"]["reason"]
    )
    assert history.read_bytes() == b"tampered"


def test_delta_retains_unrelated_paths_and_rejects_incomplete_observations():
    from factoryline.cli_scan_delta import _compare
    import pytest

    old = {
        "receipt_sha256": "0" * 64,
        "findings": [{"path": "other.py", "sha256": "a" * 64}],
    }
    current = {
        "static_security": {"audit_coverage": {"complete": True}},
        "scope": "changed",
        "results": [],
        "changed_paths": ["edited.py"],
        "assessment": {"files_truncated": False},
    }
    delta, kept = _compare(old, current)
    assert kept == old["findings"] and delta["no_longer_observed"] == []
    current.update(
        scope="full",
        file_policy={"files": [{"path": "other.py", "handling": "linked"}]},
    )
    delta, kept = _compare(old, current)
    assert kept == old["findings"] and delta["no_longer_observed"] == []
    current["static_security"]["audit_coverage"]["complete"] = False
    with pytest.raises(ValueError, match="incomplete"):
        _compare(old, current)
